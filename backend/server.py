
import os, sqlite3, secrets, hashlib, time, base64, json, re
from contextlib import closing
from fastapi import FastAPI, HTTPException, Header, Depends, Request
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from typing import Optional

BASE      = os.path.dirname(os.path.abspath(__file__))
DATA_DIR  = os.environ.get("HAKU_DATA", os.path.join(BASE, "..", "data"))
DB_PATH   = os.path.join(DATA_DIR, "haku.db")
FRONTEND  = os.environ.get("HAKU_FRONTEND", os.path.join(BASE, "..", "frontend"))
DOMAIN    = os.environ.get("HAKU_DOMAIN", "haku.cx")
SESS_TTL   = 60 * 60 * 24 * 30
os.makedirs(DATA_DIR, exist_ok=True)

MB = 1024 * 1024
GB = 1024 * MB
PLANS = {
    "free": {"storage": 150 * MB, "daily_send": 10},
    "paid": {"storage": 10 * GB,  "daily_send": None},
}
PRICE_USD = float(os.environ.get("HAKU_PRICE_USD", "10"))

CRYPTAPI_BASE   = "https://api.cryptapi.io"
TICKER          = "btc"
BTC_ADDRESS     = os.environ.get("HAKU_BTC_ADDRESS", "").strip()
PUBLIC_BASE     = os.environ.get("HAKU_PUBLIC_BASE", "").rstrip("/")
DEV             = os.environ.get("HAKU_DEV", "") == "1"
HCAPTCHA_SECRET = os.environ.get("HAKU_HCAPTCHA_SECRET", "").strip()

U_RE = re.compile(r"^[a-z0-9._-]{2,32}$")

TAKEN = {
    "noreply", "no-reply", "hello", "admin", "administrator", "root",
    "postmaster", "hostmaster", "webmaster", "abuse", "security",
    "support", "help", "info", "contact", "billing", "payments",
    "haku", "team", "staff", "mail", "smtp", "mailer-daemon", "daemon",
    "system", "sysadmin", "dmarc", "spf", "dkim",
}

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

def bootDb():
    with closing(db()) as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            username     TEXT PRIMARY KEY,
            pub          TEXT NOT NULL,
            salt_kdf     TEXT NOT NULL,
            salt_auth    TEXT NOT NULL,
            auth_hash    TEXT NOT NULL,
            enc_priv     TEXT NOT NULL,
            plan         TEXT NOT NULL DEFAULT 'free',
            send_day     TEXT NOT NULL DEFAULT '',
            send_count   INTEGER NOT NULL DEFAULT 0,
            created      INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS aliases (
            alias    TEXT PRIMARY KEY,          -- local part, lowercase, e.g. "shopping"
            owner    TEXT NOT NULL,             -- username the mail lands in
            created  INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS avatars (
            username TEXT PRIMARY KEY,
            mode     TEXT NOT NULL DEFAULT 'private',  -- 'private' | 'public'
            mime     TEXT NOT NULL DEFAULT '',
            -- public: `data` holds the raw image, readable by anyone who asks.
            -- private: `data` is empty and wkey/blob hold it sealed to the owner's key.
            data     BLOB,
            wkey     TEXT NOT NULL DEFAULT '',
            blob     TEXT NOT NULL DEFAULT '',
            updated  INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS payments (
            token      TEXT PRIMARY KEY,
            username   TEXT NOT NULL,
            address_in TEXT NOT NULL,
            amount_btc TEXT NOT NULL,
            status     TEXT NOT NULL DEFAULT 'pending',
            created    INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS mail (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            box         TEXT NOT NULL,         -- recipient username (owner of this ciphertext)
            sender      TEXT NOT NULL DEFAULT '',   -- legacy plaintext; blanked by migration
            sender_wkey TEXT NOT NULL DEFAULT '',   -- AES key for sender_e, wrapped to box owner's pub
            sender_e    TEXT NOT NULL DEFAULT '',   -- {iv,ct} of the from-address
            sender_h    TEXT NOT NULL DEFAULT '',   -- HMAC of the address, for spam/block matching only
            source      TEXT NOT NULL,         -- 'internal' | 'external'
            wkey        TEXT NOT NULL,         -- AES msg key wrapped to box owner's RSA pub (base64)
            subj        TEXT NOT NULL,         -- {iv,ct} json  (AES-256-GCM)
            body        TEXT NOT NULL,         -- {iv,ct} json
            received    INTEGER NOT NULL,
            seen        INTEGER NOT NULL DEFAULT 0,
            folder      TEXT NOT NULL DEFAULT 'inbox',
            prev_folder TEXT NOT NULL DEFAULT '',   -- where it was before the trash
            to_wkey     TEXT NOT NULL DEFAULT '',   -- AES key for to_e, wrapped to box owner
            to_e        TEXT NOT NULL DEFAULT ''    -- {iv,ct} of the address it arrived at
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token    TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            expires  INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS contacts (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            owner    TEXT NOT NULL,
            address  TEXT NOT NULL DEFAULT '',
            name     TEXT NOT NULL DEFAULT '',
            wkey     TEXT NOT NULL DEFAULT '',
            addr_e   TEXT NOT NULL DEFAULT '',
            name_e   TEXT NOT NULL DEFAULT '',
            created  INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS spam_senders (
            owner    TEXT NOT NULL,
            sender_h TEXT NOT NULL,
            PRIMARY KEY (owner, sender_h)
        );
        CREATE TABLE IF NOT EXISTS blocked_senders (
            owner    TEXT NOT NULL,
            sender_h TEXT NOT NULL,
            wkey     TEXT NOT NULL DEFAULT '',
            sender_e TEXT NOT NULL DEFAULT '',
            created  INTEGER NOT NULL,
            PRIMARY KEY (owner, sender_h)
        );
        CREATE INDEX IF NOT EXISTS idx_mail_box ON mail(box);
        CREATE INDEX IF NOT EXISTS idx_contacts_owner ON contacts(owner);
        """)
        cols = [r[1] for r in c.execute("PRAGMA table_info(mail)").fetchall()]
        if "folder" not in cols:
            c.execute("ALTER TABLE mail ADD COLUMN folder TEXT NOT NULL DEFAULT 'inbox'")
        for col in ("sender_wkey", "sender_e", "sender_h"):
            if col not in cols:
                c.execute(f"ALTER TABLE mail ADD COLUMN {col} TEXT NOT NULL DEFAULT ''")
        ccols = [r[1] for r in c.execute("PRAGMA table_info(contacts)").fetchall()]
        for col in ("wkey", "addr_e", "name_e"):
            if col not in ccols:
                c.execute(f"ALTER TABLE contacts ADD COLUMN {col} TEXT NOT NULL DEFAULT ''")
        for tbl in ("spam_senders", "blocked_senders"):
            tcols = [r[1] for r in c.execute(f"PRAGMA table_info({tbl})").fetchall()]
            if tcols and "sender_h" not in tcols:
                c.execute(f"DROP TABLE {tbl}")
        c.executescript("""
        CREATE TABLE IF NOT EXISTS spam_senders (
            owner    TEXT NOT NULL,
            sender_h TEXT NOT NULL,
            PRIMARY KEY (owner, sender_h)
        );
        CREATE TABLE IF NOT EXISTS blocked_senders (
            owner    TEXT NOT NULL,
            sender_h TEXT NOT NULL,
            wkey     TEXT NOT NULL DEFAULT '',
            sender_e TEXT NOT NULL DEFAULT '',
            created  INTEGER NOT NULL,
            PRIMARY KEY (owner, sender_h)
        );
        """)
        c.execute("DROP TABLE IF EXISTS logins")
        c.commit()

def _migrate_plaintext_contacts():
    try:
        with closing(db()) as c:
            rows = c.execute("""SELECT c.id, c.owner, c.address, c.name, u.pub
                                FROM contacts c JOIN users u ON u.username=c.owner
                                WHERE c.address <> '' AND c.wkey = ''""").fetchall()
            for r in rows:
                try:
                    sealed = wrapMsg(r["pub"], r["address"], r["name"] or "")
                except Exception:
                    continue
                c.execute("""UPDATE contacts SET wkey=?, addr_e=?, name_e=?, address='', name=''
                             WHERE id=?""",
                          (sealed["wkey"], json.dumps(sealed["subj"]), json.dumps(sealed["body"]), r["id"]))
            if rows:
                c.commit()
    except Exception:
        pass

bootDb()

def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()

def now() -> int: return int(time.time())

def tierOf(c,username:str)->str:
    row = c.execute("SELECT plan FROM users WHERE username=?", (username,)).fetchone()
    return (row["plan"] if row else "free")

def boxBytes(c, box:str)->int:
    row = c.execute(
        "SELECT COALESCE(SUM(LENGTH(wkey)+LENGTH(subj)+LENGTH(body)),0) AS s FROM mail WHERE box=?",
        (box,)).fetchone()
    return int(row["s"] or 0)

def sentTdy( c, username ) -> int:
    row = c.execute("SELECT send_day, send_count FROM users WHERE username=?", (username,)).fetchone()
    if not row or row["send_day"] != time.strftime("%Y-%m-%d", time.gmtime()):
        return 0
    return int(row["send_count"])

from cryptography.hazmat.primitives.asymmetric import padding as _pad
from cryptography.hazmat.primitives import hashes as _hashes, serialization as _ser
from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM

def wrapMsg(pub_b64: str, subject: str, body: str) -> dict:
    pub = _ser.load_der_public_key(base64.b64decode(pub_b64))
    msg_key = secrets.token_bytes(32)

    def _seal(text: str) -> dict:
        iv = secrets.token_bytes(12)
        ct = _AESGCM(msg_key).encrypt(iv, text.encode("utf-8"), None)
        return {"iv": base64.b64encode(iv).decode(), "ct": base64.b64encode(ct).decode()}

    wrapped = pub.encrypt(
        msg_key,
        _pad.OAEP(mgf=_pad.MGF1(algorithm=_hashes.SHA256()),
                  algorithm=_hashes.SHA256(), label=None),
    )
    return {"wkey": base64.b64encode(wrapped).decode(),
            "subj": _seal(subject or "(no subject)"),
            "body": _seal(body or "")}

IN_CAP = 512 * 1024

def hk() -> bytes:
    env = os.environ.get("HAKU_HMAC_KEY", "").strip()
    if env:
        return hashlib.sha256(env.encode()).digest()
    path = os.path.join(DATA_DIR, "sender_hmac.key")
    try:
        if os.path.exists(path):
            with open(path, "rb") as f:
                return f.read()
        k = secrets.token_bytes(32)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(k)
        return k
    except Exception:
        return hashlib.sha256(b"haku-fallback").digest()

_HMAC_KEY = hk()

def fp(addr:str)->str:
    import hmac as _hmac
    a = justAddr(addr)
    if not a:
        return ""
    return _hmac.new(_HMAC_KEY, a.encode(), hashlib.sha256).hexdigest()

def wrapBit(pub_b64: str, text: str) -> dict:
    pub = _ser.load_der_public_key(base64.b64decode(pub_b64))
    k = secrets.token_bytes(32)
    iv = secrets.token_bytes(12)
    ct = _AESGCM(k).encrypt(iv, (text or "").encode("utf-8"), None)
    wrapped = pub.encrypt(k, _pad.OAEP(mgf=_pad.MGF1(algorithm=_hashes.SHA256()),
                                       algorithm=_hashes.SHA256(), label=None))
    return {"wkey": base64.b64encode(wrapped).decode(),
            "blob": {"iv": base64.b64encode(iv).decode(),
                     "ct": base64.b64encode(ct).decode()}}

def _migrate_contacts_nullable():
    with closing(db()) as c:
        cols = {r["name"]: r for r in c.execute("PRAGMA table_info(contacts)")}
        if not cols:
            return
        addr = cols.get("address")
        needs = addr and addr["notnull"] == 1 and (addr["dflt_value"] in (None, ""))
        if not needs:
            return
        c.executescript("""
            CREATE TABLE contacts_new (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                owner    TEXT NOT NULL,
                address  TEXT NOT NULL DEFAULT '',
                name     TEXT NOT NULL DEFAULT '',
                wkey     TEXT NOT NULL DEFAULT '',
                addr_e   TEXT NOT NULL DEFAULT '',
                name_e   TEXT NOT NULL DEFAULT '',
                created  INTEGER NOT NULL DEFAULT 0
            );
            INSERT INTO contacts_new (id,owner,address,name,wkey,addr_e,name_e,created)
                SELECT id,owner,
                       COALESCE(address,''),COALESCE(name,''),
                       COALESCE(wkey,''),COALESCE(addr_e,''),COALESCE(name_e,''),
                       COALESCE(created,0)
                FROM contacts;
            DROP TABLE contacts;
            ALTER TABLE contacts_new RENAME TO contacts;
        """)
        c.commit()

def _migrate_add_delivered_to():
    with closing(db()) as c:
        cols = [r["name"] for r in c.execute("PRAGMA table_info(mail)")]
        for col in ("to_wkey", "to_e"):
            if col not in cols:
                c.execute("ALTER TABLE mail ADD COLUMN %s TEXT NOT NULL DEFAULT ''" % col)
        c.commit()

def _migrate_add_prev_folder():
    with closing(db()) as c:
        cols = [r["name"] for r in c.execute("PRAGMA table_info(mail)")]
        if "prev_folder" not in cols:
            c.execute("ALTER TABLE mail ADD COLUMN prev_folder TEXT NOT NULL DEFAULT ''")
            c.commit()

def _migrate_plaintext_senders():
    try:
        with closing(db()) as c:
            rows = c.execute("""SELECT m.id, m.sender, u.pub FROM mail m
                                JOIN users u ON u.username=m.box
                                WHERE m.sender <> '' AND m.sender_e = ''""").fetchall()
            for r in rows:
                try:
                    s = wrapBit(r["pub"], r["sender"])
                except Exception:
                    continue
                c.execute("""UPDATE mail SET sender_wkey=?, sender_e=?, sender_h=?, sender=''
                             WHERE id=?""",
                          (s["wkey"], json.dumps(s["blob"]), fp(r["sender"]), r["id"]))
            if rows:
                c.commit()
    except Exception:
        pass

_migrate_contacts_nullable()
_migrate_add_prev_folder()
_migrate_add_delivered_to()
_migrate_plaintext_contacts()
_migrate_plaintext_senders()
def justAddr(from_str: str) -> str:
    from email.utils import parseaddr
    a = parseaddr(from_str or "")[1] or (from_str or "")
    return a.strip().lower()

def vetSender(c, owner: str, sender_addr: str) -> str:
    hsh = fp(sender_addr)
    if not hsh:
        return "ok"
    if c.execute("SELECT 1 FROM blocked_senders WHERE owner=? AND sender_h=?", (owner, hsh)).fetchone():
        return "blocked"
    if c.execute("SELECT 1 FROM spam_senders WHERE owner=? AND sender_h=?", (owner, hsh)).fetchone():
        return "spam"
    return "ok"

def stashIn(to_username: str, from_addr: str, subject: str, body: str,
                     delivered_to: str = "") -> str:
    to = (to_username or "").strip().lower()
    if not U_RE.match(to):
        return "nouser"

    raw_len = len(body.encode("utf-8", "ignore"))
    if raw_len > IN_CAP:
        body = body.encode("utf-8", "ignore")[:IN_CAP].decode("utf-8", "ignore") + "\n\n[message truncated]"

    with closing(db()) as c:
        row = c.execute("SELECT pub FROM users WHERE username=?", (to,)).fetchone()
        if not row:
            return "nouser"
        if not row["pub"]:
            return "nokey"

        status = vetSender(c, to, justAddr(from_addr))
        if status == "blocked":
            return "blocked"
        dest_folder = "spam" if status == "spam" else "inbox"

        try:
            sealed = wrapMsg(row["pub"], subject, body)
        except ValueError:
            return "badkey"
        except Exception:
            return "error"

        subj_s = json.dumps(sealed["subj"]); body_s = json.dumps(sealed["body"])
        size = len(sealed["wkey"]) + len(subj_s) + len(body_s)

        cap = PLANS[tierOf(c, to)]["storage"]
        used = boxBytes(c, to)
        if used + size > cap:
            if dest_folder == "spam":
                return "full"
            room = cap - used
            if room > 2048 and dest_folder == "inbox":
                try:
                    sealed = wrapMsg(row["pub"], subject,
                                     "[mailbox full - the body of this message was not stored]")
                    subj_s = json.dumps(sealed["subj"]); body_s = json.dumps(sealed["body"])
                    size = len(sealed["wkey"]) + len(subj_s) + len(body_s)
                except Exception:
                    return "full"
                if used + size > cap:
                    return "full"
            else:
                return "full"

        try:
            sf = wrapBit(row["pub"], (from_addr or "unknown")[:255])
            tf = wrapBit(row["pub"], (delivered_to or ("%s@%s" % (to, DOMAIN)))[:255])
        except Exception:
            return "error"

        try:
            c.execute("""INSERT INTO mail (box,sender,sender_wkey,sender_e,sender_h,source,
                                           wkey,subj,body,received,seen,folder,to_wkey,to_e)
                         VALUES (?,'',?,?,?,?,?,?,?,?,0,?,?,?)""",
                      (to, sf["wkey"], json.dumps(sf["blob"]), fp(from_addr),
                       "external", sealed["wkey"], subj_s, body_s, now(), dest_folder,
                       tf["wkey"], json.dumps(tf["blob"])))
            c.commit()
        except sqlite3.IntegrityError:
            return "error"
        except sqlite3.OperationalError:
            return "busy"
    return "ok"

import smtplib as _smtplib
from email.message import EmailMessage as _EmailMessage
from email.utils import formatdate as _formatdate, make_msgid as _make_msgid

MAIL_HOST     = os.environ.get("HAKU_MAIL_HOST", f"mail.{DOMAIN}")
DKIM_SELECTOR = os.environ.get("HAKU_DKIM_SELECTOR", "haku").encode()
DKIM_KEY_PATH = os.environ.get("HAKU_DKIM_KEY", "")
EXT_EMAIL_RE  = re.compile(r"^[^@\s]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
def mx(domain: str):
    import dns.resolver
    try:
        answers = dns.resolver.resolve(domain, "MX")
        hosts = sorted((r.preference, str(r.exchange).rstrip(".")) for r in answers)
        return [h for _, h in hosts]
    except Exception:
        try:
            dns.resolver.resolve(domain, "A")
            return [domain]
        except Exception:
            return []

def signIt(msg_bytes: bytes) -> bytes:
    if not DKIM_KEY_PATH or not os.path.exists(DKIM_KEY_PATH):
        return msg_bytes
    try:
        import dkim
        with open(DKIM_KEY_PATH, "rb") as f:
            key = f.read()
        sig = dkim.sign(msg_bytes, DKIM_SELECTOR, DOMAIN.encode(), key,
                        include_headers=[b"from", b"to", b"subject", b"date", b"message-id"])
        return sig + msg_bytes
    except Exception:
        return msg_bytes

def pushOut(from_user: str, to_addr: str, subject: str, body: str) -> str:
    to_addr = (to_addr or "").strip()
    if not EXT_EMAIL_RE.match(to_addr):
        return "baddest"
    if len(body or "") > IN_CAP:
        return "toobig"

    from_addr = f"{from_user}@{DOMAIN}"
    try:
        msg = _EmailMessage()
        msg["From"] = from_addr
        msg["To"] = to_addr
        msg["Subject"] = subject or "(no subject)"
        msg["Date"] = _formatdate(localtime=True)
        msg["Message-ID"] = _make_msgid(domain=DOMAIN)
        msg.set_content(body or "")
    except Exception:
        return "badmsg"

    try:
        raw = signIt(msg.as_bytes())
    except Exception:
        raw = msg.as_bytes()

    domain = to_addr.rsplit("@", 1)[1].lower()
    hosts = mx(domain)
    if not hosts:
        return "nomx"

    soft_fail = False
    for host in hosts:
        s_ = None
        try:
            s_ = _smtplib.SMTP(host, 25, timeout=30, local_hostname=MAIL_HOST)
            s_.ehlo(MAIL_HOST)
            if s_.has_extn("starttls"):
                try:
                    s_.starttls(); s_.ehlo(MAIL_HOST)
                except Exception:
                    pass
            s_.sendmail(from_addr, [to_addr], raw)
            return "ok"
        except _smtplib.SMTPRecipientsRefused:
            return "norecipient"
        except _smtplib.SMTPSenderRefused:
            return "blocked"
        except _smtplib.SMTPDataError as e:
            code = getattr(e, "smtp_code", 0) or 0
            if 400 <= code < 500:
                soft_fail = True
                continue
            return "rejected"
        except _smtplib.SMTPServerDisconnected:
            soft_fail = True
            continue
        except (OSError, _smtplib.SMTPConnectError):
            soft_fail = True
            continue
        except Exception:
            continue
        finally:
            if s_ is not None:
                try: s_.quit()
                except Exception: pass

    return "deferred" if soft_fail else "senderror"

import urllib.request as _urlreq
import urllib.parse as _urlparse

def isDark(request: Optional[Request]) -> bool:
    if request is None:
        return False
    host = (request.headers.get("host") or "").split(":")[0].lower()
    return host.endswith(".onion") or host.endswith(".i2p")

POW_SECRET = hashlib.sha256(_HMAC_KEY + b"pow-v1").digest()
POW_BITS   = 18
POW_TTL    = 300
_pow_used  = {}

def _pow_sign(payload: str) -> str:
    import hmac as _hmac
    return _hmac.new(POW_SECRET, payload.encode(), hashlib.sha256).hexdigest()[:16]
def mkChal() -> dict:
    payload = "%s.%d" % (secrets.token_hex(12), now())
    return {"challenge": payload + "." + _pow_sign(payload), "bits": POW_BITS}

def _leading_zero_bits(digest: bytes) -> int:
    n = 0
    for b in digest:
        if b == 0:
            n += 8; continue
        for i in range(7, -1, -1):
            if b >> i:
                return n + (7 - i)
    return n
def powOk(challenge: str, nonce: str) -> None:
    parts = (challenge or "").split(".")
    if len(parts) != 3:
        raise HTTPException(400, "missing or malformed proof of work")
    rand, ts, sig = parts
    if _pow_sign(rand + "." + ts) != sig:
        raise HTTPException(400, "invalid proof of work")
    try:
        issued = int(ts)
    except ValueError:
        raise HTTPException(400, "invalid proof of work")
    if now() - issued > POW_TTL:
        raise HTTPException(400, "proof of work expired, try again")
    t = now()
    for k in [k for k, exp in _pow_used.items() if exp < t]:
        _pow_used.pop(k, None)
    if challenge in _pow_used:
        raise HTTPException(400, "proof of work already used")
    digest = hashlib.sha256((challenge + ":" + str(nonce)).encode()).digest()
    if _leading_zero_bits(digest) < POW_BITS:
        raise HTTPException(400, "proof of work is not valid")
    _pow_used[challenge] = t + POW_TTL

def verify_captcha(token: str, remoteip: str = "", request: Optional[Request] = None) -> None:
    if not HCAPTCHA_SECRET or isDark(request):
        return
    if not token:
        raise HTTPException(400, "captcha required")
    data = {"secret": HCAPTCHA_SECRET, "response": token}
    if remoteip:
        data["remoteip"] = remoteip
    try:
        req = _urlreq.Request(
            "https://api.hcaptcha.com/siteverify",
            data=_urlparse.urlencode(data).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        with _urlreq.urlopen(req, timeout=10) as resp:
            result = json.loads(resp.read().decode())
    except Exception:
        raise HTTPException(503, "captcha verification unavailable, please try again")
    if not result.get("success"):
        raise HTTPException(400, "captcha failed, please try again")

class Blob(BaseModel):
    iv: str
    ct: str

class SignupIn(BaseModel):
    username:  str
    pub:       str
    salt_kdf:  str
    salt_auth: str
    auth_secret: str
    enc_priv:  Blob
    captcha_token: str = ""
    pow_challenge: str = ""
    pow_nonce: str = ""

class LoginIn(BaseModel):
    username: str
    auth_secret: str
    captcha_token: str = ""
    pow_challenge: str = ""
    pow_nonce: str = ""

class SendIn(BaseModel):
    to:   str
    wkey: str
    subj: Blob
    body: Blob
    self_wkey: str = ""
    self_subj: Optional[Blob] = None
    self_body: Optional[Blob] = None

class SendExternalIn(BaseModel):
    to:      str
    subject: str = ""
    body:    str = ""

app = FastAPI(title="haku.cx")

RL_RULES = {
    "auth":   (30,   60),
    "write":  (60,   60),
    "read":   (600,  60),
}
RL_ANON_MULT = 40
_rl_hits = {}
_rl_last_prune = [0]
def _rl_key(request: Request, klass: str) -> str:
    host = (request.headers.get("host") or "").split(":")[0].lower()
    if host.endswith(".onion") or host.endswith(".i2p"):
        return "anon:" + ("onion" if host.endswith(".onion") else "i2p") + ":" + klass
    ip = request.client.host if request.client else "?"
    import hmac as _hmac
    h = _hmac.new(_HMAC_KEY, ip.encode(), hashlib.sha256).hexdigest()[:16]
    return "ip:" + h + ":" + klass

def _rl_class(path: str) -> str:
    if path.startswith(("/api/login", "/api/signup", "/api/pow", "/api/bootstrap")):
        return "auth"
    if path.startswith(("/api/send", "/api/mail", "/api/contacts",
                        "/api/spam", "/api/block")):
        return "write"
    return "read"

@app.middleware("http")
async def rate_limit(request: Request, call_next):
    path = request.url.path
    if not path.startswith("/api/"):
        return await call_next(request)
    klass = _rl_class(path)
    limit, window = RL_RULES[klass]
    key = _rl_key(request, klass)
    if key.startswith("anon:"):
        limit *= RL_ANON_MULT
    t = now()
    if t - _rl_last_prune[0] > 300:
        for k in [k for k, v in _rl_hits.items() if t - v[1] > 3600]:
            _rl_hits.pop(k, None)
        _rl_last_prune[0] = t
    slot = _rl_hits.get(key)
    if slot is None or t - slot[1] >= window:
        _rl_hits[key] = [1, t]
    else:
        slot[0] += 1
        if slot[0] > limit:
            return JSONResponse({"detail": "too many requests, slow down"},
                                status_code=429,
                                headers={"Retry-After": str(window - (t - slot[1]))})
    return await call_next(request)

def me(authorization: Optional[str] = Header(None)) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "missing token")
    token = authorization[7:]
    with closing(db()) as c:
        row = c.execute("SELECT username, expires FROM sessions WHERE token=?", (token,)).fetchone()
        if not row or row["expires"] < now():
            raise HTTPException(401, "invalid or expired session")
        return row["username"]

@app.get("/api/health")
def health():
    return {"ok": True, "domain": DOMAIN}

WELCOME_SUBJECT = "welcome to haku"
WELCOME_BODY = """Your mailbox is ready. Here are the few things worth knowing.

Your password is the only key.
Your encryption keys were created in your browser and locked with your password before anything reached us. We never see your password, so there is no reset, no recovery link and no support request that can get you back in. If you lose your password, this mailbox stays locked forever. Write it down somewhere safe.

What is encrypted, and what is not.
Mail between haku users is end to end encrypted. The subject, the body and the sender address are all locked before they leave your browser. Mail to and from outside providers like Gmail cannot be, because their servers do not speak our encryption. It arrives in the clear, and we encrypt it the moment it lands here.

Blocking and spam.
Marking a sender as spam sends their future mail straight to the spam folder. Blocking deletes it on arrival and they never know.

Aliases (paid).
Extra addresses that land in this same inbox. Give a different one to every site you sign up to, so if one starts getting spam you delete that address and your real one stays private.

haku.cx"""

def sayHi(username: str) -> None:
    try:
        stashIn(username, "haku.cx <noreply@%s>" % DOMAIN,
                         WELCOME_SUBJECT, WELCOME_BODY)
    except Exception:
        pass

@app.post("/api/signup")
def signup(inp: SignupIn, request: Request, authorization: Optional[str] = Header(None)):
    powOk(inp.pow_challenge, inp.pow_nonce)
    u = inp.username.strip().lower()
    if len(u) < 2:
        raise HTTPException(400, "that username is too short (2 characters minimum)")
    if len(u) > 32:
        raise HTTPException(400, "that username is too long (32 characters maximum)")
    if not U_RE.match(u):
        bad = sorted({ch for ch in u if not re.match(r"[a-z0-9._-]", ch)})
        if bad:
            raise HTTPException(400, "username cannot contain: " + " ".join(bad))
        raise HTTPException(400, "invalid username")
    if u[0] in "._-" or u[-1] in "._-":
        raise HTTPException(400, "username cannot start or end with a dot, underscore or dash")
    if u in TAKEN:
        raise HTTPException(409, "that username is reserved")
    ep = inp.enc_priv.dict()
    if not (isinstance(ep, dict) and isinstance(ep.get("iv"), str) and isinstance(ep.get("ct"), str)):
        raise HTTPException(400, "bad key material")
    with closing(db()) as c:
        if c.execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone():
            raise HTTPException(409, "username taken")
        c.execute(
            """INSERT INTO users
               (username,pub,salt_kdf,salt_auth,auth_hash,enc_priv,created)
               VALUES (?,?,?,?,?,?,?)""",
            (u, inp.pub, inp.salt_kdf, inp.salt_auth, sha256_hex(inp.auth_secret),
             json.dumps(inp.enc_priv.dict()), now()))
        token = secrets.token_urlsafe(32)
        c.execute("INSERT INTO sessions (token,username,expires) VALUES (?,?,?)",
                  (token, u, now() + SESS_TTL))
        c.commit()
    sayHi(u)
    return {"ok": True, "address": f"{u}@{DOMAIN}", "token": token,
            "enc_priv": inp.enc_priv.dict(), "pub": inp.pub}

@app.get("/api/bootstrap/{username}")
def bootstrap(username: str):
    u = username.strip().lower()
    with closing(db()) as c:
        row = c.execute("SELECT salt_kdf, salt_auth FROM users WHERE username=?", (u,)).fetchone()
    if not row:
        raise HTTPException(404, "no such account")
    return {"salt_kdf": row["salt_kdf"], "salt_auth": row["salt_auth"]}

@app.get("/api/pubkey/{username}")
def pubkey(username: str):
    u = username.strip().lower()
    with closing(db()) as c:
        row = c.execute("SELECT pub FROM users WHERE username=?", (u,)).fetchone()
    if not row:
        raise HTTPException(404, "no such account")
    return {"username": u, "pub": row["pub"]}

@app.post("/api/login")
def login(inp: LoginIn, request: Request):
    powOk(inp.pow_challenge, inp.pow_nonce)
    u = inp.username.strip().lower()
    with closing(db()) as c:
        row = c.execute("SELECT auth_hash, enc_priv, pub FROM users WHERE username=?", (u,)).fetchone()
        if not row or not secrets.compare_digest(row["auth_hash"], sha256_hex(inp.auth_secret)):
            raise HTTPException(401, "incorrect username or password")
        token = secrets.token_urlsafe(32)
        c.execute("INSERT INTO sessions (token,username,expires) VALUES (?,?,?)",
                  (token, u, now() + SESS_TTL))
        c.commit()
    return {"token": token, "enc_priv": json.loads(row["enc_priv"]), "pub": row["pub"],
            "address": f"{u}@{DOMAIN}"}

@app.post("/api/sessions/revoke")
def revoke_sessions(user: str = Depends(me)):
    with closing(db()) as c:
        cur = c.execute("DELETE FROM sessions WHERE username=?", (user,))
        c.commit()
    return {"ok": True, "revoked": cur.rowcount}

class AvatarIn(BaseModel):
    mode: str = "private"
    mime: str = "image/png"
    data_b64: str = ""
    wkey: str = ""
    blob: str = ""

PFP_MAX = 120_000

@app.post("/api/avatar")
def set_avatar(inp: AvatarIn, user: str = Depends(me)):
    if inp.mode not in ("private", "public"):
        raise HTTPException(400, "invalid mode")
    raw = b""
    if inp.mode == "public":
        try:
            raw = base64.b64decode(inp.data_b64 or "")
        except Exception:
            raise HTTPException(400, "bad image data")
        if not raw or len(raw) > PFP_MAX:
            raise HTTPException(400, "image too large")
    else:
        if not inp.wkey or not inp.blob:
            raise HTTPException(400, "missing sealed image")
        if len(inp.blob) > PFP_MAX * 2:
            raise HTTPException(400, "image too large")
    with closing(db()) as c:
        c.execute("""INSERT INTO avatars (username,mode,mime,data,wkey,blob,updated)
                     VALUES (?,?,?,?,?,?,?)
                     ON CONFLICT(username) DO UPDATE SET
                       mode=excluded.mode, mime=excluded.mime, data=excluded.data,
                       wkey=excluded.wkey, blob=excluded.blob, updated=excluded.updated""",
                  (user, inp.mode, inp.mime, raw, inp.wkey, inp.blob, now()))
        c.commit()
    return {"ok": True, "mode": inp.mode}

@app.get("/api/avatar/me")
def my_avatar(user: str = Depends(me)):
    with closing(db()) as c:
        r = c.execute("SELECT mode,mime,data,wkey,blob FROM avatars WHERE username=?", (user,)).fetchone()
    if not r:
        return {"mode": "none"}
    if r["mode"] == "public":
        return {"mode": "public", "mime": r["mime"],
                "data_b64": base64.b64encode(r["data"] or b"").decode()}
    return {"mode": "private", "mime": r["mime"], "wkey": r["wkey"], "blob": r["blob"]}

@app.delete("/api/avatar")
def clear_avatar(user: str = Depends(me)):
    with closing(db()) as c:
        c.execute("DELETE FROM avatars WHERE username=?", (user,))
        c.commit()
    return {"ok": True}

@app.get("/api/avatar/{username}")
def public_avatar(username: str):
    u = username.split("@")[0].strip().lower()
    with closing(db()) as c:
        r = c.execute("SELECT mode,mime,data FROM avatars WHERE username=?", (u,)).fetchone()
    if not r or r["mode"] != "public" or not r["data"]:
        raise HTTPException(404, "no public picture")
    return Response(content=r["data"], media_type=r["mime"] or "image/png",
                    headers={"Cache-Control": "public, max-age=3600"})

MAX_ALIAS = 10
A_RE  = re.compile(r"^[a-z0-9._-]{2,32}$")

def boxFor(local: str) -> Optional[str]:
    u = (local or "").strip().lower()
    if not u:
        return None
    with closing(db()) as c:
        if c.execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone():
            return u
        r = c.execute("SELECT owner FROM aliases WHERE alias=?", (u,)).fetchone()
        return r["owner"] if r else None

class AliasIn(BaseModel):
    alias: str

@app.get("/api/aliases")
def list_aliases(user: str = Depends(me)):
    with closing(db()) as c:
        rows = c.execute("SELECT alias, created FROM aliases WHERE owner=? ORDER BY created",
                         (user,)).fetchall()
        plan = c.execute("SELECT plan FROM users WHERE username=?", (user,)).fetchone()["plan"]
    return {"aliases": [r["alias"] for r in rows], "max": MAX_ALIAS, "plan": plan}

@app.post("/api/aliases")
def add_alias(inp: AliasIn, user: str = Depends(me)):
    a = (inp.alias or "").strip().lower()
    if not a:
        raise HTTPException(400, "type an address first")
    if len(a) < 2:
        raise HTTPException(400, "that alias is too short")
    if len(a) > 32:
        raise HTTPException(400, "that alias is too long")
    if not A_RE.match(a):
        bad = sorted({ch for ch in a if not re.match(r"[a-z0-9._-]", ch)})
        if bad:
            raise HTTPException(400, "an alias cannot contain: " + " ".join(bad))
        raise HTTPException(400, "alias must be 2-32 chars: a-z 0-9 . _ -")
    if a in TAKEN:
        raise HTTPException(409, "that address is not available")
    with closing(db()) as c:
        plan = c.execute("SELECT plan FROM users WHERE username=?", (user,)).fetchone()["plan"]
        if plan != "paid":
            raise HTTPException(403, "aliases are a paid feature")
        n = c.execute("SELECT COUNT(*) n FROM aliases WHERE owner=?", (user,)).fetchone()["n"]
        if n >= MAX_ALIAS:
            raise HTTPException(400, "you already have %d aliases" % MAX_ALIAS)
        if c.execute("SELECT 1 FROM users WHERE username=?", (a,)).fetchone():
            raise HTTPException(409, "that address is taken")
        if c.execute("SELECT 1 FROM aliases WHERE alias=?", (a,)).fetchone():
            raise HTTPException(409, "that address is taken")
        c.execute("INSERT INTO aliases (alias,owner,created) VALUES (?,?,?)", (a, user, now()))
        c.commit()
    return {"ok": True, "alias": a}

@app.delete("/api/aliases/{alias}")
def del_alias(alias: str, user: str = Depends(me)):
    a = (alias or "").strip().lower()
    with closing(db()) as c:
        c.execute("DELETE FROM aliases WHERE alias=? AND owner=?", (a, user))
        c.commit()
    return {"ok": True}

@app.get("/api/pow")
def get_pow():
    return mkChal()

@app.get("/api/session")
def resume_session(user: str = Depends(me)):
    with closing(db()) as c:
        row = c.execute("SELECT enc_priv, pub FROM users WHERE username=?", (user,)).fetchone()
    if not row:
        raise HTTPException(401, "no such account")
    return {"enc_priv": json.loads(row["enc_priv"]), "pub": row["pub"],
            "address": f"{user}@{DOMAIN}"}

class SenderIn(BaseModel):
    sender: str

@app.post("/api/block")
def block_sender(inp: SenderIn, user: str = Depends(me)):
    s = justAddr(inp.sender)
    if not s:
        raise HTTPException(400, "invalid sender")
    hsh = fp(s)
    with closing(db()) as c:
        pub = c.execute("SELECT pub FROM users WHERE username=?", (user,)).fetchone()["pub"]
        sf = wrapBit(pub, s)
        c.execute("""INSERT OR IGNORE INTO blocked_senders (owner,sender_h,wkey,sender_e,created)
                     VALUES (?,?,?,?,?)""",
                  (user, hsh, sf["wkey"], json.dumps(sf["blob"]), now()))
        c.execute("DELETE FROM mail WHERE box=? AND sender_h=?", (user, hsh))
        c.execute("DELETE FROM spam_senders WHERE owner=? AND sender_h=?", (user, hsh))
        c.commit()
    return {"ok": True}

@app.get("/api/blocked")
def list_blocked(user: str = Depends(me)):
    with closing(db()) as c:
        rows = c.execute("""SELECT sender_h,wkey,sender_e FROM blocked_senders
                            WHERE owner=? ORDER BY created DESC""", (user,)).fetchall()
    return [{"h": r["sender_h"], "wkey": r["wkey"],
             "sender_e": json.loads(r["sender_e"]) if r["sender_e"] else None} for r in rows]

@app.post("/api/unblock")
def unblock_sender(inp: SenderIn, user: str = Depends(me)):
    with closing(db()) as c:
        c.execute("DELETE FROM blocked_senders WHERE owner=? AND sender_h=?", (user, inp.sender))
        c.commit()
    return {"ok": True}

@app.post("/api/mail/clear")
def clear_all_mail(user: str = Depends(me)):
    with closing(db()) as c:
        c.execute("DELETE FROM mail WHERE box=?", (user,))
        c.commit()
    return {"ok": True}

_FAVICON_CACHE = {}
FAVICON_TTL = 60 * 60 * 24 * 14

@app.get("/api/favicon")
def favicon(domain: str = ""):
    from fastapi.responses import Response
    d = re.sub(r"[^a-z0-9.-]", "", (domain or "").strip().lower())
    if not d or "." not in d:
        raise HTTPException(404, "no icon")
    hit = _FAVICON_CACHE.get(d)
    if hit and now() - hit[1] < FAVICON_TTL:
        if hit[0] is None:
            raise HTTPException(404, "no icon")
        return Response(content=hit[0], media_type="image/png",
                        headers={"Cache-Control": "public, max-age=1209600"})
    data = None
    if os.environ.get("HAKU_FAVICON", "1").strip() not in ("0", "false", "no"):
        sources = [
            "https://%s/favicon.ico" % d,
            "https://www.%s/favicon.ico" % d,
        ]
        for url in sources:
            try:
                req = _urlreq.Request(url, headers={"User-Agent": "haku.cx-favicon"})
                with _urlreq.urlopen(req, timeout=5) as resp:
                    ctype = (resp.headers.get("Content-Type") or "").lower()
                    raw = resp.read(200000)
                    if raw and len(raw) > 100 and ("image" in ctype or raw[:4] in (b"\x00\x00\x01\x00", b"\x89PNG")):
                        data = raw
                        break
            except Exception:
                continue
    _FAVICON_CACHE[d] = (data, now())
    if data is None:
        raise HTTPException(404, "no icon")
    return Response(content=data, media_type="image/png",
                    headers={"Cache-Control": "public, max-age=1209600"})

@app.post("/api/send")
def send(inp: SendIn, user: str = Depends(me)):
    to = inp.to.strip().lower()
    if to.endswith(f"@{DOMAIN}"):
        to = to[: -len(f"@{DOMAIN}")]
    if not U_RE.match(to):
        raise HTTPException(400, "invalid recipient")
    subj_s = json.dumps(inp.subj.dict())
    body_s = json.dumps(inp.body.dict())
    size = len(inp.wkey) + len(subj_s) + len(body_s)
    with closing(db()) as c:
        if not c.execute("SELECT 1 FROM users WHERE username=?", (to,)).fetchone():
            raise HTTPException(404, "recipient not found on this server")

        limit = PLANS[tierOf(c, user)]["daily_send"]
        if limit is not None and sentTdy(c, user) >= limit:
            raise HTTPException(429, f"daily send limit reached ({limit}/day on the free plan)")

        cap = PLANS[tierOf(c, to)]["storage"]
        if boxBytes(c, to) + size > cap:
            raise HTTPException(507, "recipient mailbox is full")

        me_addr = f"{user}@{DOMAIN}"
        st = vetSender(c, to, me_addr)
        if st != "blocked":
            dest = "spam" if st == "spam" else "inbox"
            rpub = c.execute("SELECT pub FROM users WHERE username=?", (to,)).fetchone()["pub"]
            sf = wrapBit(rpub, me_addr)
            c.execute("""INSERT INTO mail (box,sender,sender_wkey,sender_e,sender_h,source,
                                           wkey,subj,body,received,seen,folder)
                         VALUES (?,'',?,?,?,?,?,?,?,?,0,?)""",
                      (to, sf["wkey"], json.dumps(sf["blob"]), fp(me_addr),
                       "internal", inp.wkey, subj_s, body_s, now(), dest))

        if inp.self_wkey and inp.self_subj and inp.self_body:
            mypub = c.execute("SELECT pub FROM users WHERE username=?", (user,)).fetchone()["pub"]
            sfs = wrapBit(mypub, f"{to}@{DOMAIN}")
            c.execute("""INSERT INTO mail (box,sender,sender_wkey,sender_e,sender_h,source,
                                           wkey,subj,body,received,seen,folder)
                         VALUES (?,'',?,?,?,?,?,?,?,?,1,'sent')""",
                      (user, sfs["wkey"], json.dumps(sfs["blob"]), fp(f"{to}@{DOMAIN}"),
                       "internal", inp.self_wkey,
                       json.dumps(inp.self_subj.dict()), json.dumps(inp.self_body.dict()), now()))

        d = time.strftime("%Y-%m-%d", time.gmtime())
        c.execute("""UPDATE users SET
                       send_count = CASE WHEN send_day=? THEN send_count+1 ELSE 1 END,
                       send_day   = ?
                     WHERE username=?""", (d, d, user))
        c.commit()
    return {"ok": True}

import anyio

@app.post("/api/send_external")
async def send_external(inp: SendExternalIn, user: str = Depends(me)):
    to_addr = inp.to.strip()
    if not EXT_EMAIL_RE.match(to_addr):
        raise HTTPException(400, "enter a valid email address")
    if to_addr.lower().endswith(f"@{DOMAIN}"):
        raise HTTPException(400, "use the internal encrypted path for @%s addresses" % DOMAIN)
    if len(inp.body.encode("utf-8", "ignore")) > IN_CAP:
        raise HTTPException(413, "message too large")

    with closing(db()) as c:
        limit = PLANS[tierOf(c, user)]["daily_send"]
        if limit is not None and sentTdy(c, user) >= limit:
            raise HTTPException(429, f"daily send limit reached ({limit}/day on the free plan)")

    status = await anyio.to_thread.run_sync(
        pushOut, user, to_addr, inp.subject, inp.body)

    if status != "ok":
        if status == "baddest":
            raise HTTPException(400, "that recipient address is not valid")
        if status == "toobig":
            raise HTTPException(413, "message too large to send")
        if status == "norecipient":
            raise HTTPException(400, "the recipient's server says that address does not exist")
        if status == "nomx":
            raise HTTPException(502, "that domain does not appear to accept mail")
        if status == "deferred":
            raise HTTPException(503, "the recipient's server is not accepting mail right now, try again shortly")
        if status == "blocked":
            raise HTTPException(502, "the recipient's server refused mail from this domain")
        if status == "rejected":
            raise HTTPException(502, "the recipient's server rejected the message, it may have been scored as spam")
        if status in ("badmsg", "senderror"):
            raise HTTPException(502, "the message could not be delivered")
        raise HTTPException(502, "send failed")

    with closing(db()) as c:
        d = time.strftime("%Y-%m-%d", time.gmtime())
        c.execute("""UPDATE users SET
                       send_count = CASE WHEN send_day=? THEN send_count+1 ELSE 1 END,
                       send_day   = ?
                     WHERE username=?""", (d, d, user))
        row = c.execute("SELECT pub FROM users WHERE username=?", (user,)).fetchone()
        if row:
            try:
                sealed = wrapMsg(row["pub"], inp.subject or "(no subject)", inp.body or "")
                sfx = wrapBit(row["pub"], to_addr)
                c.execute("""INSERT INTO mail (box,sender,sender_wkey,sender_e,sender_h,source,
                                               wkey,subj,body,received,seen,folder)
                             VALUES (?,'',?,?,?,?,?,?,?,?,1,'sent')""",
                          (user, sfx["wkey"], json.dumps(sfx["blob"]), fp(to_addr),
                           "external", sealed["wkey"],
                           json.dumps(sealed["subj"]), json.dumps(sealed["body"]), now()))
            except Exception:
                copied = False
            else:
                copied = True
        else:
            copied = False
        c.commit()

    left = None
    with closing(db()) as c:
        cap_ = PLANS[tierOf(c, user)]["daily_send"]
        if cap_ is not None:
            left = max(0, cap_ - sentTdy(c, user))
    out = {"ok": True, "external": True, "sent_copy": copied}
    if left is not None:
        out["sends_left"] = left
        if left == 0:
            out["notice"] = "that was your last send for today"
        elif left <= 2:
            out["notice"] = f"{left} sends left today"
    return out

@app.get("/api/mail")
def mailbox(user: str = Depends(me)):
    with closing(db()) as c:
        rows = c.execute("""SELECT id,sender_wkey,sender_e,source,wkey,subj,body,received,seen,folder,
                                   to_wkey,to_e
                            FROM mail WHERE box=? ORDER BY received DESC""", (user,)).fetchall()
    return [{"id": r["id"], "source": r["source"], "wkey": r["wkey"],
             "sender_wkey": r["sender_wkey"],
             "sender_e": json.loads(r["sender_e"]) if r["sender_e"] else None,
             "to_wkey": r["to_wkey"] or "",
             "to_e": json.loads(r["to_e"]) if r["to_e"] else None,
             "subj": json.loads(r["subj"]), "body": json.loads(r["body"]),
             "received": r["received"], "seen": bool(r["seen"]),
             "folder": r["folder"] or "inbox"} for r in rows]

@app.post("/api/mail/{mid}/seen")
def mark_seen(mid: int, user: str = Depends(me)):
    with closing(db()) as c:
        c.execute("UPDATE mail SET seen=1 WHERE id=? AND box=?", (mid, user))
        c.commit()
    return {"ok": True}

FOLDERS = ("inbox", "archive", "spam", "sent", "trash")

class MoveIn(BaseModel):
    folder: str

@app.post("/api/mail/{mid}/move")
def move_mail(mid: int, inp: MoveIn, user: str = Depends(me)):
    if inp.folder not in FOLDERS and inp.folder != "restore":
        raise HTTPException(400, "invalid folder")
    with closing(db()) as c:
        row = c.execute("SELECT sender_h, folder, prev_folder FROM mail WHERE id=? AND box=?",
                        (mid, user)).fetchone()
        if not row:
            raise HTTPException(404, "message not found")
        target = inp.folder
        if target == "trash":
            c.execute("UPDATE mail SET folder='trash', prev_folder=? WHERE id=? AND box=?",
                      (row["folder"], mid, user))
        elif row["folder"] == "trash" and target == "restore":
            back = row["prev_folder"] or "inbox"
            if back not in FOLDERS or back == "trash":
                back = "inbox"
            target = back
            c.execute("UPDATE mail SET folder=?, prev_folder='' WHERE id=? AND box=?",
                      (target, mid, user))
        else:
            c.execute("UPDATE mail SET folder=?, prev_folder='' WHERE id=? AND box=?",
                      (target, mid, user))
        hsh = row["sender_h"]
        if hsh:
            if target == "spam":
                c.execute("INSERT OR IGNORE INTO spam_senders (owner,sender_h) VALUES (?,?)", (user, hsh))
            elif target == "inbox":
                c.execute("DELETE FROM spam_senders WHERE owner=? AND sender_h=?", (user, hsh))
        c.commit()
    return {"ok": True, "folder": target}

@app.delete("/api/mail/{mid}")
def delete_mail(mid: int, user: str = Depends(me)):
    with closing(db()) as c:
        r = c.execute("DELETE FROM mail WHERE id=? AND box=?", (mid, user))
        c.commit()
        if r.rowcount == 0:
            raise HTTPException(404, "message not found")
    return {"ok": True}

@app.post("/api/account/delete")
def delete_account(user: str = Depends(me)):
    with closing(db()) as c:
        c.execute("DELETE FROM mail            WHERE box=?",      (user,))
        c.execute("DELETE FROM contacts        WHERE owner=?",    (user,))
        c.execute("DELETE FROM sessions        WHERE username=?", (user,))
        c.execute("DELETE FROM spam_senders    WHERE owner=?",    (user,))
        c.execute("DELETE FROM blocked_senders WHERE owner=?",    (user,))
        c.execute("DELETE FROM payments        WHERE username=?", (user,))
        c.execute("DELETE FROM aliases         WHERE owner=?",    (user,))
        c.execute("DELETE FROM avatars         WHERE username=?", (user,))
        c.execute("DELETE FROM users           WHERE username=?", (user,))
        c.commit()
    return {"ok": True}

class ContactIn(BaseModel):
    wkey: str
    addr: Blob
    name: Blob

@app.get("/api/contacts")
def list_contacts(user: str = Depends(me)):
    with closing(db()) as c:
        rows = c.execute("""SELECT id,wkey,addr_e,name_e FROM contacts
                            WHERE owner=? AND wkey<>'' ORDER BY id DESC""", (user,)).fetchall()
    return [{"id": r["id"], "wkey": r["wkey"],
             "addr": json.loads(r["addr_e"]), "name": json.loads(r["name_e"])} for r in rows]

@app.post("/api/contacts")
def add_contact(inp: ContactIn, user: str = Depends(me)):
    a_, n_ = inp.addr.dict(), inp.name.dict()
    okA = isinstance(a_, dict) and isinstance(a_.get("iv"), str) and isinstance(a_.get("ct"), str)
    okN = isinstance(n_, dict) and isinstance(n_.get("iv"), str) and isinstance(n_.get("ct"), str)
    if not inp.wkey or not okA or not okN:
        raise HTTPException(400, "bad contact data")
    with closing(db()) as c:
        cur = c.execute("""INSERT INTO contacts (owner,wkey,addr_e,name_e,created)
                           VALUES (?,?,?,?,?)""",
                        (user, inp.wkey, json.dumps(inp.addr.dict()),
                         json.dumps(inp.name.dict()), now()))
        cid = cur.lastrowid
        c.commit()
    return {"ok": True, "id": cid}

@app.delete("/api/contacts/{cid}")
def delete_contact(cid: int, user: str = Depends(me)):
    with closing(db()) as c:
        c.execute("DELETE FROM contacts WHERE id=? AND owner=?", (cid, user))
        c.commit()
    return {"ok": True}

@app.post("/api/logout")
def logout(user: str = Depends(me), authorization: str = Header(None)):
    with closing(db()) as c:
        c.execute("DELETE FROM sessions WHERE token=?", (authorization[7:],))
        c.commit()
    return {"ok": True}

import urllib.parse, urllib.request

def cryptapi_get(path: str, params: dict) -> dict:
    url = f"{CRYPTAPI_BASE}/{TICKER}/{path}/?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={"User-Agent": "haku/1.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode())

@app.get("/api/me")
def me(user: str = Depends(me)):
    with closing(db()) as c:
        plan = tierOf(c, user)
        used = boxBytes(c, user)
        sent = sentTdy(c, user)
    lim = PLANS[plan]
    return {
        "address": f"{user}@{DOMAIN}",
        "plan": plan,
        "boxBytes": used,
        "storage_limit": lim["storage"],
        "sentTdy": sent,
        "send_limit": lim["daily_send"],
        "price_usd": PRICE_USD,
        "payments_enabled": bool(BTC_ADDRESS and PUBLIC_BASE),
        "dev": DEV,
    }

@app.post("/api/upgrade/create")
def upgrade_create(user: str = Depends(me)):
    with closing(db()) as c:
        if tierOf(c, user) == "paid":
            raise HTTPException(400, "you are already on the paid plan")

    if DEV and not (BTC_ADDRESS and PUBLIC_BASE):
        token = secrets.token_urlsafe(32)
        address_in = "bc1q-dev-test-address-local-only"
        amount_btc = "0.00016000"
        with closing(db()) as c:
            c.execute("INSERT INTO payments (token,username,address_in,amount_btc,status,created) VALUES (?,?,?,?,?,?)",
                      (token, user, address_in, amount_btc, "pending", now()))
            c.commit()
        return {"token": token, "address": address_in, "amount_btc": amount_btc,
                "amount_usd": PRICE_USD, "qr": "", "dev": True}

    if not (BTC_ADDRESS and PUBLIC_BASE):
        raise HTTPException(503, "bitcoin payments are not configured on this server yet")
    token = secrets.token_urlsafe(32)
    callback = f"{PUBLIC_BASE}/api/pay/callback?" + urllib.parse.urlencode({"token": token, "u": user})
    try:
        created = cryptapi_get("create", {"callback": callback, "address": BTC_ADDRESS})
        if created.get("status") != "success":
            raise HTTPException(502, "payment provider error")
        address_in = created["address_in"]
        conv = cryptapi_get("convert", {"value": PRICE_USD, "from": "usd"})
        amount_btc = str(conv["value_coin"])
        qr = ""
        try:
            qrr = cryptapi_get("qrcode", {"address": address_in, "value": amount_btc, "size": 300})
            if qrr.get("qr_code"):
                qr = "data:image/png;base64," + qrr["qr_code"]
        except Exception:
            qr = ""
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(502, f"could not reach payment provider: {e}")
    with closing(db()) as c:
        c.execute("INSERT INTO payments (token,username,address_in,amount_btc,status,created) VALUES (?,?,?,?,?,?)",
                  (token, user, address_in, amount_btc, "pending", now()))
        c.commit()
    return {"token": token, "address": address_in, "amount_btc": amount_btc,
            "amount_usd": PRICE_USD, "qr": qr}

@app.get("/api/upgrade/status")
def upgrade_status(token: str, user: str = Depends(me)):
    with closing(db()) as c:
        row = c.execute("SELECT status FROM payments WHERE token=? AND username=?", (token, user)).fetchone()
        if not row:
            raise HTTPException(404, "unknown payment")
        return {"status": row["status"], "plan": tierOf(c, user)}

def _settle(token: str, paid_btc: float) -> str:
    with closing(db()) as c:
        row = c.execute("SELECT username, amount_btc, status FROM payments WHERE token=?", (token,)).fetchone()
        if not row:
            return "no such payment"
        expected = float(row["amount_btc"])
        if paid_btc + 1e-12 >= expected * 0.99:
            c.execute("UPDATE payments SET status='paid', address_in='', amount_btc='' WHERE token=?", (token,))
            c.execute("UPDATE users SET plan='paid' WHERE username=?", (row["username"],))
            c.commit()
            return "paid"
        return "underpaid"

@app.api_route("/api/pay/callback", methods=["GET", "POST"])
async def pay_callback(token: str = "", u: str = "",
                       value_coin: str = "", confirmations: str = "0"):
    try:
        conf = int(confirmations or "0")
        paid = float(value_coin or "0")
    except ValueError:
        return JSONResponse("*ok*")
    if token and conf >= 1 and paid > 0:
        _settle(token, paid)
    return JSONResponse("*ok*")

if DEV:
    @app.post("/api/dev/mark-paid")
    def dev_mark_paid(token: str, user: str = Depends(me)):
        with closing(db()) as c:
            row = c.execute("SELECT amount_btc FROM payments WHERE token=? AND username=?",
                            (token, user)).fetchone()
            if not row:
                raise HTTPException(404, "unknown payment")
            amt = float(row["amount_btc"] or "0.001") or 0.001
        return {"result": _settle(token, amt)}

if os.path.isdir(FRONTEND):
    app.mount("/", StaticFiles(directory=FRONTEND, html=True), name="frontend")
