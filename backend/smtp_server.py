import os
import sys
import asyncio
import logging
from email import message_from_bytes
from email.header import decode_header, make_header
from email.utils import parseaddr

from aiosmtpd.controller import Controller
from aiosmtpd.smtp import SMTP as SMTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from backend import server as app

log = logging.getLogger("haku.smtp")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

DOMAIN = app.DOMAIN
SMTP_HOST = os.environ.get("HAKU_SMTP_HOST", "0.0.0.0")
SMTP_PORT = int(os.environ.get("HAKU_SMTP_PORT", "25"))
MAX_SIZE  = int(os.environ.get("HAKU_SMTP_MAX_BYTES", str(25 * 1024 * 1024)))

def _decode(value: str) -> str:
    if not value:
        return ""
    try:
        return str(make_header(decode_header(value)))
    except Exception:
        return value

def _extract_text(msg) -> str:
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_maintype() == "multipart":
                continue
            disp = (part.get("Content-Disposition") or "").lower()
            if part.get_content_type() == "text/plain" and "attachment" not in disp:
                return _part_text(part)
        for part in msg.walk():
            if part.get_content_type() == "text/html":
                return _strip_html(_part_text(part))
        return ""
    if msg.get_content_type() == "text/html":
        return _strip_html(_part_text(msg))
    return _part_text(msg)

def _part_text(part) -> str:
    try:
        payload = part.get_payload(decode=True)
        if payload is None:
            return ""
        charset = part.get_content_charset() or "utf-8"
        return payload.decode(charset, "replace")
    except Exception:
        return ""

def _strip_html(html: str) -> str:
    import re
    import html as _h
    text = re.sub(r"(?is)<(script|style|head)\b.*?</\1>", " ", html)
    text = re.sub(r"(?is)<!--.*?-->", " ", text)
    def _link(m):
        href = (m.group(1) or "").strip()
        label = re.sub(r"(?s)<[^>]+>", "", m.group(2) or "").strip()
        label = _h.unescape(label)
        if not href or href.startswith("mailto:") or href.startswith("#"):
            return label
        if not label:
            return href
        if label.rstrip("/") == href.rstrip("/"):
            return label
        return f"{label} ({href})"
    text = re.sub(r'(?is)<a\b[^>]*href=["\']([^"\']*)["\'][^>]*>(.*?)</a>', _link, text)
    text = re.sub(r"(?is)<li\b[^>]*>", "\n  \u2022 ", text)
    text = re.sub(r"(?is)</(li|tr)>", "\n", text)
    text = re.sub(r"(?is)</(h[1-6])>", "\n\n", text)
    text = re.sub(r"(?is)<(br|hr)\s*/?>", "\n", text)
    text = re.sub(r"(?is)</(p|div|table|ul|ol|blockquote)>", "\n\n", text)
    text = re.sub(r"(?is)</?(td|th)\b[^>]*>", "  ", text)
    text = re.sub(r"(?s)<[^>]+>", "", text)
    text = _h.unescape(text)
    text = text.replace("\u200c", "").replace("\u200b", "").replace("\xa0", " ")
    text = re.sub(r"[ \t]{2,}", " ", text)
    text = re.sub(r"[ \t]+\n", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()

def _attachment_names(msg) -> list:
    names = []
    if not msg.is_multipart():
        return names
    for part in msg.walk():
        if part.get_content_maintype() == "multipart":
            continue
        disp = (part.get("Content-Disposition") or "").lower()
        fn = part.get_filename()
        if fn and ("attachment" in disp or "inline" in disp):
            try:
                fn = str(make_header(decode_header(fn)))
            except Exception:
                pass
            names.append(fn)
    return names

def _split_addr(rcpt: str):
    addr = parseaddr(rcpt)[1] or rcpt
    addr = addr.strip().lower()
    if "@" not in addr:
        return None, None
    local, _, dom = addr.rpartition("@")
    return (local or None), (dom or None)

def _local_part(rcpt: str) -> str | None:
    local, dom = _split_addr(rcpt)
    return local if dom == DOMAIN else None

def _route(rcpt: str):
    local, dom = _split_addr(rcpt)
    if not local or not dom:
        return None, None
    if dom != DOMAIN:
        return None, None
    user = app.boxFor(local)
    return (user, "%s@%s" % (local, dom)) if user else (None, None)

class HakuHandler:
    async def handle_RCPT(self, server, session, envelope, address, rcpt_options):
        try:
            owner, _to = _route(address)
        except Exception as e:
            log.exception("RCPT lookup failed: %s", e)
            return "451 4.3.0 Temporary server error, try again later"
        if not owner:
            return "550 5.1.1 No such user here"
        envelope.rcpt_tos.append(address)
        return "250 OK"

    async def handle_DATA(self, server, session, envelope):
        raw = envelope.content
        if isinstance(raw, str):
            raw = raw.encode("utf-8", "replace")
        if len(raw) > MAX_SIZE:
            return "552 5.3.4 Message too large"

        try:
            msg = message_from_bytes(raw)
        except Exception as e:
            log.exception("parse failed: %s", e)
            return "451 4.3.0 Could not parse message"

        subject = _decode(msg.get("Subject", "")) or "(no subject)"
        from_hdr = _decode(msg.get("From", "")) or (envelope.mail_from or "unknown")
        body = _extract_text(msg).strip()
        if not body:
            body = "(this message had no readable text body)"
        atts = _attachment_names(msg)
        if atts:
            body += "\n\n\u2014\nAttachments (not stored): " + ", ".join(atts)

        any_ok = False
        retry  = False
        full = False
        for rcpt in envelope.rcpt_tos:
            user, delivered_to = _route(rcpt)
            if not user:
                continue
            status = app.stashIn(user, from_hdr, subject, body,
                                          delivered_to=delivered_to)
            if status == "ok":
                any_ok = True
                log.info("delivered from=%r to=%s@%s (%d bytes)", from_hdr, user, DOMAIN, len(raw))
            elif status == "full":
                full = True
                log.info("mailbox full: %s@%s", user, DOMAIN)
            elif status in ("busy", "error"):
                retry = True
                log.warning("temp failure (%s) for %s@%s", status, user, DOMAIN)
            elif status in ("nokey", "badkey"):
                log.warning("account %s@%s has no usable key", user, DOMAIN)
            elif status == "blocked":
                any_ok = True
                log.info("dropped (blocked sender) for %s@%s", user, DOMAIN)
            else:
                log.info("delivery %s for %s@%s", status, user, DOMAIN)

        if any_ok:
            return "250 2.0.0 Message accepted for delivery"
        if full:
            return "452 4.2.2 Recipient mailbox full"
        if retry:
            return "451 4.3.0 Temporary failure, please retry"
        return "550 5.1.1 No such user here"

def main():
    handler = HakuHandler()
    controller = Controller(
        handler,
        hostname=SMTP_HOST,
        port=SMTP_PORT,
        data_size_limit=MAX_SIZE,
        ident="haku.cx ESMTP",
    )
    controller.start()
    log.info("haku inbound SMTP listening on %s:%d for @%s", SMTP_HOST, SMTP_PORT, DOMAIN)
    loop = asyncio.get_event_loop()
    try:
        loop.run_forever()
    except KeyboardInterrupt:
        pass
    finally:
        controller.stop()

if __name__ == "__main__":
    main()
