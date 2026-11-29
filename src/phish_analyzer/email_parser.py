"""Parse .eml and .msg email files."""

from __future__ import annotations

import email
import email.policy
import email.utils
import hashlib
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .models import EmailMessage

logger = logging.getLogger(__name__)


def parse_email_file(path: str | Path) -> EmailMessage:
    """Parse an email file and return a structured EmailMessage."""
    path = Path(path)
    suffix = path.suffix.lower()

    if suffix == ".eml":
        return _parse_eml(path)
    elif suffix == ".msg":
        return _parse_msg(path)
    else:
        raise ValueError(f"Unsupported file type: {suffix}. Use .eml or .msg")


def _parse_eml(path: Path) -> EmailMessage:
    """Parse a .eml file using the stdlib email module."""
    with open(path, "rb") as f:
        msg = email.message_from_binary_file(f, policy=email.policy.default)

    from_header = msg.get("From", "")
    display_name, from_addr = email.utils.parseaddr(from_header)

    to_header = msg.get("To", "")
    to_addrs = [
        addr for _, addr in email.utils.getaddresses([to_header]) if addr
    ]

    reply_to = ""
    reply_to_header = msg.get("Reply-To", "")
    if reply_to_header:
        _, reply_to = email.utils.parseaddr(reply_to_header)

    return_path = ""
    return_path_header = msg.get("Return-Path", "")
    if return_path_header:
        _, return_path = email.utils.parseaddr(return_path_header)

    date_parsed = _parse_date(msg.get("Date", ""))

    headers: dict[str, str] = {}
    for key in msg.keys():
        headers[key] = msg.get(key, "")

    raw_headers = ""
    for key, value in msg.items():
        raw_headers += f"{key}: {value}\n"

    body_text = ""
    body_html = ""
    attachments: list[dict[str, Any]] = []

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            disposition = str(part.get("Content-Disposition", ""))

            if "attachment" in disposition or (
                content_type not in ("text/plain", "text/html", "multipart/mixed",
                                     "multipart/alternative", "multipart/related")
            ):
                att = _extract_attachment(part)
                if att:
                    attachments.append(att)
            elif content_type == "text/plain" and not body_text:
                payload = part.get_content()
                if isinstance(payload, str):
                    body_text = payload
            elif content_type == "text/html" and not body_html:
                payload = part.get_content()
                if isinstance(payload, str):
                    body_html = payload
    else:
        content_type = msg.get_content_type()
        payload = msg.get_content()
        if isinstance(payload, str):
            if content_type == "text/html":
                body_html = payload
            else:
                body_text = payload

    return EmailMessage(
        subject=msg.get("Subject", ""),
        from_addr=from_addr,
        from_display=display_name,
        to_addrs=to_addrs,
        reply_to=reply_to,
        return_path=return_path,
        date=date_parsed,
        message_id=msg.get("Message-ID", ""),
        headers=headers,
        body_text=body_text,
        body_html=body_html,
        attachments=attachments,
        raw_headers=raw_headers,
    )


def _parse_msg(path: Path) -> EmailMessage:
    """Parse a .msg file using extract-msg (optional dependency)."""
    try:
        import extract_msg
    except ImportError:
        raise ImportError(
            "extract-msg is required for .msg files. "
            "Install with: pip install extract-msg"
        )

    msg = extract_msg.Message(str(path))

    from_addr = msg.sender or ""
    display_name = ""
    if "<" in from_addr:
        display_name, from_addr = email.utils.parseaddr(from_addr)

    to_addrs = []
    if msg.to:
        to_addrs = [
            addr for _, addr in email.utils.getaddresses([msg.to]) if addr
        ]

    attachments: list[dict[str, Any]] = []
    for att in msg.attachments:
        data = att.data or b""
        attachments.append({
            "filename": att.longFilename or att.shortFilename or "unknown",
            "content_type": att.mimetype or "application/octet-stream",
            "data": data,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        })

    msg_obj = EmailMessage(
        subject=msg.subject or "",
        from_addr=from_addr,
        from_display=display_name,
        to_addrs=to_addrs,
        reply_to="",
        return_path="",
        date=_parse_date(str(msg.date)) if msg.date else None,
        message_id="",
        headers={},
        body_text=msg.body or "",
        body_html=msg.htmlBody.decode("utf-8", errors="replace") if msg.htmlBody else "",
        attachments=attachments,
        raw_headers="",
    )

    msg.close()
    return msg_obj


def _extract_attachment(part: email.message.EmailMessage) -> Optional[dict[str, Any]]:
    """Extract attachment data from an email part."""
    filename = part.get_filename()
    if not filename:
        content_type = part.get_content_type()
        if content_type in ("multipart/mixed", "multipart/alternative", "multipart/related"):
            return None
        filename = f"unnamed.{content_type.split('/')[-1]}"

    try:
        data = part.get_content()
        if isinstance(data, str):
            data = data.encode("utf-8")
    except Exception:
        data = part.get_payload(decode=True) or b""

    if not isinstance(data, bytes):
        data = str(data).encode("utf-8") if data else b""

    return {
        "filename": filename,
        "content_type": part.get_content_type(),
        "data": data,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def _parse_date(date_str: str) -> Optional[datetime]:
    """Parse an email date string to a UTC datetime."""
    if not date_str:
        return None
    try:
        parsed = email.utils.parsedate_to_datetime(date_str)
        return parsed.astimezone(timezone.utc)
    except Exception:
        logger.debug("Could not parse date: %s", date_str)
        return None
