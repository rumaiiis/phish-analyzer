"""Analyse email attachments for file type, risk, and anomalies."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from .models import AttachmentInfo

RISKY_EXTENSIONS = frozenset({
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js",
    ".hta", ".iso", ".img", ".lnk", ".docm", ".xlsm", ".pptm",
    ".html", ".htm", ".wsf", ".msi", ".com", ".pif", ".cpl",
})

MAGIC_SIGNATURES: list[tuple[bytes, str]] = [
    (b"PK\x03\x04", "application/zip"),
    (b"\x50\x4b\x03\x04", "application/zip"),
    (b"%PDF", "application/pdf"),
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"),
    (b"MZ", "application/x-dosexec"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "application/x-ole-storage"),
    (b"Rar!\x1a\x07", "application/x-rar"),
    (b"\x1f\x8b", "application/gzip"),
    (b"BM", "image/bmp"),
    (b"\x00\x00\x01\x00", "image/x-icon"),
    (b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed"),
]

EXTENSION_TYPE_MAP: dict[str, set[str]] = {
    ".pdf": {"application/pdf"},
    ".zip": {"application/zip"},
    ".png": {"image/png"},
    ".jpg": {"image/jpeg"},
    ".jpeg": {"image/jpeg"},
    ".gif": {"image/gif"},
    ".exe": {"application/x-dosexec", "application/x-msdownload"},
    ".dll": {"application/x-dosexec", "application/x-msdownload"},
    ".doc": {"application/x-ole-storage", "application/msword"},
    ".xls": {"application/x-ole-storage", "application/vnd.ms-excel"},
    ".docx": {"application/zip", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
    ".xlsx": {"application/zip", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
    ".docm": {"application/zip", "application/vnd.ms-word.document.macroEnabled.12"},
    ".xlsm": {"application/zip", "application/vnd.ms-excel.sheet.macroEnabled.12"},
    ".pptm": {"application/zip", "application/vnd.ms-powerpoint.presentation.macroEnabled.12"},
    ".rar": {"application/x-rar"},
    ".7z": {"application/x-7z-compressed"},
    ".iso": {"application/x-iso9660-image"},
    ".img": {"application/x-iso9660-image", "application/octet-stream"},
    ".bmp": {"image/bmp"},
    ".ico": {"image/x-icon"},
}

HTML_SMUGGLING_PATTERNS = [
    re.compile(r"new\s+Blob\s*\(", re.IGNORECASE),
    re.compile(r"URL\.createObjectURL", re.IGNORECASE),
    re.compile(r"msSaveOrOpenBlob", re.IGNORECASE),
    re.compile(r"atob\s*\(", re.IGNORECASE),
    re.compile(r"document\.createElement\s*\(\s*['\"]a['\"]\s*\)", re.IGNORECASE),
    re.compile(r"\.download\s*=", re.IGNORECASE),
]


def analyse_attachments(attachments: list[dict[str, Any]]) -> list[AttachmentInfo]:
    """Analyse a list of raw attachment dicts."""
    return [_analyse_one(att) for att in attachments]


def _analyse_one(att: dict[str, Any]) -> AttachmentInfo:
    """Analyse a single attachment."""
    filename: str = att.get("filename", "unknown")
    data: bytes = att.get("data", b"")
    content_type: str = att.get("content_type", "application/octet-stream")
    size: int = att.get("size", len(data))

    ext = _get_extension(filename)
    magic_type = detect_magic_type(data)
    sha256 = att.get("sha256", hashlib.sha256(data).hexdigest())
    type_mismatch = _check_type_mismatch(ext, magic_type)

    is_risky = False
    risk_reason = None

    if ext in RISKY_EXTENSIONS:
        is_risky = True
        risk_reason = f"Risky file extension: {ext}"

    if type_mismatch:
        is_risky = True
        risk_reason = f"File type mismatch: extension {ext} but magic bytes indicate {magic_type}"

    if ext in (".html", ".htm") and data:
        smuggling = check_html_smuggling(data)
        if smuggling:
            is_risky = True
            risk_reason = f"HTML smuggling indicators: {smuggling}"

    if ext in (".docm", ".xlsm", ".pptm"):
        is_risky = True
        risk_reason = f"Macro-enabled Office document: {ext}"

    return AttachmentInfo(
        filename=filename,
        content_type=content_type,
        size=size,
        magic_type=magic_type,
        extension=ext,
        type_mismatch=type_mismatch,
        sha256=sha256,
        is_risky=is_risky,
        risk_reason=risk_reason,
    )


def detect_magic_type(data: bytes) -> str:
    """Detect file type from magic bytes, with optional python-magic fallback."""
    try:
        import magic
        result = magic.from_buffer(data, mime=True)
        if result:
            return result
    except (ImportError, Exception):
        pass

    return _detect_magic_manual(data)


def _detect_magic_manual(data: bytes) -> str:
    """Manual magic byte detection for common file types."""
    if len(data) < 2:
        return "unknown"

    for signature, file_type in MAGIC_SIGNATURES:
        if data[:len(signature)] == signature:
            return file_type

    try:
        text = data[:512].decode("utf-8", errors="strict")
        if "<html" in text.lower() or "<!doctype html" in text.lower():
            return "text/html"
        if text.strip().startswith(("{", "[")):
            return "application/json"
        if text.strip().startswith("<?xml"):
            return "application/xml"
    except (UnicodeDecodeError, ValueError):
        pass

    return "unknown"


def _get_extension(filename: str) -> str:
    """Extract lowercase file extension."""
    if "." in filename:
        return "." + filename.rsplit(".", 1)[-1].lower()
    return ""


def _check_type_mismatch(ext: str, magic_type: str) -> bool:
    """Check if detected magic type conflicts with file extension."""
    if not ext or magic_type == "unknown":
        return False

    expected_types = EXTENSION_TYPE_MAP.get(ext)
    if expected_types is None:
        return False

    return magic_type not in expected_types


def check_html_smuggling(data: bytes) -> str:
    """Check HTML content for smuggling indicators."""
    try:
        text = data.decode("utf-8", errors="replace")
    except Exception:
        return ""

    found: list[str] = []
    for pattern in HTML_SMUGGLING_PATTERNS:
        if pattern.search(text):
            found.append(pattern.pattern.split(r"\s")[0].replace("\\", ""))

    if len(found) >= 2:
        return ", ".join(found[:3])

    return ""
