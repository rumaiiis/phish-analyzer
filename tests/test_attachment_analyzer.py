"""Tests for attachment analyzer."""

from phish_analyzer.attachment_analyzer import (
    analyse_attachments,
    check_html_smuggling,
    detect_magic_type,
)


def test_detect_magic_pdf() -> None:
    data = b"%PDF-1.4 some content here"
    assert detect_magic_type(data) == "application/pdf"


def test_detect_magic_zip() -> None:
    data = b"PK\x03\x04 zip content"
    assert detect_magic_type(data) == "application/zip"


def test_detect_magic_pe() -> None:
    data = b"MZ\x90\x00 pe content"
    assert detect_magic_type(data) == "application/x-dosexec"


def test_detect_magic_html() -> None:
    data = b"<html><body>hello</body></html>"
    assert detect_magic_type(data) == "text/html"


def test_detect_magic_unknown() -> None:
    data = b"\xff\xfe\x00\x01"
    assert detect_magic_type(data) == "unknown"


def test_risky_extension_flagged() -> None:
    attachments = [{"filename": "payload.exe", "data": b"MZ\x90\x00data", "content_type": "application/octet-stream"}]
    results = analyse_attachments(attachments)
    assert len(results) == 1
    assert results[0].is_risky is True
    assert "exe" in (results[0].risk_reason or "").lower() or "Risky" in (results[0].risk_reason or "")


def test_macro_enabled_flagged() -> None:
    attachments = [{"filename": "doc.docm", "data": b"PK\x03\x04some", "content_type": "application/octet-stream"}]
    results = analyse_attachments(attachments)
    assert len(results) == 1
    assert results[0].is_risky is True
    assert "Macro" in (results[0].risk_reason or "")


def test_type_mismatch_detected() -> None:
    attachments = [{"filename": "image.pdf", "data": b"MZ\x90\x00data", "content_type": "application/octet-stream"}]
    results = analyse_attachments(attachments)
    assert len(results) == 1
    assert results[0].type_mismatch is True


def test_sha256_computed() -> None:
    attachments = [{"filename": "test.txt", "data": b"hello", "content_type": "text/plain"}]
    results = analyse_attachments(attachments)
    assert len(results[0].sha256) == 64


def test_html_smuggling_detection() -> None:
    smuggling_html = b"""
    <script>
    var decoded = atob(encodedData);
    var blob = new Blob([byteArray]);
    var url = URL.createObjectURL(blob);
    var link = document.createElement("a");
    link.download = "malware.exe";
    </script>
    """
    result = check_html_smuggling(smuggling_html)
    assert result != ""


def test_html_smuggling_clean() -> None:
    clean_html = b"<html><body><p>Normal content</p></body></html>"
    result = check_html_smuggling(clean_html)
    assert result == ""
