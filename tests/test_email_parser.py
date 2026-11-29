"""Tests for email parser."""

from pathlib import Path

from phish_analyzer.email_parser import parse_email_file


def test_parse_spf_fail_basic_fields(sample_spf_fail: Path) -> None:
    msg = parse_email_file(sample_spf_fail)
    assert msg.from_addr == "security@examplebank.example"
    assert msg.subject == "Urgent: Verify Your Account"
    assert "victim@example.com" in msg.to_addrs


def test_parse_spf_fail_return_path(sample_spf_fail: Path) -> None:
    msg = parse_email_file(sample_spf_fail)
    assert msg.return_path == "bounce@evil-domain.test"


def test_parse_spoofed_display_name(sample_spoofed_display: Path) -> None:
    msg = parse_email_file(sample_spoofed_display)
    assert "admin@corp.example" in msg.from_display
    assert msg.from_addr == "attacker@evil-domain.test"
    assert msg.reply_to == "reply-collector@different-domain.test"


def test_parse_safe_links_multipart(sample_safe_links: Path) -> None:
    msg = parse_email_file(sample_safe_links)
    assert msg.body_text != ""
    assert msg.body_html != ""
    assert "safelinks" in msg.body_html.lower() or "safelinks" in msg.body_text.lower()


def test_parse_macro_attachment(sample_macro: Path) -> None:
    msg = parse_email_file(sample_macro)
    assert len(msg.attachments) == 1
    att = msg.attachments[0]
    assert att["filename"] == "invoice_4832.docm"
    assert len(att["data"]) > 0
    assert len(att["sha256"]) == 64


def test_parse_smuggling_attachment(sample_smuggling: Path) -> None:
    msg = parse_email_file(sample_smuggling)
    assert len(msg.attachments) == 1
    att = msg.attachments[0]
    assert att["filename"] == "Q4_Report_2026.html"
    assert b"Blob" in att["data"] or b"blob" in att["data"]


def test_parse_unsupported_extension(tmp_path: Path) -> None:
    fake = tmp_path / "test.txt"
    fake.write_text("not an email")
    try:
        parse_email_file(fake)
        assert False, "Should have raised ValueError"
    except ValueError as e:
        assert "Unsupported" in str(e)
