"""Tests for header analyzer."""

from pathlib import Path

from phish_analyzer.email_parser import parse_email_file
from phish_analyzer.header_analyzer import analyse_headers, detect_lookalike


def test_spf_fail_detected(sample_spf_fail: Path) -> None:
    msg = parse_email_file(sample_spf_fail)
    analysis = analyse_headers(msg)
    assert analysis.spf_result == "fail"
    assert analysis.dmarc_result == "fail"


def test_return_path_mismatch(sample_spf_fail: Path) -> None:
    msg = parse_email_file(sample_spf_fail)
    analysis = analyse_headers(msg)
    assert analysis.return_path_mismatch is True


def test_display_name_spoofing(sample_spoofed_display: Path) -> None:
    msg = parse_email_file(sample_spoofed_display)
    analysis = analyse_headers(msg)
    assert analysis.display_name_spoofing is True


def test_reply_to_mismatch(sample_spoofed_display: Path) -> None:
    msg = parse_email_file(sample_spoofed_display)
    analysis = analyse_headers(msg)
    assert analysis.reply_to_mismatch is True


def test_auth_warnings_populated(sample_spf_fail: Path) -> None:
    msg = parse_email_file(sample_spf_fail)
    analysis = analyse_headers(msg)
    assert len(analysis.auth_warnings) > 0
    assert any("SPF" in w for w in analysis.auth_warnings)


def test_originating_ip_extracted(sample_spf_fail: Path) -> None:
    msg = parse_email_file(sample_spf_fail)
    analysis = analyse_headers(msg)
    assert analysis.originating_ip == "198.51.100.25"


def test_lookalike_domain_microsoft() -> None:
    result = detect_lookalike("rnicrosoft.com")
    assert result == "microsoft.com"


def test_lookalike_domain_paypal() -> None:
    result = detect_lookalike("paypa1.com")
    assert result == "paypal.com"


def test_lookalike_domain_clean() -> None:
    result = detect_lookalike("totally-different.test")
    assert result is None
