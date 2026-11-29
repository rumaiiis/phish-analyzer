"""Tests for report generators."""

from pathlib import Path

from phish_analyzer.models import (
    AnalysisReport,
    AttachmentInfo,
    EmailMessage,
    HeaderAnalysis,
    IOC,
    RiskScore,
    URLInfo,
)
from phish_analyzer.reporter import (
    generate_html_report,
    generate_markdown_report,
    print_terminal_report,
    write_reports,
)


def _make_report() -> AnalysisReport:
    return AnalysisReport(
        email=EmailMessage(
            subject="Test Phish",
            from_addr="bad@evil.test",
            from_display="Fake Name",
            to_addrs=["victim@example.com"],
            message_id="<test@test>",
        ),
        header_analysis=HeaderAnalysis(spf_result="fail"),
        urls=[URLInfo(original_url="https://evil.test", defanged="hxxps://evil[.]test", domain="evil.test")],
        attachments=[AttachmentInfo(filename="bad.exe", size=1024, magic_type="application/x-dosexec", is_risky=True)],
        iocs=[IOC(type="url", value="https://evil.test", defanged="hxxps://evil[.]test", context="body")],
        risk_score=RiskScore(score=75, severity="high", reasons=["SPF fail"], mitre_techniques=["T1566.002"]),
    )


def test_terminal_report_contains_key_info() -> None:
    text = print_terminal_report(_make_report())
    assert "Test Phish" in text
    assert "75/100" in text
    assert "HIGH" in text


def test_markdown_report_contains_tables() -> None:
    md = generate_markdown_report(_make_report())
    assert "| Field | Value |" in md
    assert "SPF" in md
    assert "T1566.002" in md


def test_html_report_valid_structure() -> None:
    html = generate_html_report(_make_report())
    assert "<!DOCTYPE html>" in html
    assert "75/100" in html
    assert "evil.test" in html
    assert "bad.exe" in html


def test_html_report_escapes_special_chars() -> None:
    report = _make_report()
    report.email.subject = '<script>alert("xss")</script>'
    html = generate_html_report(report)
    assert "<script>" not in html
    assert "&lt;script&gt;" in html


def test_write_reports_creates_files(tmp_path: Path) -> None:
    report = _make_report()
    written = write_reports(report, str(tmp_path), ["html", "md"])
    assert len(written) == 2
    assert (tmp_path / "report.html").exists()
    assert (tmp_path / "report.md").exists()


def test_write_reports_html_only(tmp_path: Path) -> None:
    report = _make_report()
    written = write_reports(report, str(tmp_path), ["html"])
    assert len(written) == 1
    assert (tmp_path / "report.html").exists()
