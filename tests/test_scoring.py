"""Tests for risk scoring engine."""

from phish_analyzer.models import (
    AnalysisReport,
    AttachmentInfo,
    HeaderAnalysis,
    IOC,
    URLInfo,
)
from phish_analyzer.scoring import calculate_risk


def test_clean_email_low_score() -> None:
    report = AnalysisReport()
    score = calculate_risk(report)
    assert score.score == 0
    assert score.severity == "low"


def test_spf_fail_adds_points() -> None:
    report = AnalysisReport(
        header_analysis=HeaderAnalysis(spf_result="fail")
    )
    score = calculate_risk(report)
    assert score.score >= 20
    assert any("SPF" in r for r in score.reasons)


def test_full_auth_failure_high_score() -> None:
    report = AnalysisReport(
        header_analysis=HeaderAnalysis(
            spf_result="fail",
            dkim_result="fail",
            dmarc_result="fail",
        )
    )
    score = calculate_risk(report)
    assert score.score >= 55
    assert score.severity in ("high", "critical")


def test_display_name_spoofing() -> None:
    report = AnalysisReport(
        header_analysis=HeaderAnalysis(display_name_spoofing=True)
    )
    score = calculate_risk(report)
    assert score.score >= 20


def test_lookalike_domain() -> None:
    report = AnalysisReport(
        header_analysis=HeaderAnalysis(lookalike_domain="microsoft.com")
    )
    score = calculate_risk(report)
    assert score.score >= 25


def test_risky_attachment() -> None:
    report = AnalysisReport(
        attachments=[AttachmentInfo(filename="bad.exe", is_risky=True, risk_reason="Risky file extension: .exe")]
    )
    score = calculate_risk(report)
    assert score.score >= 20
    assert "T1566.001" in score.mitre_techniques


def test_url_shortener() -> None:
    report = AnalysisReport(
        urls=[URLInfo(original_url="https://bit.ly/abc", domain="bit.ly", is_shortened=True, defanged="hxxps://bit[.]ly/abc")]
    )
    score = calculate_risk(report)
    assert score.score >= 5
    assert "T1566.002" in score.mitre_techniques


def test_score_capped_at_100() -> None:
    report = AnalysisReport(
        header_analysis=HeaderAnalysis(
            spf_result="fail",
            dkim_result="fail",
            dmarc_result="fail",
            reply_to_mismatch=True,
            return_path_mismatch=True,
            display_name_spoofing=True,
            lookalike_domain="paypal.com",
        ),
        attachments=[
            AttachmentInfo(filename="bad.docm", is_risky=True, risk_reason="Macro-enabled Office document: .docm"),
        ],
        iocs=[IOC(type="url"), IOC(type="domain"), IOC(type="ip"), IOC(type="hash")],
    )
    score = calculate_risk(report)
    assert score.score == 100
    assert score.severity == "critical"


def test_severity_medium() -> None:
    report = AnalysisReport(
        header_analysis=HeaderAnalysis(spf_result="fail", reply_to_mismatch=True)
    )
    score = calculate_risk(report)
    assert score.severity == "medium"
