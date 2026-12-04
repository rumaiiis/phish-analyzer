"""Tests for phishing campaign clustering."""

from phish_analyzer.clustering import (
    CampaignCluster,
    _extract_domain,
    _normalize_subject,
    cluster_reports,
    cluster_summary_text,
)
from phish_analyzer.models import AnalysisReport, EmailMessage, URLInfo


def _make_report(from_addr="attacker@evil.test", subject="Click here", urls=None):
    email = EmailMessage(from_addr=from_addr, subject=subject)
    url_list = []
    for u in (urls or []):
        url_list.append(URLInfo(original_url=u, domain=u.split("/")[2] if "/" in u else u))
    return AnalysisReport(email=email, urls=url_list)


def test_extract_domain_basic():
    assert _extract_domain("user@evil.test") == "evil.test"


def test_extract_domain_with_angle_brackets():
    assert _extract_domain("user@phish.test>") == "phish.test"


def test_extract_domain_no_at():
    assert _extract_domain("evil.test") == "evil.test"


def test_normalize_subject_strips_re_fw():
    assert _normalize_subject("RE: FW: Account Alert") == "account alert"


def test_normalize_subject_replaces_tokens():
    result = _normalize_subject("Verify account abcdef01234567890")
    assert "<token>" in result


def test_normalize_subject_replaces_numbers():
    result = _normalize_subject("Invoice 123456 pending")
    assert "<num>" in result


def test_cluster_single_report_returns_empty():
    reports = [_make_report()]
    result = cluster_reports(reports)
    assert result == []


def test_cluster_empty_returns_empty():
    assert cluster_reports([]) == []


def test_cluster_same_domain_groups():
    reports = [
        _make_report("a@evil.test", "Click here"),
        _make_report("b@evil.test", "Click here"),
        _make_report("c@evil.test", "Click here"),
    ]
    clusters = cluster_reports(reports, threshold=0.3)
    assert len(clusters) >= 1
    biggest = max(clusters, key=lambda c: c.size)
    assert biggest.size >= 2


def test_cluster_different_domains_separate():
    reports = [
        _make_report("a@bank.test", "Your account"),
        _make_report("b@lottery.test", "You won"),
    ]
    clusters = cluster_reports(reports, threshold=0.6)
    assert all(c.size <= 1 for c in clusters) or len(clusters) == 2


def test_cluster_shared_urls_groups():
    reports = [
        _make_report("a@one.test", "Subject A", ["http://phish.test/login"]),
        _make_report("b@two.test", "Subject B", ["http://phish.test/login"]),
    ]
    clusters = cluster_reports(reports, url_weight=0.6, threshold=0.5)
    assert len(clusters) >= 1


def test_cluster_confidence_scales_with_size():
    reports = [
        _make_report("a@evil.test", "Click", ["http://c2.test/x"]),
        _make_report("b@evil.test", "Click", ["http://c2.test/x"]),
        _make_report("c@evil.test", "Click", ["http://c2.test/x"]),
    ]
    clusters = cluster_reports(reports, threshold=0.3)
    biggest = max(clusters, key=lambda c: c.size)
    assert biggest.confidence == 0.7


def test_cluster_summary_text_empty():
    assert "No campaign" in cluster_summary_text([])


def test_cluster_summary_text_has_details():
    cluster = CampaignCluster(
        cluster_id=0,
        label="evil.test",
        emails=[_make_report()],
        common_sender_domain="evil.test",
    )
    text = cluster_summary_text([cluster])
    assert "evil.test" in text
    assert "Campaign 1" in text
