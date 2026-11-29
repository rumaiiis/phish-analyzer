"""Tests for IOC extractor."""

import json

from phish_analyzer.ioc_extractor import export_csv, export_stix, extract_iocs
from phish_analyzer.models import (
    AnalysisReport,
    AttachmentInfo,
    EmailMessage,
    HeaderAnalysis,
    URLInfo,
)


def _make_report() -> AnalysisReport:
    return AnalysisReport(
        email=EmailMessage(
            from_addr="attacker@evil-domain.test",
            reply_to="collector@other-domain.test",
        ),
        header_analysis=HeaderAnalysis(originating_ip="198.51.100.25"),
        urls=[
            URLInfo(
                original_url="https://evil-domain.test/phish",
                defanged="hxxps://evil-domain[.]test/phish",
                domain="evil-domain.test",
            ),
        ],
        attachments=[
            AttachmentInfo(
                filename="payload.exe",
                sha256="a" * 64,
            ),
        ],
    )


def test_extract_iocs_all_types() -> None:
    report = _make_report()
    iocs = extract_iocs(report)
    types = {ioc.type for ioc in iocs}
    assert "url" in types
    assert "domain" in types
    assert "ip" in types
    assert "email" in types
    assert "hash" in types


def test_extract_iocs_deduplication() -> None:
    report = _make_report()
    report.urls.append(URLInfo(
        original_url="https://evil-domain.test/phish",
        defanged="hxxps://evil-domain[.]test/phish",
        domain="evil-domain.test",
    ))
    iocs = extract_iocs(report)
    url_iocs = [i for i in iocs if i.type == "url"]
    assert len(url_iocs) == 1


def test_export_csv_format() -> None:
    report = _make_report()
    iocs = extract_iocs(report)
    csv_text = export_csv(iocs)
    lines = csv_text.strip().splitlines()
    assert lines[0].strip() == "type,value,defanged_value,context"
    assert len(lines) > 1


def test_export_stix_valid_bundle() -> None:
    report = _make_report()
    iocs = extract_iocs(report)
    stix_text = export_stix(iocs, report)
    bundle = json.loads(stix_text)
    assert bundle["type"] == "bundle"
    assert len(bundle["objects"]) == len(iocs)
    for obj in bundle["objects"]:
        assert obj["type"] == "indicator"
        assert obj["spec_version"] == "2.1"
        assert "pattern" in obj


def test_export_stix_hash_pattern() -> None:
    report = _make_report()
    iocs = extract_iocs(report)
    stix_text = export_stix(iocs, report)
    bundle = json.loads(stix_text)
    hash_indicators = [o for o in bundle["objects"] if "SHA-256" in o["pattern"]]
    assert len(hash_indicators) == 1


def test_reply_to_as_separate_ioc() -> None:
    report = _make_report()
    iocs = extract_iocs(report)
    emails = [i for i in iocs if i.type == "email"]
    values = {e.value for e in emails}
    assert "attacker@evil-domain.test" in values
    assert "collector@other-domain.test" in values
