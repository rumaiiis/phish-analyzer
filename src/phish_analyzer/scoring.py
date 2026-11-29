"""Risk scoring engine for email analysis."""

from __future__ import annotations

from .models import AnalysisReport, RiskScore


def calculate_risk(report: AnalysisReport) -> RiskScore:
    """Calculate a composite risk score from analysis results."""
    score = 0
    reasons: list[str] = []
    techniques: set[str] = set()

    ha = report.header_analysis

    if ha.spf_result in ("fail", "softfail"):
        score += 20
        reasons.append(f"SPF {ha.spf_result}")

    if ha.dkim_result == "fail":
        score += 15
        reasons.append("DKIM fail")

    if ha.dmarc_result == "fail":
        score += 20
        reasons.append("DMARC fail")

    if ha.reply_to_mismatch:
        score += 15
        reasons.append("Reply-To domain differs from sender")

    if ha.return_path_mismatch:
        score += 10
        reasons.append("Return-Path domain differs from sender")

    if ha.display_name_spoofing:
        score += 20
        reasons.append("Display name spoofing detected")

    if ha.lookalike_domain:
        score += 25
        reasons.append(f"Lookalike domain (may impersonate {ha.lookalike_domain})")

    has_urls = False
    for url_info in report.urls:
        if url_info.is_shortened:
            score += 5
            reasons.append(f"URL shortener: {url_info.domain}")
        if url_info.is_safe_link and url_info.unwrapped_url:
            has_urls = True
        elif not url_info.is_safe_link:
            has_urls = True

    if has_urls:
        techniques.add("T1566.002")

    has_risky_attachment = False
    has_macro = False
    has_smuggling = False
    has_mismatch = False

    for att in report.attachments:
        if att.is_risky:
            if att.risk_reason and "Macro-enabled" in att.risk_reason:
                if not has_macro:
                    score += 20
                    reasons.append(f"Macro-enabled document: {att.filename}")
                    has_macro = True
            elif att.risk_reason and "HTML smuggling" in att.risk_reason:
                if not has_smuggling:
                    score += 25
                    reasons.append(f"HTML smuggling indicators in {att.filename}")
                    has_smuggling = True
            elif att.type_mismatch:
                if not has_mismatch:
                    score += 15
                    reasons.append(f"File type mismatch: {att.filename}")
                    has_mismatch = True
            elif not has_risky_attachment:
                score += 20
                reasons.append(f"Risky attachment type: {att.filename}")
                has_risky_attachment = True

        if att.filename:
            techniques.add("T1566.001")

    ioc_types = set()
    for ioc in report.iocs:
        ioc_types.add(ioc.type)
    if len(ioc_types) >= 3:
        score += 10
        reasons.append(f"Multiple IOC types present ({len(ioc_types)} types)")

    score = min(score, 100)

    if not techniques and has_urls:
        techniques.add("T1566.002")
    if not techniques and report.attachments:
        techniques.add("T1566.001")

    severity = _score_to_severity(score)

    return RiskScore(
        score=score,
        severity=severity,
        reasons=reasons,
        mitre_techniques=sorted(techniques),
    )


def _score_to_severity(score: int) -> str:
    """Map numeric score to severity label."""
    if score >= 76:
        return "critical"
    elif score >= 51:
        return "high"
    elif score >= 26:
        return "medium"
    else:
        return "low"
