"""Generate terminal, Markdown, and HTML reports."""

from __future__ import annotations

import html
import os
from datetime import datetime, timezone
from pathlib import Path

from .charts import auth_badges_svg, gauge_svg, ioc_summary_cards_svg
from .models import AnalysisReport

SEVERITY_COLORS = {
    "critical": "#ff4444",
    "high": "#ff8800",
    "medium": "#ffcc00",
    "low": "#44cc44",
}


def print_terminal_report(report: AnalysisReport) -> str:
    """Generate a terminal-friendly summary string."""
    lines: list[str] = []
    lines.append("")
    lines.append("=" * 60)
    lines.append("  PHISH-ANALYZER REPORT")
    lines.append("=" * 60)
    lines.append("")

    lines.append(f"  Subject:  {report.email.subject}")
    lines.append(f"  From:     {report.email.from_display} <{report.email.from_addr}>")
    lines.append(f"  To:       {', '.join(report.email.to_addrs)}")
    lines.append(f"  Date:     {report.email.date or 'unknown'}")
    lines.append("")

    rs = report.risk_score
    lines.append(f"  RISK SCORE: {rs.score}/100 ({rs.severity.upper()})")
    lines.append("")

    if rs.reasons:
        lines.append("  Findings:")
        for reason in rs.reasons:
            lines.append(f"    [-] {reason}")
        lines.append("")

    ha = report.header_analysis
    lines.append("  Authentication:")
    lines.append(f"    SPF:   {ha.spf_result}")
    lines.append(f"    DKIM:  {ha.dkim_result}")
    lines.append(f"    DMARC: {ha.dmarc_result}")

    if ha.auth_warnings:
        lines.append("")
        lines.append("  Warnings:")
        for w in ha.auth_warnings:
            lines.append(f"    [!] {w}")

    if report.urls:
        lines.append("")
        lines.append(f"  URLs found: {len(report.urls)}")
        for u in report.urls[:10]:
            tag = ""
            if u.is_safe_link:
                tag = " [Safe Link]"
            if u.is_shortened:
                tag = " [Shortener]"
            lines.append(f"    {u.defanged}{tag}")

    if report.attachments:
        lines.append("")
        lines.append(f"  Attachments: {len(report.attachments)}")
        for att in report.attachments:
            risk_tag = " [RISKY]" if att.is_risky else ""
            lines.append(f"    {att.filename} ({att.size} bytes, {att.magic_type}){risk_tag}")

    if report.iocs:
        lines.append("")
        lines.append(f"  IOCs extracted: {len(report.iocs)}")

    if rs.mitre_techniques:
        lines.append("")
        lines.append(f"  MITRE ATT&CK: {', '.join(rs.mitre_techniques)}")

    lines.append("")
    lines.append("=" * 60)
    return "\n".join(lines)


def generate_markdown_report(report: AnalysisReport) -> str:
    """Generate a Markdown report."""
    lines: list[str] = []
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    lines.append("# Phishing Email Analysis Report")
    lines.append("")
    lines.append(f"**Generated:** {now}")
    lines.append("")

    lines.append("## Email Summary")
    lines.append("")
    lines.append(f"| Field | Value |")
    lines.append(f"| --- | --- |")
    lines.append(f"| Subject | {report.email.subject} |")
    lines.append(f"| From | {report.email.from_display} <{report.email.from_addr}> |")
    lines.append(f"| To | {', '.join(report.email.to_addrs)} |")
    lines.append(f"| Reply-To | {report.email.reply_to or 'same as From'} |")
    lines.append(f"| Date | {report.email.date or 'unknown'} |")
    lines.append(f"| Message-ID | {report.email.message_id} |")
    lines.append("")

    rs = report.risk_score
    lines.append("## Risk Score")
    lines.append("")
    lines.append(f"**{rs.score}/100** -- **{rs.severity.upper()}**")
    lines.append("")

    if rs.reasons:
        lines.append("### Findings")
        lines.append("")
        for reason in rs.reasons:
            lines.append(f"- {reason}")
        lines.append("")

    if rs.mitre_techniques:
        lines.append(f"**MITRE ATT&CK:** {', '.join(rs.mitre_techniques)}")
        lines.append("")

    ha = report.header_analysis
    lines.append("## Authentication Analysis")
    lines.append("")
    lines.append(f"| Check | Result |")
    lines.append(f"| --- | --- |")
    lines.append(f"| SPF | {ha.spf_result} |")
    lines.append(f"| DKIM | {ha.dkim_result} |")
    lines.append(f"| DMARC | {ha.dmarc_result} |")
    lines.append(f"| Reply-To mismatch | {'Yes' if ha.reply_to_mismatch else 'No'} |")
    lines.append(f"| Return-Path mismatch | {'Yes' if ha.return_path_mismatch else 'No'} |")
    lines.append(f"| Display name spoofing | {'Yes' if ha.display_name_spoofing else 'No'} |")
    lines.append(f"| Lookalike domain | {ha.lookalike_domain or 'None detected'} |")
    lines.append(f"| Originating IP | {ha.originating_ip or 'unknown'} |")
    lines.append("")

    if report.urls:
        lines.append("## URLs")
        lines.append("")
        lines.append("| URL (defanged) | Domain | Shortened | Safe Link |")
        lines.append("| --- | --- | --- | --- |")
        for u in report.urls:
            lines.append(
                f"| {u.defanged} | {u.domain} | "
                f"{'Yes' if u.is_shortened else 'No'} | "
                f"{'Yes' if u.is_safe_link else 'No'} |"
            )
        lines.append("")

    if report.attachments:
        lines.append("## Attachments")
        lines.append("")
        lines.append("| Filename | Size | Type (magic) | Extension | Mismatch | Risky | SHA-256 |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for att in report.attachments:
            lines.append(
                f"| {att.filename} | {att.size} | {att.magic_type} | {att.extension} | "
                f"{'Yes' if att.type_mismatch else 'No'} | "
                f"{'Yes' if att.is_risky else 'No'} | `{att.sha256[:16]}...` |"
            )
        lines.append("")

    if report.iocs:
        lines.append("## Indicators of Compromise")
        lines.append("")
        lines.append("| Type | Value (defanged) | Context |")
        lines.append("| --- | --- | --- |")
        for ioc in report.iocs:
            lines.append(f"| {ioc.type} | {ioc.defanged} | {ioc.context} |")
        lines.append("")

    if report.enrichments:
        lines.append("## Enrichment Results")
        lines.append("")
        for er in report.enrichments:
            status = "MALICIOUS" if er.is_malicious else "clean"
            lines.append(f"- **{er.source}** -- {er.indicator}: {status}")
        lines.append("")

    return "\n".join(lines)


def generate_html_report(report: AnalysisReport) -> str:
    """Generate a styled HTML report."""
    rs = report.risk_score
    ha = report.header_analysis
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    color = SEVERITY_COLORS.get(rs.severity, "#888888")

    h = html.escape

    urls_rows = ""
    for u in report.urls:
        tag = ""
        if u.is_safe_link:
            tag = ' <span class="tag">Safe Link</span>'
        if u.is_shortened:
            tag = ' <span class="tag warn">Shortener</span>'
        urls_rows += f"<tr><td>{h(u.defanged)}{tag}</td><td>{h(u.domain)}</td></tr>\n"

    att_rows = ""
    for att in report.attachments:
        risk_cls = ' class="risk"' if att.is_risky else ""
        att_rows += (
            f"<tr{risk_cls}><td>{h(att.filename)}</td><td>{att.size}</td>"
            f"<td>{h(att.magic_type)}</td><td>{h(att.extension)}</td>"
            f"<td>{'Yes' if att.type_mismatch else 'No'}</td>"
            f"<td>{h(att.risk_reason or 'None')}</td>"
            f"<td><code>{h(att.sha256[:32])}...</code></td></tr>\n"
        )

    ioc_rows = ""
    for ioc in report.iocs:
        ioc_rows += (
            f"<tr><td>{h(ioc.type)}</td>"
            f"<td><code>{h(ioc.defanged)}</code></td>"
            f"<td>{h(ioc.context)}</td></tr>\n"
        )

    warnings_html = ""
    if ha.auth_warnings:
        items = "".join(f"<li>{h(w)}</li>" for w in ha.auth_warnings)
        warnings_html = f'<div class="warnings"><strong>Warnings:</strong><ul>{items}</ul></div>'

    reasons_html = ""
    if rs.reasons:
        items = "".join(f"<li>{h(r)}</li>" for r in rs.reasons)
        reasons_html = f"<ul>{items}</ul>"

    techniques_html = ""
    if rs.mitre_techniques:
        techniques_html = f'<p class="mitre">MITRE ATT&CK: {h(", ".join(rs.mitre_techniques))}</p>'

    enrichment_html = ""
    if report.enrichments:
        rows = ""
        for er in report.enrichments:
            status_cls = "malicious" if er.is_malicious else "clean"
            status_text = "MALICIOUS" if er.is_malicious else "Clean"
            rows += (
                f'<tr><td>{h(er.source)}</td><td>{h(er.indicator)}</td>'
                f'<td class="{status_cls}">{status_text}</td></tr>\n'
            )
        enrichment_html = f"""
        <h2>Enrichment Results</h2>
        <table><thead><tr><th>Source</th><th>Indicator</th><th>Status</th></tr></thead>
        <tbody>{rows}</tbody></table>"""

    gauge = gauge_svg(rs.score, label=rs.severity.upper())
    auth_badges = auth_badges_svg(ha.spf_result, ha.dkim_result, ha.dmarc_result)

    ioc_types: dict[str, int] = {}
    for ioc in report.iocs:
        ioc_types[ioc.type] = ioc_types.get(ioc.type, 0) + 1
    ioc_cards = ioc_summary_cards_svg(
        urls=ioc_types.get("url", 0),
        domains=ioc_types.get("domain", 0),
        ips=ioc_types.get("ip", 0),
        hashes=ioc_types.get("sha256", 0) + ioc_types.get("hash", 0),
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Phish Analysis Report</title>
<style>
*{{margin:0;padding:0;box-sizing:border-box}}
body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;
background:#0d1117;color:#c9d1d9;padding:2rem;line-height:1.6}}
.container{{max-width:960px;margin:0 auto}}
h1{{color:#58a6ff;margin-bottom:0.5rem}}
h2{{color:#8b949e;margin:1.5rem 0 0.75rem;border-bottom:1px solid #21262d;padding-bottom:0.5rem}}
.meta{{color:#8b949e;margin-bottom:1.5rem}}
.score-box{{background:#161b22;border:2px solid {color};border-radius:8px;padding:1.5rem;margin:1rem 0;text-align:center}}
.score-num{{font-size:3rem;font-weight:bold;color:{color}}}
.score-sev{{font-size:1.2rem;color:{color};text-transform:uppercase}}
table{{width:100%;border-collapse:collapse;margin:0.75rem 0}}
th,td{{text-align:left;padding:0.5rem 0.75rem;border-bottom:1px solid #21262d}}
th{{background:#161b22;color:#8b949e;font-weight:600}}
tr:hover{{background:#161b22}}
tr.risk{{background:#2d1b1b}}
code{{background:#161b22;padding:0.15rem 0.4rem;border-radius:3px;font-size:0.85em}}
.tag{{background:#1f6feb33;color:#58a6ff;padding:0.1rem 0.4rem;border-radius:3px;font-size:0.8em}}
.tag.warn{{background:#d2992233;color:#d29922}}
.warnings{{background:#2d1b1b;border-left:3px solid #ff4444;padding:0.75rem 1rem;margin:0.75rem 0;border-radius:4px}}
.warnings ul{{margin-left:1.5rem;margin-top:0.25rem}}
.mitre{{color:#a5d6ff;margin-top:0.5rem}}
ul{{margin-left:1.5rem;margin-top:0.5rem}}
li{{margin-bottom:0.25rem}}
.malicious{{color:#ff4444;font-weight:bold}}
.clean{{color:#44cc44}}
</style>
</head>
<body>
<div class="container">
<h1>Phishing Email Analysis Report</h1>
<p class="meta">Generated: {now}</p>

<h2>Email Summary</h2>
<table>
<tr><th>Subject</th><td>{h(report.email.subject)}</td></tr>
<tr><th>From</th><td>{h(report.email.from_display)} &lt;{h(report.email.from_addr)}&gt;</td></tr>
<tr><th>To</th><td>{h(', '.join(report.email.to_addrs))}</td></tr>
<tr><th>Reply-To</th><td>{h(report.email.reply_to or 'same as From')}</td></tr>
<tr><th>Return-Path</th><td>{h(report.email.return_path or 'same as From')}</td></tr>
<tr><th>Date</th><td>{h(str(report.email.date or 'unknown'))}</td></tr>
<tr><th>Message-ID</th><td><code>{h(report.email.message_id)}</code></td></tr>
</table>

<h2>Risk Score</h2>
<div class="score-box" style="display:flex;align-items:center;gap:2rem;flex-wrap:wrap;">
<div>{gauge}</div>
<div style="flex:1;min-width:200px;">
<div class="score-sev">{rs.severity}</div>
{reasons_html}
{techniques_html}
</div>
</div>

<h2>IOC Summary</h2>
<div style="margin:1rem 0;">{ioc_cards}</div>

<h2>Authentication</h2>
<div style="margin:0.75rem 0 1rem;">{auth_badges}</div>
<table>
<tr><th>SPF</th><td>{h(ha.spf_result)}</td></tr>
<tr><th>DKIM</th><td>{h(ha.dkim_result)}</td></tr>
<tr><th>DMARC</th><td>{h(ha.dmarc_result)}</td></tr>
<tr><th>Reply-To mismatch</th><td>{'Yes' if ha.reply_to_mismatch else 'No'}</td></tr>
<tr><th>Return-Path mismatch</th><td>{'Yes' if ha.return_path_mismatch else 'No'}</td></tr>
<tr><th>Display name spoofing</th><td>{'Yes' if ha.display_name_spoofing else 'No'}</td></tr>
<tr><th>Lookalike domain</th><td>{h(ha.lookalike_domain or 'None detected')}</td></tr>
<tr><th>Originating IP</th><td>{h(ha.originating_ip or 'unknown')}</td></tr>
</table>
{warnings_html}

<h2>URLs ({len(report.urls)})</h2>
<table><thead><tr><th>URL (defanged)</th><th>Domain</th></tr></thead>
<tbody>{urls_rows if urls_rows else '<tr><td colspan="2">No URLs found</td></tr>'}</tbody></table>

<h2>Attachments ({len(report.attachments)})</h2>
<table><thead><tr><th>Filename</th><th>Size</th><th>Type (magic)</th><th>Extension</th><th>Mismatch</th><th>Risk</th><th>SHA-256</th></tr></thead>
<tbody>{att_rows if att_rows else '<tr><td colspan="7">No attachments</td></tr>'}</tbody></table>

<h2>IOCs ({len(report.iocs)})</h2>
<table><thead><tr><th>Type</th><th>Value (defanged)</th><th>Context</th></tr></thead>
<tbody>{ioc_rows if ioc_rows else '<tr><td colspan="3">No IOCs extracted</td></tr>'}</tbody></table>

{enrichment_html}

</div>
</body>
</html>"""


def generate_batch_summary_html(
    reports: list[AnalysisReport],
    clusters: list | None = None,
) -> str:
    """Generate an HTML batch summary with executive overview."""
    from collections import Counter

    h = html.escape
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    total = len(reports)
    severity_counts = Counter(r.risk_score.severity for r in reports)
    avg_score = sum(r.risk_score.score for r in reports) / total if total else 0
    high_risk = severity_counts.get("high", 0) + severity_counts.get("critical", 0)

    all_domains: Counter[str] = Counter()
    all_ioc_types: Counter[str] = Counter()
    for r in reports:
        for url in r.urls:
            if url.domain:
                all_domains[url.domain] += 1
        for ioc in r.iocs:
            all_ioc_types[ioc.type] += 1

    # Executive summary
    if high_risk > total * 0.5:
        risk_assessment = "HIGH -- majority of emails are high-risk phishing attempts"
        recommended_action = "Block sender domains at mail gateway, extract IOCs for SIEM correlation, escalate to incident response"
    elif high_risk > 0:
        risk_assessment = "MODERATE -- some high-risk emails detected among the batch"
        recommended_action = "Quarantine flagged emails, block malicious domains, alert affected users"
    else:
        risk_assessment = "LOW -- no high-risk phishing detected in this batch"
        recommended_action = "Continue monitoring, review medium-risk emails for false positives"

    email_rows = ""
    for r in sorted(reports, key=lambda x: x.risk_score.score, reverse=True):
        sev = r.risk_score.severity
        color = SEVERITY_COLORS.get(sev, "#888")
        email_rows += (
            f'<tr><td>{h(r.email.subject[:60])}</td>'
            f'<td>{h(r.email.from_addr)}</td>'
            f'<td style="color:{color};font-weight:bold">{r.risk_score.score}</td>'
            f'<td style="color:{color}">{sev.upper()}</td>'
            f'<td>{len(r.iocs)}</td>'
            f'<td>{len(r.urls)}</td></tr>\n'
        )

    cluster_html = ""
    if clusters:
        cluster_rows = ""
        for c in clusters:
            cluster_rows += (
                f'<tr><td>Campaign {c.cluster_id + 1}</td>'
                f'<td>{h(c.label[:50])}</td>'
                f'<td>{c.size}</td>'
                f'<td>{h(c.common_sender_domain or "varied")}</td>'
                f'<td>{h(", ".join(c.common_url_domains[:3]) or "varied")}</td></tr>\n'
            )
        cluster_html = f"""
        <h2>Campaign Clusters</h2>
        <table><thead><tr><th>ID</th><th>Label</th><th>Emails</th><th>Sender Domain</th><th>URL Domains</th></tr></thead>
        <tbody>{cluster_rows}</tbody></table>"""

    top_domains_html = ""
    if all_domains:
        rows = "".join(
            f"<tr><td>{h(d)}</td><td>{c}</td></tr>"
            for d, c in all_domains.most_common(10)
        )
        top_domains_html = f"""
        <h2>Top URL Domains</h2>
        <table><thead><tr><th>Domain</th><th>Occurrences</th></tr></thead>
        <tbody>{rows}</tbody></table>"""

    sev_bar_svg = _severity_bar_svg(severity_counts, total)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"><title>Phish Analyzer - Batch Summary</title>
<style>
*{{margin:0;padding:0;box-sizing:border-box}}
body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#0d1117;color:#c9d1d9;padding:2rem;line-height:1.6}}
.container{{max-width:1000px;margin:0 auto}}
h1{{color:#58a6ff;margin-bottom:0.5rem}}
h2{{color:#8b949e;margin:1.5rem 0 0.75rem;border-bottom:1px solid #21262d;padding-bottom:0.5rem}}
.meta{{color:#8b949e;margin-bottom:1.5rem}}
.exec-box{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:1.5rem;margin:1rem 0}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:1rem 0}}
.card{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:1rem;text-align:center}}
.card .num{{font-size:1.8em;font-weight:bold;color:#58a6ff}}
.card .lbl{{color:#8b949e;font-size:0.85em}}
table{{width:100%;border-collapse:collapse;margin:0.75rem 0}}
th,td{{text-align:left;padding:0.5rem 0.75rem;border-bottom:1px solid #21262d}}
th{{background:#161b22;color:#8b949e;font-weight:600;font-size:0.85em}}
tr:hover{{background:#161b22}}
.risk-high{{color:#ff4444}} .risk-med{{color:#ffcc00}} .risk-low{{color:#44cc44}}
</style>
</head>
<body>
<div class="container">
<h1>Batch Phishing Analysis Summary</h1>
<p class="meta">Generated: {now} -- {total} emails analyzed</p>

<div class="exec-box">
<h2 style="border:none;margin-top:0">Executive Summary</h2>
<p><strong>Risk Assessment:</strong> {risk_assessment}</p>
<p><strong>Recommended Action:</strong> {recommended_action}</p>
<p><strong>Average Risk Score:</strong> {avg_score:.0f}/100</p>
</div>

<div class="cards">
<div class="card"><div class="num">{total}</div><div class="lbl">Emails Analyzed</div></div>
<div class="card"><div class="num risk-high">{high_risk}</div><div class="lbl">High/Critical</div></div>
<div class="card"><div class="num">{severity_counts.get("medium", 0)}</div><div class="lbl">Medium</div></div>
<div class="card"><div class="num risk-low">{severity_counts.get("low", 0)}</div><div class="lbl">Low</div></div>
<div class="card"><div class="num">{sum(all_ioc_types.values())}</div><div class="lbl">Total IOCs</div></div>
</div>

<h2>Severity Distribution</h2>
<div style="margin:0.75rem 0">{sev_bar_svg}</div>

{cluster_html}

<h2>All Emails (by risk)</h2>
<table><thead><tr><th>Subject</th><th>From</th><th>Score</th><th>Severity</th><th>IOCs</th><th>URLs</th></tr></thead>
<tbody>{email_rows}</tbody></table>

{top_domains_html}

</div></body></html>"""


def _severity_bar_svg(counts: Counter, total: int) -> str:
    """Build a horizontal severity distribution bar."""
    if total == 0:
        return ""
    width = 500
    colors = {"critical": "#ff4444", "high": "#ff8800", "medium": "#ffcc00", "low": "#44cc44"}

    bars = []
    x = 0
    for sev in ["critical", "high", "medium", "low"]:
        count = counts.get(sev, 0)
        if count == 0:
            continue
        w = int((count / total) * width)
        if w < 1:
            w = 1
        color = colors.get(sev, "#888")
        bars.append(
            f'<rect x="{x}" y="0" width="{w}" height="28" fill="{color}" rx="3"/>'
            f'<text x="{x + w // 2}" y="18" fill="#fff" font-size="11" text-anchor="middle" '
            f'font-family="monospace">{sev} ({count})</text>'
        )
        x += w

    return (
        f'<svg width="{width}" height="28" xmlns="http://www.w3.org/2000/svg">'
        + "".join(bars) + "</svg>"
    )


def write_reports(
    report: AnalysisReport,
    output_dir: str,
    formats: list[str],
) -> list[str]:
    """Write report files to output directory. Returns list of written file paths."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    written: list[str] = []

    if "html" in formats:
        path = out / "report.html"
        path.write_text(generate_html_report(report), encoding="utf-8")
        written.append(str(path))

    if "md" in formats:
        path = out / "report.md"
        path.write_text(generate_markdown_report(report), encoding="utf-8")
        written.append(str(path))

    if "terminal" in formats:
        text = print_terminal_report(report)
        print(text)

    return written
