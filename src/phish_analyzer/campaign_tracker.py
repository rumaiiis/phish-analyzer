"""Phishing campaign tracking -- correlates emails into campaigns by infrastructure and content."""

from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Optional

from .models import AnalysisReport


@dataclass
class Campaign:
    campaign_id: str
    emails: list[AnalysisReport] = field(default_factory=list)
    shared_domains: list[str] = field(default_factory=list)
    shared_ips: list[str] = field(default_factory=list)
    subject_pattern: str = ""
    sender_pattern: str = ""
    avg_risk_score: float = 0.0
    first_seen: str = ""
    last_seen: str = ""

    @property
    def size(self) -> int:
        return len(self.emails)


@dataclass
class CampaignReport:
    total_emails: int
    total_campaigns: int
    unclustered: int
    campaigns: list[Campaign]


def _extract_domains_from_report(report: AnalysisReport) -> set[str]:
    domains = set()
    for url in report.urls:
        if url.domain:
            domains.add(url.domain.lower())
    return domains


def _extract_sender_domain(report: AnalysisReport) -> str:
    addr = report.email.from_addr
    if "@" in addr:
        return addr.split("@")[1].lower()
    return ""


def _content_fingerprint(report: AnalysisReport) -> str:
    text = report.email.body_text or report.email.body_html or ""
    text = re.sub(r"\s+", " ", text.lower().strip())
    text = re.sub(r"https?://\S+", "[URL]", text)
    text = re.sub(r"\S+@\S+", "[EMAIL]", text)
    return hashlib.md5(text.encode()).hexdigest()[:12]


def _subject_fingerprint(subject: str) -> str:
    normalized = re.sub(r"\d+", "N", subject.lower().strip())
    normalized = re.sub(r"[^\w\s]", "", normalized)
    return hashlib.md5(normalized.encode()).hexdigest()[:8]


def track_campaigns(
    reports: list[AnalysisReport],
    domain_threshold: float = 0.5,
) -> CampaignReport:
    if not reports:
        return CampaignReport(0, 0, 0, [])

    by_sender_domain: dict[str, list[int]] = defaultdict(list)
    by_subject_fp: dict[str, list[int]] = defaultdict(list)
    by_content_fp: dict[str, list[int]] = defaultdict(list)
    by_url_domain: dict[str, list[int]] = defaultdict(list)

    for idx, report in enumerate(reports):
        sender_domain = _extract_sender_domain(report)
        if sender_domain:
            by_sender_domain[sender_domain].append(idx)

        subj_fp = _subject_fingerprint(report.email.subject)
        by_subject_fp[subj_fp].append(idx)

        content_fp = _content_fingerprint(report)
        by_content_fp[content_fp].append(idx)

        for domain in _extract_domains_from_report(report):
            by_url_domain[domain].append(idx)

    adjacency: dict[int, set[int]] = defaultdict(set)

    for group in by_content_fp.values():
        if len(group) >= 2:
            for i in group:
                for j in group:
                    if i != j:
                        adjacency[i].add(j)

    for group in by_sender_domain.values():
        if len(group) >= 2:
            for i in group:
                for j in group:
                    if i != j:
                        adjacency[i].add(j)

    for group in by_url_domain.values():
        if len(group) >= 2:
            for i in group:
                for j in group:
                    if i != j:
                        adjacency[i].add(j)

    visited: set[int] = set()
    clusters: list[set[int]] = []

    for start in range(len(reports)):
        if start in visited:
            continue
        if start not in adjacency:
            continue
        component: set[int] = set()
        stack = [start]
        while stack:
            node = stack.pop()
            if node in component:
                continue
            component.add(node)
            visited.add(node)
            stack.extend(adjacency.get(node, set()) - component)
        if len(component) >= 2:
            clusters.append(component)

    campaigns: list[Campaign] = []
    for idx, cluster in enumerate(clusters, 1):
        cluster_reports = [reports[i] for i in sorted(cluster)]

        all_domains: Counter[str] = Counter()
        all_ips: Counter[str] = Counter()
        for r in cluster_reports:
            for d in _extract_domains_from_report(r):
                all_domains[d] += 1
            if r.header_analysis.originating_ip:
                all_ips[r.header_analysis.originating_ip] += 1

        shared_domains = [d for d, c in all_domains.most_common(5) if c >= 2]
        shared_ips = [ip for ip, c in all_ips.most_common(5) if c >= 2]

        subjects = [r.email.subject for r in cluster_reports if r.email.subject]
        subject_pattern = subjects[0] if subjects else ""

        senders = [r.email.from_addr for r in cluster_reports if r.email.from_addr]
        sender_pattern = senders[0] if senders else ""

        risk_scores = [r.risk_score.score for r in cluster_reports]
        avg_risk = sum(risk_scores) / max(len(risk_scores), 1)

        dates = []
        for r in cluster_reports:
            if r.email.date:
                dates.append(r.email.date.isoformat())
        first_seen = min(dates) if dates else ""
        last_seen = max(dates) if dates else ""

        campaigns.append(Campaign(
            campaign_id=f"CAMP-{idx:04d}",
            emails=cluster_reports,
            shared_domains=shared_domains,
            shared_ips=shared_ips,
            subject_pattern=subject_pattern,
            sender_pattern=sender_pattern,
            avg_risk_score=avg_risk,
            first_seen=first_seen,
            last_seen=last_seen,
        ))

    campaigns.sort(key=lambda c: c.size, reverse=True)
    unclustered = len(reports) - sum(c.size for c in campaigns)

    return CampaignReport(
        total_emails=len(reports),
        total_campaigns=len(campaigns),
        unclustered=unclustered,
        campaigns=campaigns,
    )


def print_campaign_report(report: CampaignReport) -> None:
    print("=" * 70)
    print("  PHISHING CAMPAIGN TRACKING")
    print("=" * 70)
    print(f"  Emails analyzed:    {report.total_emails}")
    print(f"  Campaigns found:    {report.total_campaigns}")
    print(f"  Unclustered emails: {report.unclustered}")

    for c in report.campaigns:
        print(f"\n  {c.campaign_id} ({c.size} emails, avg risk: {c.avg_risk_score:.0f})")
        print(f"    Subject: {c.subject_pattern[:60]}")
        print(f"    Sender:  {c.sender_pattern}")
        if c.shared_domains:
            print(f"    Shared domains: {', '.join(c.shared_domains)}")
        if c.shared_ips:
            print(f"    Shared IPs: {', '.join(c.shared_ips)}")
        if c.first_seen:
            print(f"    Period: {c.first_seen[:10]} to {c.last_seen[:10]}")

    print("=" * 70)
