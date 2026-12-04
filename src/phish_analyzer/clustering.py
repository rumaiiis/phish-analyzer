"""Phishing campaign clustering.

Groups similar emails by sender patterns, URL domains, and subject templates.
Useful for identifying coordinated phishing campaigns in a batch of samples.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Optional

from .models import AnalysisReport


@dataclass
class CampaignCluster:
    """A cluster of related phishing emails."""

    cluster_id: int
    label: str
    emails: list[AnalysisReport] = field(default_factory=list)
    common_sender_domain: Optional[str] = None
    common_url_domains: list[str] = field(default_factory=list)
    subject_pattern: Optional[str] = None
    confidence: float = 0.0

    @property
    def size(self) -> int:
        return len(self.emails)


def _extract_domain(addr: str) -> str:
    """Pull domain from an email address."""
    if "@" in addr:
        return addr.split("@", 1)[1].strip().lower().rstrip(">")
    return addr.strip().lower()


def _normalize_subject(subject: str) -> str:
    """Strip variable parts (names, numbers, tokens) from subjects."""
    s = subject.lower().strip()
    s = re.sub(r"re:\s*|fw:\s*|fwd:\s*", "", s)
    s = re.sub(r"\b[a-f0-9]{8,}\b", "<token>", s)
    s = re.sub(r"\b\d{4,}\b", "<num>", s)
    s = re.sub(r"\s+", " ", s)
    return s.strip()


def _url_domains(report: AnalysisReport) -> set[str]:
    """Get unique URL domains from a report."""
    domains = set()
    for url in report.urls:
        if url.domain:
            domains.add(url.domain.lower())
    return domains


def cluster_reports(
    reports: list[AnalysisReport],
    domain_weight: float = 0.4,
    url_weight: float = 0.35,
    subject_weight: float = 0.25,
    threshold: float = 0.5,
) -> list[CampaignCluster]:
    """Cluster reports into campaigns based on similarity.

    Similarity is weighted across three dimensions:
    - Sender domain match
    - Shared URL domains (Jaccard)
    - Normalized subject similarity
    """
    if len(reports) < 2:
        return []

    n = len(reports)
    domains = [_extract_domain(r.email.from_addr) for r in reports]
    url_dom = [_url_domains(r) for r in reports]
    subjects = [_normalize_subject(r.email.subject) for r in reports]

    clusters: list[set[int]] = []
    assigned: set[int] = set()

    for i in range(n):
        if i in assigned:
            continue

        cluster = {i}
        assigned.add(i)

        for j in range(i + 1, n):
            if j in assigned:
                continue

            score = 0.0

            if domains[i] == domains[j] and domains[i]:
                score += domain_weight

            if url_dom[i] and url_dom[j]:
                intersection = url_dom[i] & url_dom[j]
                union = url_dom[i] | url_dom[j]
                jaccard = len(intersection) / len(union) if union else 0
                score += url_weight * jaccard

            if subjects[i] == subjects[j] and subjects[i]:
                score += subject_weight
            elif subjects[i] and subjects[j]:
                words_i = set(subjects[i].split())
                words_j = set(subjects[j].split())
                if words_i and words_j:
                    overlap = len(words_i & words_j) / len(words_i | words_j)
                    score += subject_weight * overlap

            if score >= threshold:
                cluster.add(j)
                assigned.add(j)

        clusters.append(cluster)

    result = []
    for idx, member_indices in enumerate(clusters):
        members = [reports[i] for i in sorted(member_indices)]
        member_domains = [domains[i] for i in sorted(member_indices)]
        member_subjects = [subjects[i] for i in sorted(member_indices)]

        domain_counts = Counter(member_domains)
        common_domain = domain_counts.most_common(1)[0][0] if domain_counts else None

        all_url_doms: Counter[str] = Counter()
        for i in sorted(member_indices):
            for d in url_dom[i]:
                all_url_doms[d] += 1
        common_urls = [d for d, c in all_url_doms.most_common(5) if c > 1]

        subject_counts = Counter(member_subjects)
        common_subject = subject_counts.most_common(1)[0][0] if subject_counts else None

        label_parts = []
        if common_domain:
            label_parts.append(common_domain)
        if common_subject:
            label_parts.append(f'"{common_subject[:40]}"')
        label = " / ".join(label_parts) or f"cluster-{idx}"

        result.append(CampaignCluster(
            cluster_id=idx,
            label=label,
            emails=members,
            common_sender_domain=common_domain,
            common_url_domains=common_urls,
            subject_pattern=common_subject,
            confidence=0.7 if len(members) > 2 else 0.5,
        ))

    return sorted(result, key=lambda c: c.size, reverse=True)


def cluster_summary_text(clusters: list[CampaignCluster]) -> str:
    """Generate a text summary of campaign clusters."""
    if not clusters:
        return "No campaign clusters identified."

    lines = [f"Identified {len(clusters)} potential campaign(s):\n"]

    for c in clusters:
        lines.append(f"  Campaign {c.cluster_id + 1}: {c.label}")
        lines.append(f"    Emails: {c.size}")
        if c.common_sender_domain:
            lines.append(f"    Sender domain: {c.common_sender_domain}")
        if c.common_url_domains:
            lines.append(f"    URL domains: {', '.join(c.common_url_domains)}")
        if c.subject_pattern:
            lines.append(f"    Subject pattern: {c.subject_pattern}")
        lines.append("")

    return "\n".join(lines)
