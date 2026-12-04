"""Brand impersonation scoring -- detect spoofed brands in phishing emails."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


KNOWN_BRANDS: dict[str, dict[str, Any]] = {
    "microsoft": {
        "domains": ["microsoft.com", "outlook.com", "office365.com", "live.com", "azure.com"],
        "keywords": ["microsoft", "outlook", "office 365", "azure", "teams", "onedrive", "sharepoint"],
        "display_names": ["Microsoft", "Microsoft 365", "Office 365", "Azure Support"],
    },
    "google": {
        "domains": ["google.com", "gmail.com", "googleapis.com"],
        "keywords": ["google", "gmail", "drive", "workspace"],
        "display_names": ["Google", "Gmail", "Google Workspace"],
    },
    "apple": {
        "domains": ["apple.com", "icloud.com"],
        "keywords": ["apple", "icloud", "apple id", "app store"],
        "display_names": ["Apple", "Apple Support", "iCloud"],
    },
    "amazon": {
        "domains": ["amazon.com", "aws.amazon.com"],
        "keywords": ["amazon", "aws", "prime"],
        "display_names": ["Amazon", "Amazon Web Services", "AWS"],
    },
    "paypal": {
        "domains": ["paypal.com"],
        "keywords": ["paypal", "payment"],
        "display_names": ["PayPal", "PayPal Support"],
    },
    "docusign": {
        "domains": ["docusign.com", "docusign.net"],
        "keywords": ["docusign", "sign document", "e-signature"],
        "display_names": ["DocuSign"],
    },
    "linkedin": {
        "domains": ["linkedin.com"],
        "keywords": ["linkedin", "connection request", "profile view"],
        "display_names": ["LinkedIn"],
    },
    "dropbox": {
        "domains": ["dropbox.com"],
        "keywords": ["dropbox", "shared file", "shared folder"],
        "display_names": ["Dropbox"],
    },
}


@dataclass
class BrandMatch:
    brand: str = ""
    confidence: float = 0.0
    signals: list[str] = field(default_factory=list)
    is_legitimate: bool = False
    impersonation_risk: str = "low"


@dataclass
class BrandReport:
    matches: list[BrandMatch] = field(default_factory=list)
    highest_risk: str = "none"
    summary: str = ""


def _domain_similarity(domain: str, target: str) -> float:
    """Score how similar a domain looks to a target brand domain."""
    if domain == target:
        return 1.0

    domain_parts = domain.lower().replace("-", "").replace(".", "")
    target_parts = target.lower().replace("-", "").replace(".", "")

    if target_parts in domain_parts:
        return 0.8

    brand_core = target.split(".")[0].lower()
    if brand_core in domain.lower():
        return 0.6

    typo_variants = _generate_typo_variants(brand_core)
    domain_core = domain.split(".")[0].lower()
    for variant in typo_variants:
        if variant in domain_core:
            return 0.5

    return 0.0


def _generate_typo_variants(word: str) -> list[str]:
    """Generate common typosquat variants of a word."""
    variants = []
    for i in range(len(word)):
        variants.append(word[:i] + word[i + 1:])
    for i in range(len(word) - 1):
        swapped = list(word)
        swapped[i], swapped[i + 1] = swapped[i + 1], swapped[i]
        variants.append("".join(swapped))
    homoglyphs = {"o": "0", "l": "1", "i": "1", "e": "3", "a": "4", "s": "5"}
    for i, ch in enumerate(word):
        if ch in homoglyphs:
            variants.append(word[:i] + homoglyphs[ch] + word[i + 1:])
    return variants


def score_brand_impersonation(
    from_addr: str,
    from_display: str,
    subject: str,
    body_text: str,
    urls: list[str] | None = None,
) -> BrandReport:
    """Score an email for brand impersonation across known brands."""
    urls = urls or []
    matches: list[BrandMatch] = []

    from_domain = from_addr.split("@")[-1].lower() if "@" in from_addr else ""

    for brand_name, brand_data in KNOWN_BRANDS.items():
        signals: list[str] = []
        score = 0.0

        is_legit_domain = from_domain in brand_data["domains"]
        if is_legit_domain:
            signals.append(f"Sent from legitimate {brand_name} domain")
            matches.append(BrandMatch(
                brand=brand_name,
                confidence=1.0,
                signals=signals,
                is_legitimate=True,
                impersonation_risk="none",
            ))
            continue

        for legit_domain in brand_data["domains"]:
            sim = _domain_similarity(from_domain, legit_domain)
            if sim >= 0.5:
                signals.append(f"Domain '{from_domain}' similar to '{legit_domain}' (score: {sim:.1f})")
                score += sim * 30

        display_lower = from_display.lower()
        for dn in brand_data["display_names"]:
            if dn.lower() in display_lower:
                signals.append(f"Display name contains '{dn}'")
                score += 25

        text_lower = (subject + " " + body_text).lower()
        keyword_hits = 0
        for kw in brand_data["keywords"]:
            if kw.lower() in text_lower:
                keyword_hits += 1
        if keyword_hits >= 2:
            signals.append(f"{keyword_hits} brand keywords found in content")
            score += min(keyword_hits * 8, 25)

        for url in urls:
            url_lower = url.lower()
            for legit_domain in brand_data["domains"]:
                brand_core = legit_domain.split(".")[0]
                if brand_core in url_lower and legit_domain not in url_lower:
                    signals.append(f"URL mimics {brand_name} but different domain: {url[:60]}")
                    score += 20
                    break

        if score >= 20:
            confidence = min(score / 100, 1.0)
            if score >= 60:
                risk = "critical"
            elif score >= 40:
                risk = "high"
            elif score >= 25:
                risk = "medium"
            else:
                risk = "low"

            matches.append(BrandMatch(
                brand=brand_name,
                confidence=round(confidence, 2),
                signals=signals,
                is_legitimate=False,
                impersonation_risk=risk,
            ))

    matches.sort(key=lambda m: m.confidence, reverse=True)

    risk_levels = [m.impersonation_risk for m in matches if not m.is_legitimate]
    risk_order = ["critical", "high", "medium", "low", "none"]
    highest = "none"
    for r in risk_order:
        if r in risk_levels:
            highest = r
            break

    spoofed = [m for m in matches if not m.is_legitimate and m.impersonation_risk != "none"]
    if spoofed:
        brands = ", ".join(m.brand for m in spoofed[:3])
        summary = f"Potential impersonation of: {brands} (highest risk: {highest})"
    else:
        summary = "No brand impersonation detected"

    return BrandReport(matches=matches, highest_risk=highest, summary=summary)


def format_brand_report(report: BrandReport) -> str:
    """Format brand impersonation report as terminal text."""
    lines = [
        "Brand Impersonation Analysis",
        "=" * 50,
        report.summary,
        "",
    ]
    for m in report.matches:
        status = "LEGITIMATE" if m.is_legitimate else f"IMPERSONATION ({m.impersonation_risk})"
        lines.append(f"  {m.brand}: {status} (confidence: {m.confidence:.0%})")
        for s in m.signals:
            lines.append(f"    - {s}")
    return "\n".join(lines)
