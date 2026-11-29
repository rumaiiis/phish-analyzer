"""Analyse email headers for authentication and spoofing indicators."""

from __future__ import annotations

import re
from typing import Optional

from .models import EmailMessage, HeaderAnalysis

LOOKALIKE_MAP: dict[str, str] = {
    "rn": "m",
    "l": "1",
    "I": "l",
    "0": "o",
    "o": "0",
    "vv": "w",
}

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc",
}


def analyse_headers(msg: EmailMessage) -> HeaderAnalysis:
    """Run all header checks and return analysis results."""
    analysis = HeaderAnalysis()

    _check_authentication_results(msg, analysis)
    _check_reply_to_mismatch(msg, analysis)
    _check_return_path_mismatch(msg, analysis)
    _check_display_name_spoofing(msg, analysis)
    _check_lookalike_domain(msg, analysis)
    _parse_received_chain(msg, analysis)

    return analysis


def _extract_domain(addr: str) -> str:
    """Extract domain from an email address."""
    if "@" in addr:
        return addr.split("@")[-1].lower().strip()
    return ""


def _check_authentication_results(msg: EmailMessage, analysis: HeaderAnalysis) -> None:
    """Extract SPF, DKIM, DMARC results from Authentication-Results header."""
    auth_results = msg.headers.get("Authentication-Results", "")
    if not auth_results:
        return

    spf_match = re.search(r"spf=(pass|fail|softfail|neutral|none|temperror|permerror)", auth_results, re.IGNORECASE)
    if spf_match:
        analysis.spf_result = spf_match.group(1).lower()

    dkim_match = re.search(r"dkim=(pass|fail|none|temperror|permerror)", auth_results, re.IGNORECASE)
    if dkim_match:
        analysis.dkim_result = dkim_match.group(1).lower()

    dmarc_match = re.search(r"dmarc=(pass|fail|none|bestguesspass|temperror|permerror)", auth_results, re.IGNORECASE)
    if dmarc_match:
        analysis.dmarc_result = dmarc_match.group(1).lower()

    if analysis.spf_result in ("fail", "softfail"):
        analysis.auth_warnings.append(f"SPF {analysis.spf_result}: sender not authorised by domain")

    if analysis.dkim_result == "fail":
        analysis.auth_warnings.append("DKIM fail: message signature invalid")

    if analysis.dmarc_result == "fail":
        analysis.auth_warnings.append("DMARC fail: domain alignment failed")


def _check_reply_to_mismatch(msg: EmailMessage, analysis: HeaderAnalysis) -> None:
    """Check if Reply-To domain differs from From domain."""
    if not msg.reply_to or not msg.from_addr:
        return

    from_domain = _extract_domain(msg.from_addr)
    reply_domain = _extract_domain(msg.reply_to)

    if from_domain and reply_domain and from_domain != reply_domain:
        analysis.reply_to_mismatch = True
        analysis.auth_warnings.append(
            f"Reply-To domain ({reply_domain}) differs from From domain ({from_domain})"
        )


def _check_return_path_mismatch(msg: EmailMessage, analysis: HeaderAnalysis) -> None:
    """Check if Return-Path domain differs from From domain."""
    if not msg.return_path or not msg.from_addr:
        return

    from_domain = _extract_domain(msg.from_addr)
    return_domain = _extract_domain(msg.return_path)

    if from_domain and return_domain and from_domain != return_domain:
        analysis.return_path_mismatch = True
        analysis.auth_warnings.append(
            f"Return-Path domain ({return_domain}) differs from From domain ({from_domain})"
        )


def _check_display_name_spoofing(msg: EmailMessage, analysis: HeaderAnalysis) -> None:
    """Detect display name containing a different email address."""
    if not msg.from_display:
        return

    email_in_display = re.search(r"[\w.+-]+@[\w.-]+\.\w+", msg.from_display)
    if email_in_display:
        spoofed_addr = email_in_display.group(0).lower()
        actual_addr = msg.from_addr.lower()
        if spoofed_addr != actual_addr:
            analysis.display_name_spoofing = True
            analysis.auth_warnings.append(
                f"Display name contains '{spoofed_addr}' but actual sender is '{actual_addr}'"
            )


def _check_lookalike_domain(msg: EmailMessage, analysis: HeaderAnalysis) -> None:
    """Detect lookalike domains using common substitution patterns."""
    from_domain = _extract_domain(msg.from_addr)
    if not from_domain:
        return

    result = detect_lookalike(from_domain)
    if result:
        analysis.lookalike_domain = result
        analysis.auth_warnings.append(
            f"Possible lookalike domain: '{from_domain}' may impersonate '{result}'"
        )


def detect_lookalike(domain: str) -> Optional[str]:
    """Check if a domain is a lookalike of a well-known domain."""
    well_known = [
        "microsoft.com", "google.com", "apple.com", "amazon.com",
        "paypal.com", "netflix.com", "facebook.com", "instagram.com",
        "linkedin.com", "dropbox.com", "adobe.com", "office.com",
        "outlook.com", "hotmail.com", "gmail.com", "yahoo.com",
        "chase.com", "bankofamerica.com", "wellsfargo.com",
    ]

    domain_name = domain.split(".")[0].lower() if "." in domain else domain.lower()

    for known in well_known:
        known_name = known.split(".")[0]

        if domain_name == known_name:
            continue

        mutated = domain_name
        for old, new in LOOKALIKE_MAP.items():
            variant = mutated.replace(old, new)
            if variant == known_name and variant != mutated:
                return known

        if _levenshtein_distance(domain_name, known_name) == 1:
            return known

    return None


def _levenshtein_distance(s1: str, s2: str) -> int:
    """Compute Levenshtein edit distance between two strings."""
    if len(s1) < len(s2):
        return _levenshtein_distance(s2, s1)

    if len(s2) == 0:
        return len(s1)

    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row

    return previous_row[-1]


def _parse_received_chain(msg: EmailMessage, analysis: HeaderAnalysis) -> None:
    """Parse Received headers to trace email hops and extract originating IP."""
    received_values: list[str] = []

    for key, value in zip(
        (k for k in msg.headers if k.lower() == "received"),
        (msg.headers[k] for k in msg.headers if k.lower() == "received"),
    ):
        received_values.append(value.strip())

    if not received_values:
        raw = msg.raw_headers
        for match in re.finditer(r"Received:\s*(.+?)(?=\nReceived:|\n[A-Z]|\Z)", raw, re.DOTALL | re.IGNORECASE):
            received_values.append(match.group(1).strip())

    analysis.received_chain = received_values

    for hop in reversed(received_values):
        ip_match = re.search(r"\[(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]", hop)
        if ip_match:
            ip = ip_match.group(1)
            if not ip.startswith(("10.", "172.16.", "172.17.", "172.18.",
                                   "172.19.", "172.20.", "172.21.", "172.22.",
                                   "172.23.", "172.24.", "172.25.", "172.26.",
                                   "172.27.", "172.28.", "172.29.", "172.30.",
                                   "172.31.", "192.168.", "127.")):
                analysis.originating_ip = ip
                break
