"""Email header chain forensics -- reconstructs the routing path and identifies anomalies."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from .models import EmailMessage


@dataclass
class RoutingHop:
    hop_number: int
    from_server: str
    by_server: str
    protocol: str
    timestamp: str
    delay_seconds: float = 0.0
    is_internal: bool = False
    is_suspicious: bool = False
    suspicion_reason: str = ""


@dataclass
class HeaderChainAnalysis:
    total_hops: int
    total_transit_seconds: float
    hops: list[RoutingHop]
    anomalies: list[str] = field(default_factory=list)
    originating_server: str = ""
    final_server: str = ""
    likely_spoofed: bool = False
    header_injection_detected: bool = False


RECEIVED_PATTERN = re.compile(
    r"from\s+(\S+).*?by\s+(\S+).*?(?:with\s+(\S+))?",
    re.IGNORECASE | re.DOTALL,
)

TIMESTAMP_PATTERN = re.compile(
    r";\s*(.+?)(?:\s*\(|$)",
    re.IGNORECASE,
)

INTERNAL_PATTERNS = [
    re.compile(r"\.internal$", re.IGNORECASE),
    re.compile(r"\.local$", re.IGNORECASE),
    re.compile(r"\.corp$", re.IGNORECASE),
    re.compile(r"^10\.\d+\.\d+\.\d+"),
    re.compile(r"^192\.168\.\d+\.\d+"),
    re.compile(r"^172\.(1[6-9]|2\d|3[01])\.\d+\.\d+"),
]

SUSPICIOUS_SERVERS = [
    re.compile(r"\.test$", re.IGNORECASE),
    re.compile(r"temp|throwaway|disposable", re.IGNORECASE),
    re.compile(r"\d{8,}", re.IGNORECASE),
]


def _is_internal(server: str) -> bool:
    return any(p.search(server) for p in INTERNAL_PATTERNS)


def _is_suspicious_server(server: str) -> bool:
    return any(p.search(server) for p in SUSPICIOUS_SERVERS)


def _extract_received_headers(message: EmailMessage) -> list[str]:
    received = []
    raw = message.raw_headers
    if not raw:
        headers = message.headers
        for key, value in headers.items():
            if key.lower() == "received":
                if isinstance(value, list):
                    received.extend(value)
                else:
                    received.append(value)
        return received

    for match in re.finditer(r"(?:^|\n)Received:\s*(.*?)(?=\n\S|\Z)", raw, re.DOTALL):
        received.append(match.group(1).strip())

    return received


def analyze_header_chain(message: EmailMessage) -> HeaderChainAnalysis:
    received_headers = _extract_received_headers(message)

    hops: list[RoutingHop] = []
    anomalies: list[str] = []

    for i, header in enumerate(reversed(received_headers)):
        match = RECEIVED_PATTERN.search(header)
        from_server = match.group(1) if match else "unknown"
        by_server = match.group(2) if match else "unknown"
        protocol = match.group(3) if match and match.group(3) else "unknown"

        ts_match = TIMESTAMP_PATTERN.search(header)
        timestamp = ts_match.group(1).strip() if ts_match else ""

        is_internal = _is_internal(from_server) or _is_internal(by_server)
        is_suspicious = _is_suspicious_server(from_server)
        reason = ""
        if is_suspicious:
            reason = f"Server name '{from_server}' matches suspicious pattern"

        hops.append(RoutingHop(
            hop_number=i + 1,
            from_server=from_server,
            by_server=by_server,
            protocol=protocol,
            timestamp=timestamp,
            is_internal=is_internal,
            is_suspicious=is_suspicious,
            suspicion_reason=reason,
        ))

    if len(hops) > 8:
        anomalies.append(f"Unusually long routing chain ({len(hops)} hops)")

    if len(hops) >= 2:
        for j in range(1, len(hops)):
            if hops[j].from_server != hops[j - 1].by_server:
                if hops[j].from_server != "unknown" and hops[j - 1].by_server != "unknown":
                    anomalies.append(
                        f"Hop {j + 1}: routing gap between "
                        f"{hops[j - 1].by_server} and {hops[j].from_server}"
                    )

    protocols_seen = [h.protocol.lower() for h in hops if h.protocol != "unknown"]
    if "smtp" in protocols_seen and "esmtps" not in protocols_seen and "esmtp" not in protocols_seen:
        anomalies.append("No encrypted transport (ESMTPS) detected in routing chain")

    suspicious_hops = [h for h in hops if h.is_suspicious]
    if suspicious_hops:
        anomalies.append(f"{len(suspicious_hops)} suspicious server(s) in routing chain")

    header_injection = False
    for header in received_headers:
        if "\n" in header and re.search(r"\n[A-Z][a-z-]+:", header):
            header_injection = True
            anomalies.append("Possible header injection detected in Received header")
            break

    originating = hops[0].from_server if hops else ""
    final = hops[-1].by_server if hops else ""

    return HeaderChainAnalysis(
        total_hops=len(hops),
        total_transit_seconds=0,
        hops=hops,
        anomalies=anomalies,
        originating_server=originating,
        final_server=final,
        likely_spoofed=len(anomalies) >= 3,
        header_injection_detected=header_injection,
    )


def print_chain_analysis(analysis: HeaderChainAnalysis) -> None:
    print("=" * 70)
    print("  EMAIL HEADER CHAIN ANALYSIS")
    print("=" * 70)
    print(f"  Hops: {analysis.total_hops}")
    print(f"  Origin: {analysis.originating_server}")
    print(f"  Destination: {analysis.final_server}")

    if analysis.likely_spoofed:
        print("  ** LIKELY SPOOFED **")
    if analysis.header_injection_detected:
        print("  ** HEADER INJECTION DETECTED **")

    print()
    for hop in analysis.hops:
        flag = "[!]" if hop.is_suspicious else "[ ]"
        internal = " (internal)" if hop.is_internal else ""
        print(f"  {flag} Hop {hop.hop_number}: {hop.from_server} -> {hop.by_server}")
        print(f"      Protocol: {hop.protocol}{internal}")
        if hop.suspicion_reason:
            print(f"      Warning: {hop.suspicion_reason}")

    if analysis.anomalies:
        print(f"\n  Anomalies ({len(analysis.anomalies)}):")
        for a in analysis.anomalies:
            print(f"    - {a}")

    print("=" * 70)
