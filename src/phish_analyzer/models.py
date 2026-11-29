"""Data models for email analysis."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional


@dataclass
class EmailMessage:
    """Parsed email message."""

    subject: str = ""
    from_addr: str = ""
    from_display: str = ""
    to_addrs: list[str] = field(default_factory=list)
    reply_to: str = ""
    return_path: str = ""
    date: Optional[datetime] = None
    message_id: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body_text: str = ""
    body_html: str = ""
    attachments: list[dict[str, Any]] = field(default_factory=list)
    raw_headers: str = ""


@dataclass
class HeaderAnalysis:
    """Results of email header analysis."""

    spf_result: str = "none"
    dkim_result: str = "none"
    dmarc_result: str = "none"
    reply_to_mismatch: bool = False
    return_path_mismatch: bool = False
    display_name_spoofing: bool = False
    lookalike_domain: Optional[str] = None
    received_chain: list[str] = field(default_factory=list)
    originating_ip: Optional[str] = None
    auth_warnings: list[str] = field(default_factory=list)


@dataclass
class URLInfo:
    """Extracted and analysed URL."""

    original_url: str = ""
    defanged: str = ""
    unwrapped_url: Optional[str] = None
    domain: str = ""
    is_shortened: bool = False
    is_safe_link: bool = False


@dataclass
class AttachmentInfo:
    """Analysed email attachment."""

    filename: str = ""
    content_type: str = ""
    size: int = 0
    magic_type: str = "unknown"
    extension: str = ""
    type_mismatch: bool = False
    sha256: str = ""
    is_risky: bool = False
    risk_reason: Optional[str] = None


@dataclass
class IOC:
    """Indicator of compromise."""

    type: str = ""
    value: str = ""
    defanged: str = ""
    context: str = ""


@dataclass
class EnrichmentResult:
    """Result from an external enrichment API."""

    source: str = ""
    indicator: str = ""
    result: dict[str, Any] = field(default_factory=dict)
    is_malicious: bool = False


@dataclass
class RiskScore:
    """Composite risk score with reasons."""

    score: int = 0
    severity: str = "low"
    reasons: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)


@dataclass
class AnalysisReport:
    """Complete analysis report for one email."""

    email: EmailMessage = field(default_factory=EmailMessage)
    header_analysis: HeaderAnalysis = field(default_factory=HeaderAnalysis)
    urls: list[URLInfo] = field(default_factory=list)
    attachments: list[AttachmentInfo] = field(default_factory=list)
    iocs: list[IOC] = field(default_factory=list)
    enrichments: list[EnrichmentResult] = field(default_factory=list)
    risk_score: RiskScore = field(default_factory=RiskScore)
