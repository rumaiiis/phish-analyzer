"""Extract IOCs from analysis results and export as CSV or STIX 2.1."""

from __future__ import annotations

import csv
import io
import json
import re
import uuid
from datetime import datetime, timezone
from typing import Optional

from .models import AnalysisReport, AttachmentInfo, HeaderAnalysis, IOC, URLInfo
from .url_analyzer import defang_domain, defang_ip, defang_url


def extract_iocs(report: AnalysisReport) -> list[IOC]:
    """Extract all IOCs from an analysis report."""
    iocs: list[IOC] = []
    seen: set[str] = set()

    for url_info in report.urls:
        effective = url_info.unwrapped_url or url_info.original_url
        key = f"url:{effective}"
        if key not in seen:
            seen.add(key)
            iocs.append(IOC(
                type="url",
                value=effective,
                defanged=defang_url(effective),
                context="URL found in email body",
            ))

        if url_info.domain:
            key = f"domain:{url_info.domain}"
            if key not in seen:
                seen.add(key)
                iocs.append(IOC(
                    type="domain",
                    value=url_info.domain,
                    defanged=defang_domain(url_info.domain),
                    context="Domain from URL in email body",
                ))

    if report.header_analysis.originating_ip:
        ip = report.header_analysis.originating_ip
        key = f"ip:{ip}"
        if key not in seen:
            seen.add(key)
            iocs.append(IOC(
                type="ip",
                value=ip,
                defanged=defang_ip(ip),
                context="Originating IP from Received headers",
            ))

    _extract_ips_from_text(report.email.body_text, iocs, seen)

    sender = report.email.from_addr
    if sender:
        key = f"email:{sender}"
        if key not in seen:
            seen.add(key)
            iocs.append(IOC(
                type="email",
                value=sender,
                defanged=sender.replace("@", "[@]"),
                context="Sender address",
            ))

    if report.email.reply_to and report.email.reply_to != sender:
        key = f"email:{report.email.reply_to}"
        if key not in seen:
            seen.add(key)
            iocs.append(IOC(
                type="email",
                value=report.email.reply_to,
                defanged=report.email.reply_to.replace("@", "[@]"),
                context="Reply-To address (differs from sender)",
            ))

    for att in report.attachments:
        if att.sha256:
            key = f"hash:{att.sha256}"
            if key not in seen:
                seen.add(key)
                iocs.append(IOC(
                    type="hash",
                    value=att.sha256,
                    defanged=att.sha256,
                    context=f"SHA-256 of attachment: {att.filename}",
                ))

    return iocs


def _extract_ips_from_text(text: str, iocs: list[IOC], seen: set[str]) -> None:
    """Extract IPs from body text."""
    ip_pattern = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
    for match in ip_pattern.finditer(text):
        ip = match.group(1)
        parts = ip.split(".")
        if all(0 <= int(p) <= 255 for p in parts):
            key = f"ip:{ip}"
            if key not in seen:
                seen.add(key)
                iocs.append(IOC(
                    type="ip",
                    value=ip,
                    defanged=defang_ip(ip),
                    context="IP address found in email body",
                ))


def export_csv(iocs: list[IOC]) -> str:
    """Export IOCs as CSV string."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["type", "value", "defanged_value", "context"])
    for ioc in iocs:
        writer.writerow([ioc.type, ioc.value, ioc.defanged, ioc.context])
    return output.getvalue()


def export_stix(iocs: list[IOC], report: Optional[AnalysisReport] = None) -> str:
    """Export IOCs as a STIX 2.1 bundle JSON string."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    objects: list[dict] = []

    stix_type_map = {
        "url": "url",
        "domain": "domain-name",
        "ip": "ipv4-addr",
        "email": "email-addr",
        "hash": "file",
    }

    for ioc in iocs:
        indicator_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, ioc.value)}"

        stix_type = stix_type_map.get(ioc.type, "artifact")

        if ioc.type == "hash":
            pattern = f"[file:hashes.'SHA-256' = '{ioc.value}']"
        elif ioc.type == "url":
            escaped = ioc.value.replace("\\", "\\\\").replace("'", "\\'")
            pattern = f"[{stix_type}:value = '{escaped}']"
        else:
            pattern = f"[{stix_type}:value = '{ioc.value}']"

        indicator = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": indicator_id,
            "created": now,
            "modified": now,
            "name": f"{ioc.type}: {ioc.value}",
            "description": ioc.context,
            "indicator_types": ["malicious-activity"],
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": now,
        }

        objects.append(indicator)

    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }

    return json.dumps(bundle, indent=2)
