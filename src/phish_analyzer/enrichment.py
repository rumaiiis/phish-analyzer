"""Optional IOC enrichment via VirusTotal, AbuseIPDB, and URLhaus."""

from __future__ import annotations

import json
import logging
import os
from typing import Any
from urllib.error import URLError
from urllib.request import Request, urlopen

from .models import EnrichmentResult, IOC

logger = logging.getLogger(__name__)

VT_API_URL = "https://www.virustotal.com/api/v3"
ABUSEIPDB_API_URL = "https://api.abuseipdb.com/api/v2/check"
URLHAUS_API_URL = "https://urlhaus-api.abuse.ch/v1"


def enrich_iocs(iocs: list[IOC]) -> list[EnrichmentResult]:
    """Enrich IOCs using available API keys. Skips services without keys."""
    results: list[EnrichmentResult] = []

    vt_key = os.environ.get("VT_API_KEY", "")
    abuseipdb_key = os.environ.get("ABUSEIPDB_API_KEY", "")

    for ioc in iocs:
        if vt_key and ioc.type in ("url", "domain", "hash"):
            result = _check_virustotal(ioc, vt_key)
            if result:
                results.append(result)

        if abuseipdb_key and ioc.type == "ip":
            result = _check_abuseipdb(ioc, abuseipdb_key)
            if result:
                results.append(result)

        if ioc.type in ("url", "domain"):
            result = _check_urlhaus(ioc)
            if result:
                results.append(result)

    return results


def _check_virustotal(ioc: IOC, api_key: str) -> EnrichmentResult | None:
    """Check an IOC against VirusTotal."""
    try:
        if ioc.type == "hash":
            endpoint = f"{VT_API_URL}/files/{ioc.value}"
        elif ioc.type == "domain":
            endpoint = f"{VT_API_URL}/domains/{ioc.value}"
        elif ioc.type == "url":
            import base64
            url_id = base64.urlsafe_b64encode(ioc.value.encode()).decode().strip("=")
            endpoint = f"{VT_API_URL}/urls/{url_id}"
        else:
            return None

        req = Request(endpoint)
        req.add_header("x-apikey", api_key)

        with urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())

        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)

        return EnrichmentResult(
            source="virustotal",
            indicator=ioc.value,
            result={"malicious": malicious, "stats": stats},
            is_malicious=malicious > 0,
        )

    except (URLError, json.JSONDecodeError, KeyError) as e:
        logger.debug("VirusTotal check failed for %s: %s", ioc.value, e)
        return None


def _check_abuseipdb(ioc: IOC, api_key: str) -> EnrichmentResult | None:
    """Check an IP against AbuseIPDB."""
    try:
        url = f"{ABUSEIPDB_API_URL}?ipAddress={ioc.value}&maxAgeInDays=90"
        req = Request(url)
        req.add_header("Key", api_key)
        req.add_header("Accept", "application/json")

        with urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())

        abuse_score = data.get("data", {}).get("abuseConfidenceScore", 0)

        return EnrichmentResult(
            source="abuseipdb",
            indicator=ioc.value,
            result={"abuse_confidence_score": abuse_score, "data": data.get("data", {})},
            is_malicious=abuse_score >= 50,
        )

    except (URLError, json.JSONDecodeError, KeyError) as e:
        logger.debug("AbuseIPDB check failed for %s: %s", ioc.value, e)
        return None


def _check_urlhaus(ioc: IOC) -> EnrichmentResult | None:
    """Check a URL or domain against URLhaus (no API key needed)."""
    try:
        if ioc.type == "url":
            endpoint = f"{URLHAUS_API_URL}/url/"
            payload = f"url={ioc.value}".encode()
        elif ioc.type == "domain":
            endpoint = f"{URLHAUS_API_URL}/host/"
            payload = f"host={ioc.value}".encode()
        else:
            return None

        req = Request(endpoint, data=payload)
        req.add_header("Content-Type", "application/x-www-form-urlencoded")

        with urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())

        query_status = data.get("query_status", "no_results")
        is_malicious = query_status not in ("no_results", "invalid_url", "invalid_host")

        return EnrichmentResult(
            source="urlhaus",
            indicator=ioc.value,
            result={"query_status": query_status, "data": data},
            is_malicious=is_malicious,
        )

    except (URLError, json.JSONDecodeError, KeyError) as e:
        logger.debug("URLhaus check failed for %s: %s", ioc.value, e)
        return None


def enrichment_available() -> dict[str, bool]:
    """Check which enrichment services have API keys configured."""
    return {
        "virustotal": bool(os.environ.get("VT_API_KEY")),
        "abuseipdb": bool(os.environ.get("ABUSEIPDB_API_KEY")),
        "urlhaus": True,
    }
