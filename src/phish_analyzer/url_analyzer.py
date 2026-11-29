"""Extract, defang, and unwrap URLs from email content."""

from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Optional
from urllib.parse import parse_qs, unquote, urlparse

from .models import URLInfo

SHORTENER_DOMAINS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc",
    "rb.gy", "short.io", "surl.li",
})

URL_PATTERN = re.compile(
    r"https?://[^\s<>\"'\]\)]+",
    re.IGNORECASE,
)


class _HrefExtractor(HTMLParser):
    """Extract href values from anchor tags."""

    def __init__(self) -> None:
        super().__init__()
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        if tag == "a":
            for name, value in attrs:
                if name == "href" and value and value.startswith("http"):
                    self.hrefs.append(value)


def extract_urls(body_text: str, body_html: str) -> list[URLInfo]:
    """Extract and analyse all URLs from email body."""
    raw_urls: set[str] = set()

    for match in URL_PATTERN.finditer(body_text):
        raw_urls.add(match.group(0).rstrip(".,;:!?)>"))

    if body_html:
        extractor = _HrefExtractor()
        try:
            extractor.feed(body_html)
            for href in extractor.hrefs:
                raw_urls.add(href.rstrip(".,;:!?)>"))
        except Exception:
            pass

        for match in URL_PATTERN.finditer(body_html):
            url = match.group(0).rstrip(".,;:!?)>\"'")
            raw_urls.add(url)

    results: list[URLInfo] = []
    seen_domains: set[str] = set()

    for url in sorted(raw_urls):
        info = _analyse_url(url)
        results.append(info)
        seen_domains.add(info.domain)

    return results


def _analyse_url(url: str) -> URLInfo:
    """Analyse a single URL for wrapping, shortening, and domain info."""
    unwrapped = unwrap_url(url)
    effective_url = unwrapped or url

    parsed = urlparse(effective_url)
    domain = parsed.hostname or ""

    return URLInfo(
        original_url=url,
        defanged=defang_url(effective_url),
        unwrapped_url=unwrapped,
        domain=domain,
        is_shortened=domain.lower() in SHORTENER_DOMAINS,
        is_safe_link=_is_safe_link(url),
    )


def defang_url(url: str) -> str:
    """Defang a URL for safe sharing."""
    result = url.replace("http://", "hxxp://").replace("https://", "hxxps://")

    parsed = urlparse(url)
    if parsed.hostname:
        defanged_host = parsed.hostname.replace(".", "[.]")
        if parsed.hostname in result:
            result = result.replace(parsed.hostname, defanged_host, 1)

    return result


def defang_domain(domain: str) -> str:
    """Defang a domain for safe sharing."""
    return domain.replace(".", "[.]")


def defang_ip(ip: str) -> str:
    """Defang an IP address for safe sharing."""
    return ip.replace(".", "[.]")


def unwrap_url(url: str) -> Optional[str]:
    """Unwrap Safe Links, Mimecast, and Proofpoint URL rewrites."""
    result = _unwrap_safe_links(url)
    if result:
        return result

    result = _unwrap_proofpoint(url)
    if result:
        return result

    result = _unwrap_mimecast(url)
    if result:
        return result

    return None


def _is_safe_link(url: str) -> bool:
    """Check if URL is a Microsoft Safe Links wrapped URL."""
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    return (
        "safelinks.protection.outlook.com" in hostname
        or "safelinks.protection.office.com" in hostname
    )


def _unwrap_safe_links(url: str) -> Optional[str]:
    """Unwrap Microsoft Safe Links URL."""
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()

    if "safelinks.protection" not in hostname:
        return None

    params = parse_qs(parsed.query)
    original = params.get("url", params.get("URL", [None]))[0]

    if original:
        return unquote(original)

    return None


def _unwrap_proofpoint(url: str) -> Optional[str]:
    """Unwrap Proofpoint URL Defense rewrite."""
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()

    if "urldefense" not in hostname:
        return None

    if "/v2/url" in parsed.path:
        params = parse_qs(parsed.query)
        original = params.get("u", [None])[0]
        if original:
            decoded = original.replace("-3A", ":").replace("-2F", "/").replace("-2E", ".")
            decoded = decoded.replace("-26", "&").replace("-3D", "=").replace("-3F", "?")
            decoded = decoded.replace("-23", "#").replace("-25", "%").replace("-40", "@")
            if decoded.startswith("http"):
                return decoded

    if "/v3/" in parsed.path:
        params = parse_qs(parsed.query)
        original = params.get("u", params.get("url", [None]))[0]
        if original:
            return unquote(original)

    params = parse_qs(parsed.query)
    original = params.get("u", params.get("url", [None]))[0]
    if original:
        return unquote(original)

    return None


def _unwrap_mimecast(url: str) -> Optional[str]:
    """Unwrap Mimecast URL rewrite."""
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()

    if "protect-" not in hostname or "mimecast.com" not in hostname:
        return None

    params = parse_qs(parsed.query)
    original = params.get("u", params.get("url", [None]))[0]

    if original:
        return unquote(original)

    path_parts = parsed.path.strip("/").split("/")
    for part in path_parts:
        decoded = unquote(part)
        if decoded.startswith("http"):
            return decoded

    return None


def extract_domains_from_urls(urls: list[URLInfo]) -> list[str]:
    """Get unique domains from analysed URLs."""
    domains: set[str] = set()
    for url_info in urls:
        if url_info.domain:
            domains.add(url_info.domain.lower())
    return sorted(domains)


def extract_ips_from_text(text: str) -> list[str]:
    """Extract IP addresses from text."""
    ip_pattern = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
    ips: set[str] = set()
    for match in ip_pattern.finditer(text):
        ip = match.group(1)
        parts = ip.split(".")
        if all(0 <= int(p) <= 255 for p in parts):
            ips.add(ip)
    return sorted(ips)
