"""Tests for URL analyzer."""

from phish_analyzer.url_analyzer import (
    defang_url,
    extract_urls,
    unwrap_url,
)


def test_defang_url_https() -> None:
    result = defang_url("https://evil.example.com/phish")
    assert "hxxps://" in result
    assert "[.]" in result


def test_defang_url_http() -> None:
    result = defang_url("http://evil.example.com/phish")
    assert "hxxp://" in result


def test_unwrap_safe_links() -> None:
    url = "https://nam01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.test%2Fpage&data=abc"
    result = unwrap_url(url)
    assert result == "https://evil.test/page"


def test_unwrap_proofpoint_v2() -> None:
    url = "https://urldefense.proofpoint.com/v2/url?u=https-3A__evil.test_page&d=a&c=b&r=c&m=d&s=e&e="
    result = unwrap_url(url)
    assert result is not None
    assert "evil.test" in result


def test_unwrap_mimecast() -> None:
    url = "https://protect-us.mimecast.com/s/abc?url=https%3A%2F%2Fevil.test%2Fpage"
    result = unwrap_url(url)
    assert result is not None
    assert "evil.test" in result


def test_unwrap_normal_url_returns_none() -> None:
    result = unwrap_url("https://example.com/page")
    assert result is None


def test_extract_urls_from_text() -> None:
    text = "Visit https://evil.test/phish and also http://other.test/page"
    urls = extract_urls(text, "")
    assert len(urls) == 2
    domains = {u.domain for u in urls}
    assert "evil.test" in domains
    assert "other.test" in domains


def test_extract_urls_from_html() -> None:
    html_body = '<a href="https://evil.test/link">click</a>'
    urls = extract_urls("", html_body)
    assert len(urls) >= 1
    assert any(u.domain == "evil.test" for u in urls)


def test_shortener_detected() -> None:
    text = "Click https://bit.ly/3xSynth"
    urls = extract_urls(text, "")
    shortened = [u for u in urls if u.is_shortened]
    assert len(shortened) == 1


def test_safe_link_flagged() -> None:
    text = "https://nam01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.test&data=abc"
    urls = extract_urls(text, "")
    safe = [u for u in urls if u.is_safe_link]
    assert len(safe) == 1
