"""Inline SVG chart generators for HTML reports."""

from __future__ import annotations

import math


def gauge_svg(score: int, max_score: int = 100, label: str = "Risk Score") -> str:
    """Semicircular gauge for a 0-100 score."""
    pct = min(score / max_score, 1.0)
    if pct >= 0.75:
        color = "#e74c3c"
    elif pct >= 0.5:
        color = "#f1c40f"
    elif pct >= 0.25:
        color = "#3498db"
    else:
        color = "#00ff88"

    w, h = 240, 140
    cx, cy, r = 120, 120, 90
    start_angle = math.pi
    end_angle = start_angle + math.pi * pct

    sx, sy = cx + r * math.cos(start_angle), cy + r * math.sin(start_angle)
    ex, ey = cx + r * math.cos(end_angle), cy + r * math.sin(end_angle)
    large_arc = 1 if pct > 0.5 else 0

    return f"""<svg width="{w}" height="{h}" viewBox="0 0 {w} {h}" xmlns="http://www.w3.org/2000/svg">
  <path d="M {cx - r} {cy} A {r} {r} 0 1 1 {cx + r} {cy}" fill="none" stroke="#1a1f1a" stroke-width="16" stroke-linecap="round"/>
  <path d="M {sx:.1f} {sy:.1f} A {r} {r} 0 {large_arc} 1 {ex:.1f} {ey:.1f}" fill="none" stroke="{color}" stroke-width="16" stroke-linecap="round"/>
  <text x="{cx}" y="{cy - 10}" text-anchor="middle" font-family="monospace" font-size="36" font-weight="bold" fill="{color}">{score}</text>
  <text x="{cx}" y="{cy + 15}" text-anchor="middle" font-family="sans-serif" font-size="12" fill="#8b949e">{label}</text>
</svg>"""


def auth_badges_svg(spf: str, dkim: str, dmarc: str) -> str:
    """SPF/DKIM/DMARC pass/fail indicator badges."""
    badges = []
    x = 0
    for name, result in [("SPF", spf), ("DKIM", dkim), ("DMARC", dmarc)]:
        low = result.lower()
        if "pass" in low:
            bg, fg = "#0d3520", "#00ff88"
            icon = "&#10003;"
        elif "fail" in low or "none" in low:
            bg, fg = "#3d1518", "#e74c3c"
            icon = "&#10007;"
        else:
            bg, fg = "#2d1d04", "#f1c40f"
            icon = "?"
        badges.append(
            f'<g transform="translate({x}, 0)">'
            f'<rect width="100" height="38" rx="6" fill="{bg}" stroke="{fg}" stroke-width="1" stroke-opacity="0.3"/>'
            f'<text x="50" y="15" text-anchor="middle" font-family="sans-serif" font-size="10" fill="#8b949e">{name}</text>'
            f'<text x="38" y="31" text-anchor="middle" font-family="monospace" font-size="14" fill="{fg}">{icon}</text>'
            f'<text x="62" y="31" text-anchor="middle" font-family="monospace" font-size="11" fill="{fg}">{result[:8]}</text>'
            f'</g>'
        )
        x += 110
    return f'<svg width="{x}" height="42" xmlns="http://www.w3.org/2000/svg">{"".join(badges)}</svg>'


def ioc_summary_cards_svg(urls: int, domains: int, ips: int, hashes: int) -> str:
    """Summary cards showing IOC counts by type."""
    cards = []
    items = [
        ("URLs", urls, "#3498db"),
        ("Domains", domains, "#f1c40f"),
        ("IPs", ips, "#e74c3c"),
        ("Hashes", hashes, "#00ff88"),
    ]
    x = 0
    for label, count, color in items:
        cards.append(
            f'<g transform="translate({x}, 0)">'
            f'<rect width="110" height="60" rx="6" fill="#161b22" stroke="#30363d" stroke-width="1"/>'
            f'<text x="55" y="28" text-anchor="middle" font-family="monospace" font-size="22" font-weight="bold" fill="{color}">{count}</text>'
            f'<text x="55" y="48" text-anchor="middle" font-family="sans-serif" font-size="11" fill="#8b949e">{label}</text>'
            f'</g>'
        )
        x += 120
    return f'<svg width="{x}" height="64" xmlns="http://www.w3.org/2000/svg">{"".join(cards)}</svg>'
