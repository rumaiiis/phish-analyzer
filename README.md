# phish-analyzer

[![CI](https://github.com/rumaiiis/phish-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/phish-analyzer/actions/workflows/ci.yml)

> **Status:** Initial release: all modules functional, validated against synthetic sample emails

Command-line SOC triage tool for suspicious emails. Parses `.eml` or `.msg` files, analyses headers, URLs, and attachments, extracts IOCs, scores risk, and generates incident reports.

![phish-analyzer report](docs/screenshots/report.png)

*HTML report for a synthetic macro-attachment phishing sample.*

## Overview

SOC analysts spend significant time triaging phishing emails: checking authentication headers, extracting URLs, inspecting attachments, and gathering IOCs. phish-analyzer automates this workflow into a single command that produces a structured report with a risk score and ATT&CK mapping.

The tool works fully offline. Optional enrichment via VirusTotal, AbuseIPDB, and URLhaus can be enabled with API keys.

## Features

- **Email parsing**: `.eml` (stdlib) and `.msg` (via extract-msg) format support
- **Header analysis**: SPF, DKIM, DMARC result extraction from Authentication-Results
- **Spoofing detection**: Reply-To mismatch, Return-Path mismatch, display name spoofing, lookalike domain detection
- **URL analysis**: extraction from text and HTML, defanging, URL shortener detection
- **URL unwrapping**: Microsoft Safe Links, Proofpoint URL Defense (v2/v3), Mimecast rewrites
- **Attachment inspection**: magic byte file type detection, extension mismatch, risky type flagging
- **HTML smuggling detection**: identifies Blob creation, createObjectURL, atob patterns in HTML attachments
- **IOC extraction**: URLs, domains, IPs, email addresses, file hashes (SHA-256)
- **IOC export**: CSV and STIX 2.1 bundle (JSON)
- **Risk scoring**: 0-100 composite score with severity levels and contributing reasons
- **MITRE ATT&CK mapping**: T1566.001 (Spearphishing Attachment), T1566.002 (Spearphishing Link)
- **Optional enrichment**: VirusTotal, AbuseIPDB, URLhaus (via environment variable API keys)
- **Reports**: terminal summary, Markdown, and styled HTML with dark theme

## Architecture

```mermaid
flowchart LR
    A[".eml / .msg"] --> B[Email Parser]
    B --> C[Header Analyzer]
    B --> D[URL Analyzer]
    B --> E[Attachment Analyzer]
    C --> F[IOC Extractor]
    D --> F
    E --> F
    F --> G{Enrichment Enabled?}
    G -- Yes --> H[VT / AbuseIPDB / URLhaus]
    G -- No --> I[Risk Scorer]
    H --> I
    I --> J[Reporter]
    J --> K[Terminal]
    J --> L[HTML Report]
    J --> M[Markdown Report]
    J --> N[CSV IOCs]
    J --> O[STIX 2.1 Bundle]
```

## Installation

```bash
git clone https://github.com/rumaiiis/phish-analyzer.git
cd phish-analyzer
pip install -e .

# Optional: .msg support
pip install extract-msg

# Optional: enrichment APIs
pip install requests
```

## Usage

### Basic analysis

```bash
phish-analyzer samples/sample_01_spf_fail.eml
```

### Full analysis with all output formats

```bash
phish-analyzer samples/sample_03_safe_links.eml \
  -o ./output \
  --format terminal,html,md,csv,stix
```

### With API enrichment

```bash
export VT_API_KEY="your-virustotal-key"
export ABUSEIPDB_API_KEY="your-abuseipdb-key"

phish-analyzer suspicious.eml --enrich --format html,csv,stix
```

### CLI options

```
phish-analyzer <input.eml|input.msg> [options]

  -o, --output DIR         Output directory (default: ./output)
  --format FORMATS         Comma-separated: terminal, html, md, csv, stix (default: terminal,html)
  --enrich                 Enable API enrichment (requires env var API keys)
  --no-defang              Do not defang IOCs in output
  -v, --verbose            Verbose logging
```

## Sample Output

The HTML report includes:

- **Email summary**: subject, sender, recipients, timestamps
- **Risk score**: large colour-coded score box (0-100) with severity level
- **Authentication results**: SPF, DKIM, DMARC with pass/fail status
- **Warnings**: authentication failures, mismatches, spoofing indicators
- **URLs table**: defanged URLs with Safe Link and shortener flags
- **Attachments table**: filenames, sizes, magic byte types, extension mismatches, risk flags
- **IOC table**: all extracted indicators with type and context
- **Enrichment results** (when enabled): VirusTotal, AbuseIPDB, URLhaus verdicts

The CSV export contains one row per IOC with type, value, defanged value, and context. The STIX 2.1 bundle contains indicator objects with proper patterns for each IOC type.

## Included Samples

| File | Scenario | Key Triggers |
| --- | --- | --- |
| sample_01_spf_fail.eml | SPF/DMARC failure with phishing URL | SPF fail, DMARC fail, Return-Path mismatch |
| sample_02_spoofed_display.eml | Display name spoofing | Fake email in display name, Reply-To mismatch |
| sample_03_safe_links.eml | Wrapped URLs | Safe Links, Proofpoint, URL shortener |
| sample_04_macro_attachment.eml | Macro-enabled Office document | SPF/DKIM fail, .docm attachment |
| sample_05_html_smuggling.eml | HTML smuggling | JavaScript Blob/createObjectURL patterns |

All samples are synthetic with RFC 2606 domains (.test, example.com) and RFC 5737 IPs (198.51.100.0/24).

## Risk Scoring

| Finding | Points | MITRE |
| --- | --- | --- |
| SPF fail/softfail | +20 | - |
| DKIM fail | +15 | - |
| DMARC fail | +20 | - |
| Reply-To mismatch | +15 | - |
| Return-Path mismatch | +10 | - |
| Display name spoofing | +20 | - |
| Lookalike domain | +25 | - |
| URL shortener | +5 each | T1566.002 |
| Risky attachment type | +20 | T1566.001 |
| File type mismatch | +15 | T1566.001 |
| Macro-enabled document | +20 | T1566.001 |
| HTML smuggling indicators | +25 | T1566.001 |
| Multiple IOC types (3+) | +10 | - |

Score is capped at 100. Severity: Low (0-25), Medium (26-50), High (51-75), Critical (76-100).

## MITRE ATT&CK Coverage

| Technique | ID | Description |
| --- | --- | --- |
| Phishing: Spearphishing Attachment | T1566.001 | Risky, macro-enabled, or type-mismatched attachments |
| Phishing: Spearphishing Link | T1566.002 | Suspicious URLs including shortened and wrapped links |

## Enrichment Setup

| Service | Environment Variable | Notes |
| --- | --- | --- |
| VirusTotal | `VT_API_KEY` | Free tier: 4 requests/minute |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | Free tier: 1000 checks/day |
| URLhaus | None required | Free public API from abuse.ch |

Enrichment is fully optional. The tool produces complete analysis without any API keys.

## Running Tests

```bash
pip install pytest
PYTHONPATH=src pytest tests/ -v
```

## Limitations

1. **Synthetic validation only.** All testing uses the included synthetic samples. The tool has not been validated against a large corpus of real phishing emails.
2. **Lookalike detection is basic.** The domain comparison uses Levenshtein distance and a small substitution table. It does not cover all homoglyph or internationalized domain attacks.
3. **No recursive URL following.** Shortened URLs are flagged but not resolved (would require network access).
4. **HTML smuggling heuristics.** Detection relies on pattern matching for common smuggling JavaScript functions. Obfuscated variants may be missed.
5. **No YARA or sandbox.** Attachment analysis is static (magic bytes, extension, hashing). There is no dynamic analysis or YARA rule scanning.
6. **.msg support requires extract-msg.** The optional dependency may not install on all platforms.

## Roadmap

- [x] Email parsing (.eml and .msg)
- [x] Header authentication analysis
- [x] Spoofing and lookalike detection
- [x] URL extraction, defanging, and unwrapping
- [x] Attachment analysis with magic byte detection
- [x] HTML smuggling detection
- [x] IOC extraction and STIX 2.1 export
- [x] Risk scoring with ATT&CK mapping
- [x] Terminal, Markdown, and HTML reports
- [x] Optional API enrichment
- [ ] Recursive URL resolution (follow shorteners and redirects)
- [ ] YARA rule scanning for attachments
- [ ] QR code extraction from email body images
- [ ] Bulk analysis mode (process a folder of emails)
- [ ] Integration with TheHive or SOAR platforms
- [ ] Internationalized domain name (IDN) homoglyph detection

## See Also

- [threat-intel-aggregator](https://github.com/rumaiiis/threat-intel-aggregator) -- IOC aggregation from public feeds with STIX/Sentinel export
- [yara-forge](https://github.com/rumaiiis/yara-forge) -- YARA rule development workbench for malware analysis
- [ir-playbook-runner](https://github.com/rumaiiis/ir-playbook-runner) -- YAML-based IR playbook execution with API integrations

## Author

**Rumais PP** · Cyber Threat Detection Engineer · [rumaiiis.github.io](https://rumaiiis.github.io) · [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT
