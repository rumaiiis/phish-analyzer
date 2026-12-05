# phish-analyzer

[![CI](https://github.com/rumaiiis/phish-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/phish-analyzer/actions/workflows/ci.yml)

![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square) ![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)
[![CodeQL](https://github.com/rumaiiis/phish-analyzer/actions/workflows/codeql.yml/badge.svg)](https://github.com/rumaiiis/phish-analyzer/actions/workflows/codeql.yml)

One command replaces the manual phishing triage workflow: check auth headers, extract URLs, inspect attachments, pull IOCs, score risk, map to ATT&CK.

```bash
phish-analyzer suspicious.eml -o ./output --format html,csv,stix
```

![phish-analyzer report](docs/screenshots/report.png)

Works fully offline. Optional enrichment (VirusTotal, AbuseIPDB, URLhaus) if you set the API keys.

## What it checks

**Headers** -- SPF, DKIM, DMARC pass/fail from Authentication-Results. Flags Reply-To mismatches, Return-Path mismatches, display name spoofing, and lookalike domains.

**URLs** -- Extracts from both text and HTML body. Unwraps Microsoft Safe Links, Proofpoint URL Defense (v2/v3), and Mimecast rewrites. Flags shorteners. Defangs everything in output.

**Attachments** -- Magic byte file type detection, extension mismatch flagging, macro-enabled document detection. Catches HTML smuggling patterns (Blob creation, createObjectURL, atob).

**IOCs** -- URLs, domains, IPs, email addresses, SHA-256 hashes. Exports as CSV or STIX 2.1 bundle.

## Risk scoring

Composite 0-100 score. Each finding adds points:

| Finding | Points |
| --- | --- |
| SPF fail/softfail | +20 |
| DKIM fail | +15 |
| DMARC fail | +20 |
| Reply-To mismatch | +15 |
| Display name spoofing | +20 |
| Lookalike domain | +25 |
| Macro-enabled document | +20 |
| HTML smuggling indicators | +25 |
| Risky attachment type | +20 |
| File type mismatch | +15 |
| Return-Path mismatch | +10 |
| URL shortener | +5 each |
| 3+ IOC types | +10 |

Severity: Low (0-25), Medium (26-50), High (51-75), Critical (76-100). Maps to T1566.001 (attachment) and T1566.002 (link).

## Sample output

```text
$ phish-analyzer samples/invoice-macro.eml -o ./output --format html,csv
[+] Parsing: invoice-macro.eml
[+] From: "Microsoft 365 Team" <billing@m1crosoft-365.test>

    Authentication:
    [!] SPF:   FAIL (sender IP not in SPF record)
    [!] DKIM:  FAIL (signature mismatch)
    [!] DMARC: FAIL (policy: reject)
    [!] Reply-To mismatch: support@m1crosoft-365.test

    URLs extracted: 3
    [!] https://m1crosoft-365.test/invoice/download    (lookalike domain)
    [-] https://aka.ms/privacy                         (legitimate)
    [-] https://aka.ms/unsubscribe                     (legitimate)

    Attachments: 1
    [!] Invoice_Dec2024.xlsm  (macro-enabled, 48.2 KB)
        Type: Microsoft Excel (macro)
        VBA macros detected: AutoOpen, Shell()

    IOCs: 2 domains, 3 URLs, 1 IP, 1 hash

    Risk Score: 85/100 (CRITICAL)
    ATT&CK: T1566.001 (Spearphishing Attachment)

[*] HTML report -> output/report.html
[*] IOC CSV    -> output/iocs.csv
```

## Included samples

Five synthetic emails covering common scenarios:

| Sample | What it tests |
| --- | --- |
| `sample_01_spf_fail.eml` | SPF/DMARC failure + phishing URL |
| `sample_02_spoofed_display.eml` | Display name spoofing + Reply-To mismatch |
| `sample_03_safe_links.eml` | Safe Links, Proofpoint, shortener unwrapping |
| `sample_04_macro_attachment.eml` | Macro-enabled .docm, auth failures |
| `sample_05_html_smuggling.eml` | JavaScript Blob/createObjectURL smuggling |

All domains are `.test` / `example.com` (RFC 2606), all IPs from RFC 5737 ranges.

## Install

```bash
git clone https://github.com/rumaiiis/phish-analyzer.git
cd phish-analyzer
pip install -e .

# Optional
pip install extract-msg   # .msg support
pip install requests       # API enrichment
```

## Usage

```bash
# Quick triage
phish-analyzer suspicious.eml

# All output formats
phish-analyzer suspicious.eml -o ./output --format terminal,html,md,csv,stix

# With enrichment
export VT_API_KEY="your-key"
export ABUSEIPDB_API_KEY="your-key"
phish-analyzer suspicious.eml --enrich --format html,csv,stix
```

## Enrichment

| Service | Env var | Notes |
| --- | --- | --- |
| VirusTotal | `VT_API_KEY` | Free tier: 4 req/min |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | Free tier: 1000/day |
| URLhaus | None | Free public API |

Enrichment is optional. Full analysis works without any keys.

## Tests

```bash
PYTHONPATH=src pytest tests/ -v
```

## Limitations

- Lookalike detection uses Levenshtein distance and a small substitution table. Won't catch all homoglyph/IDN attacks.
- Shortened URLs are flagged but not resolved (no network calls in offline mode).
- HTML smuggling detection is pattern-based. Obfuscated JS may evade it.
- Attachment analysis is static only. No YARA, no sandbox.
- `.msg` parsing needs the extract-msg package, which can be finicky on some platforms.
- Validated against synthetic samples only.

## Related

- [threat-intel-aggregator](https://github.com/rumaiiis/threat-intel-aggregator) -- IOC feed aggregation with STIX/Sentinel export
- [yara-forge](https://github.com/rumaiiis/yara-forge) -- YARA rule development workbench
- [ir-playbook-runner](https://github.com/rumaiiis/ir-playbook-runner) -- YAML-based IR playbook execution

## Author

**Rumais PP** -- Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT
