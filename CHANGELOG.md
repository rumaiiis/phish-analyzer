# Changelog

## 0.3.0

- Added STIX 2.1 bundle export for threat intel platform ingestion
- Added optional IOC enrichment via VirusTotal, AbuseIPDB, and URLhaus APIs
- Added HTML smuggling detection (Blob creation, createObjectURL, atob patterns)
- Added --demo flag to generate a sample report from synthetic phishing data
- Added defang/refang support for URLs, domains, and IP addresses in all output formats

## 0.2.0

- Added composite risk scoring (0-100) with severity classification and ATT&CK mapping
- Added URL unwrapping for Microsoft Safe Links, Proofpoint URL Defense (v2/v3), and Mimecast rewrites
- Added macro-enabled document and file type mismatch detection for attachments
- Added lookalike domain detection using Levenshtein distance and character substitution tables
- Five synthetic .eml samples covering common phishing scenarios

## 0.1.0

- Initial release
- EML file parsing with header, body, and attachment extraction
- SPF, DKIM, and DMARC result extraction from Authentication-Results header
- Reply-To and Return-Path mismatch detection
- URL extraction from text and HTML body with shortener flagging
- IOC extraction (URLs, domains, IPs, email addresses, SHA-256 hashes) with CSV export
