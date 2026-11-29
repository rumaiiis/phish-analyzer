# Sample Emails

These are **synthetic** email files created for testing phish-analyzer. They do not contain real phishing content, real credentials, or data from any organisation.

## Samples

| File | Scenario | Key indicators |
| --- | --- | --- |
| sample_01_spf_fail.eml | SPF failure with phishing URL | SPF fail, DMARC fail, Return-Path mismatch |
| sample_02_spoofed_display.eml | Display name spoofing | Display name contains fake email, Reply-To mismatch |
| sample_03_safe_links.eml | Wrapped URLs (Safe Links, Proofpoint) | Microsoft Safe Links, Proofpoint URL Defense, URL shortener |
| sample_04_macro_attachment.eml | Macro-enabled Office attachment | SPF fail, DKIM fail, .docm attachment |
| sample_05_html_smuggling.eml | HTML smuggling attachment | HTML file with JavaScript Blob creation and auto-download |

## Technical details

- All sender domains use `.test` TLD (RFC 2606) or `example.com` (RFC 2606)
- All IP addresses use 198.51.100.0/24 (RFC 5737 documentation range)
- Attachment content is synthetic and non-functional
- The HTML smuggling sample contains JavaScript patterns that match real smuggling techniques but the payload is harmless synthetic data
