# Contributing to Phish Analyzer

Contributions welcome. New URL unwrapper targets, attachment inspection types, IOC extraction improvements, and bug fixes all appreciated.

## Setup

```bash
git clone https://github.com/rumaiiis/phish-analyzer.git
cd phish-analyzer
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Running Tests

```bash
pytest
pytest --cov=phish_analyzer
```

Tests use synthetic email samples. No real phishing emails required.

## Code Style

- Format with **black** (line length 100)
- Lint with **ruff**
- Type hints encouraged

```bash
black --line-length 100 src/ tests/
ruff check src/ tests/
```

## What to Contribute

- **URL unwrappers** -- support for additional safe link providers (beyond Safe Links, Proofpoint, Mimecast)
- **Attachment analyzers** -- new file type inspection (macro detection, archive unpacking)
- **IOC extraction** -- improved regex patterns for domains, IPs, hashes
- **Export formats** -- new output formats beyond CSV and STIX 2.1
- **Risk scoring** -- refinements to the email risk scoring algorithm
- **Bug fixes** -- header parsing edge cases, encoding issues

## Adding a URL Unwrapper

1. Add unwrapper logic in the appropriate module
2. Handle the provider's URL encoding scheme
3. Include fallback for unreachable redirect targets
4. Write tests with synthetic wrapped URLs
5. Update the README supported providers list

## Submitting a PR

1. Fork the repo and create a feature branch
2. Write tests for new functionality
3. Run `pytest` and confirm all tests pass
4. Keep commits focused -- one logical change per commit
5. Open a PR describing what changed and why

## Data Rules

- All test emails must be synthetic -- never commit real phishing samples
- Use .test domains, RFC 5737 IPs, fictional sender addresses
- No real email headers or customer data
- Sanitize any sample content before committing

## Questions

Open an issue for bugs, feature requests, or questions.
