"""Command-line interface for phish-analyzer."""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

from .attachment_analyzer import analyse_attachments
from .email_parser import parse_email_file
from .enrichment import enrich_iocs, enrichment_available
from .header_analyzer import analyse_headers
from .ioc_extractor import export_csv, export_stix, extract_iocs
from .models import (
    AnalysisReport,
    AttachmentInfo,
    EmailMessage,
    HeaderAnalysis,
    IOC,
    RiskScore,
    URLInfo,
)
from .reporter import generate_html_report, print_terminal_report, write_reports
from .scoring import calculate_risk
from .url_analyzer import extract_urls


def _build_demo_data() -> AnalysisReport:
    """Build a synthetic phishing analysis report for demonstration purposes."""
    email = EmailMessage(
        subject="Urgent: Verify Your Account",
        from_addr="support@secure-banking.test",
        from_display="Secure Banking Support",
        to_addrs=["user@example.test"],
        reply_to="noreply@secure-banking-alerts.test",
        return_path="bounce@spoofed-mailer.test",
        date=datetime(2025, 11, 15, 9, 32, 0, tzinfo=timezone.utc),
        message_id="<fake-msg-id-8a3f2c@secure-banking.test>",
        headers={
            "X-Mailer": "PhishKit v3.1",
            "X-Originating-IP": "198.51.100.42",
        },
        body_text=(
            "Dear Customer,\n\n"
            "We have detected unusual activity on your account. "
            "Please verify your identity immediately by clicking the link below.\n\n"
            "https://secure-banking-login.test/verify?token=abc123\n\n"
            "If you do not verify within 24 hours, your account will be suspended.\n\n"
            "Sincerely,\nSecure Banking Support Team"
        ),
        body_html="",
        attachments=[],
        raw_headers="",
    )

    header_analysis = HeaderAnalysis(
        spf_result="fail",
        dkim_result="pass",
        dmarc_result="fail",
        reply_to_mismatch=True,
        return_path_mismatch=True,
        display_name_spoofing=True,
        lookalike_domain="secure-banking.test (impersonates securebank.test)",
        received_chain=[
            "from mail-out.spoofed-mailer.test (198.51.100.42)",
            "by mx.example.test (192.0.2.10)",
        ],
        originating_ip="198.51.100.42",
        auth_warnings=[
            "SPF check failed: sender IP not authorized for secure-banking.test",
            "DMARC policy failure: alignment check did not pass",
            "Reply-To domain differs from envelope sender domain",
            "Return-Path does not match From header domain",
        ],
    )

    urls = [
        URLInfo(
            original_url="https://secure-banking-login.test/verify?token=abc123",
            defanged="hxxps://secure-banking-login[.]test/verify?token=abc123",
            domain="secure-banking-login.test",
            is_shortened=False,
            is_safe_link=False,
        ),
        URLInfo(
            original_url="https://t.redirect-service.test/r/3kX9z",
            defanged="hxxps://t[.]redirect-service[.]test/r/3kX9z",
            unwrapped_url="https://credential-harvest.test/login",
            domain="redirect-service.test",
            is_shortened=True,
            is_safe_link=False,
        ),
        URLInfo(
            original_url="https://cdn.phish-assets.test/logo.png",
            defanged="hxxps://cdn[.]phish-assets[.]test/logo.png",
            domain="phish-assets.test",
            is_shortened=False,
            is_safe_link=False,
        ),
        URLInfo(
            original_url="https://safelink.mailprovider.test/?url=https://credential-harvest.test/form",
            defanged="hxxps://safelink[.]mailprovider[.]test/?url=hxxps://credential-harvest[.]test/form",
            unwrapped_url="https://credential-harvest.test/form",
            domain="mailprovider.test",
            is_shortened=False,
            is_safe_link=True,
        ),
    ]

    attachments = [
        AttachmentInfo(
            filename="account_verification.html",
            content_type="text/html",
            size=4096,
            magic_type="HTML document",
            extension=".html",
            type_mismatch=False,
            sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            is_risky=True,
            risk_reason="HTML attachment may contain credential harvesting form",
        ),
    ]

    iocs = [
        IOC(type="domain", value="secure-banking-login.test",
            defanged="secure-banking-login[.]test", context="Phishing URL domain"),
        IOC(type="domain", value="credential-harvest.test",
            defanged="credential-harvest[.]test", context="Unwrapped redirect target"),
        IOC(type="domain", value="phish-assets.test",
            defanged="phish-assets[.]test", context="Hosts phishing page assets"),
        IOC(type="ip", value="198.51.100.42",
            defanged="198.51.100[.]42", context="Originating mail server IP"),
        IOC(type="url", value="https://secure-banking-login.test/verify?token=abc123",
            defanged="hxxps://secure-banking-login[.]test/verify?token=abc123",
            context="Primary credential phishing link"),
        IOC(type="url", value="https://credential-harvest.test/login",
            defanged="hxxps://credential-harvest[.]test/login",
            context="Redirect destination for shortened URL"),
        IOC(type="url", value="https://credential-harvest.test/form",
            defanged="hxxps://credential-harvest[.]test/form",
            context="Unwrapped Safe Link destination"),
        IOC(type="sha256",
            value="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            defanged="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            context="HTML attachment hash"),
    ]

    risk_score = RiskScore(
        score=82,
        severity="high",
        reasons=[
            "SPF authentication failed for sender domain",
            "DMARC policy check failed",
            "Reply-To address does not match sender domain",
            "Return-Path does not match From header",
            "Display name spoofing detected",
            "Lookalike domain identified",
            "URL redirects through a shortener service",
            "HTML attachment with potential credential harvesting form",
        ],
        mitre_techniques=[
            "T1566.001 - Spearphishing Attachment",
            "T1598.003 - Spearphishing Link",
            "T1036.005 - Masquerading: Match Legitimate Name",
        ],
    )

    return AnalysisReport(
        email=email,
        header_analysis=header_analysis,
        urls=urls,
        attachments=attachments,
        iocs=iocs,
        risk_score=risk_score,
    )


def main(argv: list[str] | None = None) -> int:
    """Entry point for the CLI."""
    parser = argparse.ArgumentParser(
        prog="phish-analyzer",
        description="SOC triage tool for suspicious emails",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
examples:
  # Analyze a suspicious .eml file and view results in terminal
  phish-analyzer suspicious_message.eml

  # Full analysis with HTML report and IOC enrichment
  phish-analyzer phish.eml -o ./reports --format terminal,html,csv --enrich

  # Export IOCs in STIX format for threat intel platform ingestion
  phish-analyzer phish.eml -o ./intel --format stix

  # Batch triage: analyze and export CSV for SIEM correlation
  phish-analyzer alert_12345.eml -o ./case-2025-1234 --format csv,html

  # Quick header-only check without defanging (for internal tooling)
  phish-analyzer quarantined.eml --no-defang --format terminal

  # Generate a demo report to preview the HTML output
  phish-analyzer --demo

  # Verbose mode for debugging parser issues
  phish-analyzer malformed.eml -v --format terminal
""",
    )
    parser.add_argument(
        "input",
        nargs="?",
        default=None,
        help="Path to .eml or .msg file",
    )
    parser.add_argument(
        "-o", "--output",
        default="./output",
        help="Output directory (default: ./output)",
    )
    parser.add_argument(
        "--format",
        default="terminal,html",
        help="Comma-separated output formats: terminal, md, html, csv, stix (default: terminal,html)",
    )
    parser.add_argument(
        "--enrich",
        action="store_true",
        help="Enable IOC enrichment via API (requires VT_API_KEY, ABUSEIPDB_API_KEY env vars)",
    )
    parser.add_argument(
        "--no-defang",
        action="store_true",
        help="Do not defang IOCs in output",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Generate a demo HTML report using synthetic phishing data (no input file required)",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Verbose logging output",
    )

    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
    )

    # Handle --demo mode: generate a report from synthetic data and exit.
    if args.demo:
        report = _build_demo_data()
        out_path = Path("demo-report.html")
        out_path.write_text(generate_html_report(report), encoding="utf-8")
        print(f"Demo report written to: {out_path}")
        return 0

    if args.input is None:
        parser.error("the following arguments are required: input")

    input_path = Path(args.input)
    if not input_path.exists():
        print(f"Error: file not found: {args.input}", file=sys.stderr)
        return 1

    if input_path.suffix.lower() not in (".eml", ".msg"):
        print(f"Error: unsupported file type: {input_path.suffix}", file=sys.stderr)
        return 1

    formats = [f.strip() for f in args.format.split(",")]

    try:
        email_msg = parse_email_file(input_path)
    except Exception as e:
        print(f"Error parsing email: {e}", file=sys.stderr)
        return 1

    header_analysis = analyse_headers(email_msg)
    urls = extract_urls(email_msg.body_text, email_msg.body_html)
    attachments = analyse_attachments(email_msg.attachments)

    report = AnalysisReport(
        email=email_msg,
        header_analysis=header_analysis,
        urls=urls,
        attachments=attachments,
    )

    report.iocs = extract_iocs(report)
    report.risk_score = calculate_risk(report)

    if args.enrich:
        available = enrichment_available()
        if any(available.values()):
            report.enrichments = enrich_iocs(report.iocs)
        else:
            logging.warning("No enrichment API keys found. Set VT_API_KEY or ABUSEIPDB_API_KEY.")

    out_dir = Path(args.output)

    written = write_reports(report, str(out_dir), formats)

    if "csv" in formats:
        csv_path = out_dir / "iocs.csv"
        out_dir.mkdir(parents=True, exist_ok=True)
        csv_path.write_text(export_csv(report.iocs), encoding="utf-8")
        written.append(str(csv_path))

    if "stix" in formats:
        stix_path = out_dir / "iocs.stix.json"
        out_dir.mkdir(parents=True, exist_ok=True)
        stix_path.write_text(export_stix(report.iocs, report), encoding="utf-8")
        written.append(str(stix_path))

    if written:
        print(f"\nReports written to: {out_dir}")
        for path in written:
            print(f"  {path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
