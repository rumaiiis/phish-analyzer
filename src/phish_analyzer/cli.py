"""Command-line interface for phish-analyzer."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from .attachment_analyzer import analyse_attachments
from .email_parser import parse_email_file
from .enrichment import enrich_iocs, enrichment_available
from .header_analyzer import analyse_headers
from .ioc_extractor import export_csv, export_stix, extract_iocs
from .models import AnalysisReport
from .reporter import print_terminal_report, write_reports
from .scoring import calculate_risk
from .url_analyzer import extract_urls


def main(argv: list[str] | None = None) -> int:
    """Entry point for the CLI."""
    parser = argparse.ArgumentParser(
        prog="phish-analyzer",
        description="SOC triage tool for suspicious emails",
    )
    parser.add_argument(
        "input",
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
        "-v", "--verbose",
        action="store_true",
        help="Verbose logging output",
    )

    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
    )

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
