"""Command line entry point."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .checks import run_checks
from .fetch import FetchError, take_snapshot
from .models import Severity
from .report import FORMATS, to_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="websec-audit",
        description="Passive audit of a site's TLS, security headers, CSP, cookies and CORS.",
        epilog="Exit codes: 0 clean, 1 finding at or above --fail-on, 2 target or usage error.")
    parser.add_argument("target", help="URL or hostname (https is assumed)")
    parser.add_argument("-f", "--format", choices=sorted(FORMATS), default="text")
    parser.add_argument("-o", "--output", type=Path, help="write the report to a file")
    parser.add_argument("--fail-on", choices=["low", "medium", "high"],
                        help="exit with 1 if a finding reaches this severity")
    parser.add_argument("--timeout", type=float, default=10.0, help="seconds per request")
    parser.add_argument("--version", action="version", version=__version__)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        snapshot = take_snapshot(args.target, args.timeout)
    except (FetchError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    findings = run_checks(snapshot)
    if args.format == "text":
        report = to_text(snapshot, findings, colour=args.output is None and sys.stdout.isatty())
    else:
        report = FORMATS[args.format](snapshot, findings)

    if args.output:
        args.output.write_text(report, encoding="utf-8")
    else:
        sys.stdout.write(report)

    if args.fail_on and any(f.severity >= Severity.parse(args.fail_on) for f in findings):
        return 1
    return 0
