"""Command-line interface: ``python -m webscan``."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from webscan import __version__
from webscan.fetch import ScopeError
from webscan.report import FORMATS
from webscan.scanner import scan

GRADE_ORDER = "ABCDF"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m webscan",
        description="Passively check a web server's security headers, cookies, TLS and exposed files. "
        "Only scan systems you own or are authorised to test.",
    )
    parser.add_argument("url", help="the page to check, for example http://localhost:8000/")
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="allow a target other than localhost (you confirm you are authorised to test it)",
    )
    parser.add_argument("--format", choices=sorted(FORMATS), default="text", help="output format (default: text)")
    parser.add_argument("-o", "--output", type=Path, help="write the report to a file instead of stdout")
    parser.add_argument("--no-files", action="store_true", help="skip the exposed-file checks")
    parser.add_argument("--timeout", type=float, default=10.0, help="seconds per request (default: 10)")
    parser.add_argument(
        "--fail-under",
        choices=list(GRADE_ORDER[:-1]),
        help="exit with status 1 if the grade is worse than this, for use in CI",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="log each request")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING, format="%(levelname)s %(message)s")
    if args.timeout <= 0:
        print("error: --timeout must be positive", file=sys.stderr)
        return 2
    try:
        result = scan(args.url, allow_remote=args.allow_remote, check_files=not args.no_files, timeout=args.timeout)
    except (ScopeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    report = FORMATS[args.format](result)
    if args.output:
        args.output.write_text(report + ("" if report.endswith("\n") else "\n"), encoding="utf-8")
        print(f"report written to {args.output} (grade {result.grade})")
    else:
        print(report)

    if args.fail_under and GRADE_ORDER.index(result.grade) > GRADE_ORDER.index(args.fail_under):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
