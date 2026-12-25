"""Command-line interface for auth-log-sentinel.

Example:
    python3 -m auth_log_sentinel samples/auth.log --year 2026 \\
        --json-out report.json --md-out report.md

With no output flags, the Markdown report is printed to stdout.
The tool only reads a local log file and writes local report files;
it never connects anywhere, blocks anything, or modifies the log.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from .detector import detect_brute_force, detect_rapid_ip_switching
from .parser import parse_lines
from .report import build_report, render_markdown


def _positive_int(value: str) -> int:
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="auth-log-sentinel",
        description=(
            "Analyze a Linux auth.log style file for SSH brute-force "
            "bursts and rapid IP switching, and write an incident report."
        ),
    )
    parser.add_argument("logfile", help="path to the auth.log style file to read")
    parser.add_argument(
        "--json-out",
        metavar="PATH",
        help="write the JSON incident report to this path",
    )
    parser.add_argument(
        "--md-out",
        metavar="PATH",
        help="write the Markdown incident report to this path",
    )
    parser.add_argument(
        "--year",
        type=int,
        default=datetime.now().year,
        help=(
            "year to assume for classic syslog timestamps, which carry "
            "no year (default: current year)"
        ),
    )
    parser.add_argument(
        "--brute-threshold",
        type=_positive_int,
        default=5,
        help="failed logins per IP+username that trigger a brute-force "
        "incident (default: 5)",
    )
    parser.add_argument(
        "--brute-window-seconds",
        type=_positive_int,
        default=300,
        help="sliding window for brute-force detection, in seconds "
        "(default: 300)",
    )
    parser.add_argument(
        "--ip-switch-window-seconds",
        type=_positive_int,
        default=600,
        help="max gap between same-user successes from different IPs "
        "that still flags rapid IP switching, in seconds (default: 600)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    log_path = Path(args.logfile)
    try:
        text = log_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"error: cannot read {log_path}: {exc.strerror or exc}",
              file=sys.stderr)
        return 2

    lines = text.splitlines()
    events, ignored = parse_lines(lines, year=args.year)
    incidents = detect_brute_force(
        events,
        threshold=args.brute_threshold,
        window_seconds=args.brute_window_seconds,
    ) + detect_rapid_ip_switching(
        events,
        window_seconds=args.ip_switch_window_seconds,
    )
    incidents.sort(key=lambda incident: incident.first_seen)

    report = build_report(
        source_name=str(log_path),
        total_lines=len(lines),
        ignored_lines=ignored,
        events=events,
        incidents=incidents,
        brute_threshold=args.brute_threshold,
        brute_window_seconds=args.brute_window_seconds,
        ip_switch_window_seconds=args.ip_switch_window_seconds,
    )

    wrote_file = False
    try:
        if args.json_out:
            Path(args.json_out).write_text(
                json.dumps(report, indent=2) + "\n", encoding="utf-8"
            )
            wrote_file = True
        if args.md_out:
            Path(args.md_out).write_text(
                render_markdown(report), encoding="utf-8"
            )
            wrote_file = True
    except OSError as exc:
        print(f"error: cannot write report: {exc.strerror or exc}",
              file=sys.stderr)
        return 2

    if not wrote_file:
        print(render_markdown(report), end="")

    summary = report["summary"]
    print(
        f"Parsed {summary['parsed_auth_events']} SSH auth events "
        f"({summary['failed_logins']} failed, "
        f"{summary['successful_logins']} successful); "
        f"{summary['incidents']} incident(s) flagged.",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
