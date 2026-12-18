"""Command-line interface: ``ssh-sentinel /var/log/auth.log``."""

from __future__ import annotations

import argparse
import os
import sys
from datetime import timedelta
from pathlib import Path
from typing import List, Optional

from . import __version__
from .analyzer import analyze_files
from .detectors import SEVERITIES, SEVERITY_RANK, DetectionConfig
from .report import blocklist_ips, render_blocklist, render_json, render_markdown, render_text

EXAMPLES = """\
examples:
  ssh-sentinel /var/log/auth.log
  sudo ssh-sentinel /var/log/auth.log.1 /var/log/auth.log -f markdown -o report.md
  journalctl -u ssh -o short-iso | ssh-sentinel -
  ssh-sentinel auth.log --allow 10.0.0.0/8 --blocklist block.sh --blocklist-format ufw
  ssh-sentinel auth.log --fail-on high   # exit 2 for cron/CI alerting

exit status: 0 ok, 1 error, 2 a finding met --fail-on
"""


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def _positive_float(value: str) -> float:
    number = float(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ssh-sentinel",
        description=(
            "Detect SSH brute force, password spraying and compromised accounts in "
            "Linux auth logs, mapped to MITRE ATT&CK."
        ),
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "logs",
        nargs="+",
        metavar="LOG",
        help="auth.log / secure file, .gz rotation, or - for stdin (rotations oldest first)",
    )
    parser.add_argument("-f", "--format", choices=["text", "markdown", "json"], default="text")
    parser.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE")
    parser.add_argument(
        "--year", type=int, help="year for syslog timestamps, which omit it (default: this year)"
    )
    parser.add_argument("--no-color", action="store_true", help="disable colored output")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    tuning = parser.add_argument_group("detection tuning")
    tuning.add_argument(
        "--threshold", type=_positive_int, default=10, metavar="N",
        help="failed logins from one IP inside the window that count as brute force (default 10)",
    )
    tuning.add_argument(
        "--window", type=_positive_float, default=5, metavar="MINUTES",
        help="sliding time window in minutes (default 5)",
    )
    tuning.add_argument(
        "--spray-users", type=_positive_int, default=5, metavar="N",
        help="distinct usernames from one IP that count as spraying (default 5)",
    )
    tuning.add_argument(
        "--distributed-ips", type=_positive_int, default=5, metavar="N",
        help="distinct IPs failing on one account inside the window (default 5)",
    )
    tuning.add_argument(
        "--compromise-failures", type=_positive_int, default=5, metavar="N",
        help="failures before a success that mark an account compromised (default 5)",
    )
    tuning.add_argument(
        "--allow", action="append", default=[], metavar="IP_OR_CIDR",
        help="trusted source to ignore, e.g. 10.0.0.0/8 (repeatable)",
    )

    response = parser.add_argument_group("response")
    response.add_argument(
        "--min-severity", choices=SEVERITIES, default="low",
        help="only show findings at or above this severity",
    )
    response.add_argument("--blocklist", metavar="FILE", help="write attacker IPs to FILE")
    response.add_argument(
        "--blocklist-format", choices=["plain", "iptables", "ufw"], default="plain"
    )
    response.add_argument(
        "--blocklist-severity", choices=SEVERITIES, default="high",
        help="minimum severity for an IP to be blocklisted (default high)",
    )
    response.add_argument(
        "--fail-on", choices=SEVERITIES,
        help="exit with status 2 if any finding is at or above this severity",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        config = DetectionConfig(
            brute_force_threshold=args.threshold,
            window=timedelta(minutes=args.window),
            spray_user_threshold=args.spray_users,
            distributed_ip_threshold=args.distributed_ips,
            compromise_min_failures=args.compromise_failures,
            allowlist=tuple(args.allow),
        )
    except ValueError as exc:
        parser.error(str(exc))

    try:
        report = analyze_files(args.logs, config, year=args.year)
    except OSError as exc:
        print(f"ssh-sentinel: error: {exc}", file=sys.stderr)
        return 1

    all_findings = report.findings
    report.findings = [
        finding
        for finding in all_findings
        if SEVERITY_RANK[finding.severity] >= SEVERITY_RANK[args.min_severity]
    ]

    if args.format == "json":
        rendered = render_json(report)
    elif args.format == "markdown":
        rendered = render_markdown(report)
    else:
        use_color = (
            not args.no_color
            and args.output is None
            and "NO_COLOR" not in os.environ
            and sys.stdout.isatty()
        )
        rendered = render_text(report, color=use_color)

    try:
        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
            print(f"Report written to {args.output}", file=sys.stderr)
        else:
            sys.stdout.write(rendered)

        if args.blocklist:
            ips = blocklist_ips(all_findings, args.blocklist_severity)
            Path(args.blocklist).write_text(
                render_blocklist(ips, args.blocklist_format), encoding="utf-8"
            )
            print(f"Wrote {len(ips)} IP(s) to {args.blocklist}", file=sys.stderr)
    except OSError as exc:
        print(f"ssh-sentinel: error: {exc}", file=sys.stderr)
        return 1

    if args.fail_on and any(
        SEVERITY_RANK[finding.severity] >= SEVERITY_RANK[args.fail_on] for finding in all_findings
    ):
        return 2
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
