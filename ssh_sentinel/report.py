"""Render a report as terminal text, Markdown or JSON, and build firewall blocklists."""

from __future__ import annotations

import ipaddress
import json
import textwrap
from collections import Counter
from datetime import datetime
from itertools import zip_longest
from typing import Iterable, List, Optional

from .analyzer import Report
from .detectors import SEVERITIES, SEVERITY_RANK, Finding

__all__ = [
    "blocklist_ips",
    "render_blocklist",
    "render_json",
    "render_markdown",
    "render_text",
]

_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_SEVERITY_COLORS = {
    "critical": "\033[1;97;41m",
    "high": "\033[1;31m",
    "medium": "\033[33m",
    "low": "\033[36m",
}


def _ts(value: Optional[datetime]) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S") if value else "-"


def _severity_breakdown(findings: List[Finding]) -> str:
    counts = Counter(finding.severity for finding in findings)
    parts = [f"{counts[name]} {name}" for name in reversed(SEVERITIES) if counts[name]]
    return ", ".join(parts)


def _short_list(values: List[str], limit: int = 8) -> str:
    shown = ", ".join(values[:limit])
    return shown + (f" (+{len(values) - limit} more)" if len(values) > limit else "")


# --------------------------------------------------------------------------- text


def render_text(report: Report, color: bool = False) -> str:
    def paint(code: str, text: str) -> str:
        return f"{code}{text}{_RESET}" if color else text

    summary = report.summary
    lines = [paint(_BOLD, "SSH Sentinel report"), "=" * 19]
    lines.append(f"Files      {', '.join(summary.files) or '-'}")
    if summary.first_event:
        lines.append(f"Period     {_ts(summary.first_event)} -> {_ts(summary.last_event)}")
    lines.append(
        f"Logins     {summary.successes:,} successful, {summary.failures:,} failed "
        f"({summary.invalid_user_attempts:,} for users that don't exist)"
    )
    lines.append(
        f"Sources    {summary.unique_source_ips:,} unique IPs, "
        f"{summary.lines_read:,} lines read"
    )

    if summary.top_source_ips:
        lines.append("")
        left = [f"{ip:<20}{count:>6}" for ip, count in summary.top_source_ips]
        right = [f"{user[:20]:<20}{count:>6}" for user, count in summary.top_usernames]
        lines.append(paint(_DIM, f"  {'Top sources (failed)':<32}Top targeted accounts"))
        for a, b in zip_longest(left, right, fillvalue=""):
            lines.append(f"  {a:<32}{b}")

    lines.append("")
    findings = report.findings
    if not findings:
        lines.append("No suspicious activity detected with the current thresholds.")
        return "\n".join(lines) + "\n"

    lines.append(paint(_BOLD, f"Findings ({len(findings)}: {_severity_breakdown(findings)})"))
    lines.append("")
    for finding in findings:
        tag = paint(_SEVERITY_COLORS[finding.severity], f"[{finding.severity.upper()}]")
        lines.append(f"{tag} {finding.rule_id}  {paint(_BOLD, finding.title)}  -  {finding.subject}")
        lines.extend("    " + row for row in textwrap.wrap(finding.description, 90))
        lines.append(
            paint(_DIM, f"    ATT&CK {finding.technique.id} {finding.technique.name}  |  "
                        f"{_ts(finding.first_seen)} -> {_ts(finding.last_seen)}  |  "
                        f"{finding.count} event{'' if finding.count == 1 else 's'}")
        )
        if len(finding.users) > 1:
            lines.append(paint(_DIM, f"    accounts: {_short_list(finding.users)}"))
        if len(finding.ips) > 1:
            lines.append(paint(_DIM, f"    sources:  {_short_list(finding.ips)}"))
        lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------- markdown


def _code(value: str) -> str:
    return "`" + value.replace("`", "'").replace("|", "\\|") + "`"


def render_markdown(report: Report) -> str:
    summary = report.summary
    out = ["# SSH Sentinel report", ""]
    out += [
        "| | |",
        "|---|---|",
        f"| Files | {', '.join(_code(f) for f in summary.files) or '-'} |",
        f"| Period | {_ts(summary.first_event)} to {_ts(summary.last_event)} |",
        f"| Successful logins | {summary.successes:,} |",
        f"| Failed logins | {summary.failures:,} ({summary.invalid_user_attempts:,} for users that don't exist) |",
        f"| Unique source IPs | {summary.unique_source_ips:,} |",
        f"| Lines read | {summary.lines_read:,} |",
        "",
    ]

    findings = report.findings
    out.append(f"## Findings ({len(findings)})")
    out.append("")
    if not findings:
        out.append("No suspicious activity detected with the current thresholds.")
        out.append("")
        return "\n".join(out)

    out.append(_severity_breakdown(findings).capitalize() + ".")
    out.append("")
    out += [
        "| Severity | Rule | Finding | Subject | MITRE ATT&CK | Events |",
        "|---|---|---|---|---|---:|",
    ]
    for finding in findings:
        out.append(
            f"| **{finding.severity.upper()}** | {finding.rule_id} | {finding.title} | "
            f"{_code(finding.subject)} | [{finding.technique.id}]({finding.technique.url}) "
            f"{finding.technique.name} | {finding.count} |"
        )
    out.append("")

    for number, finding in enumerate(findings, start=1):
        out.append(
            f"### {number}. {finding.title}: {_code(finding.subject)} ({finding.severity})"
        )
        out.append("")
        out.append(finding.description)
        out.append("")
        out.append(f"- **Rule:** {finding.rule_id}")
        out.append(
            f"- **MITRE ATT&CK:** [{finding.technique.id} {finding.technique.name}]"
            f"({finding.technique.url})"
        )
        out.append(f"- **Seen:** {_ts(finding.first_seen)} to {_ts(finding.last_seen)}")
        out.append(f"- **Accounts:** {', '.join(_code(u) for u in finding.users[:12])}")
        out.append(f"- **Source IPs:** {', '.join(_code(ip) for ip in finding.ips[:12])}")
        if finding.evidence:
            out += ["", "<details><summary>Evidence</summary>", "", "```text"]
            out += finding.evidence
            out += ["```", "", "</details>"]
        out.append("")

    if summary.top_source_ips:
        out += ["## Top sources of failed logins", "", "| IP | Failed logins |", "|---|---:|"]
        out += [f"| {_code(ip)} | {count} |" for ip, count in summary.top_source_ips]
        out += ["", "## Most targeted accounts", "", "| Account | Failed logins |", "|---|---:|"]
        out += [f"| {_code(user)} | {count} |" for user, count in summary.top_usernames]
        out.append("")
    return "\n".join(out)


# --------------------------------------------------------------------------- json


def render_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2) + "\n"


# --------------------------------------------------------------------------- blocklist


def blocklist_ips(findings: Iterable[Finding], min_severity: str = "high") -> List[str]:
    """Attacker IPs from blockable findings at or above ``min_severity``, sorted."""
    threshold = SEVERITY_RANK[min_severity]
    ips = {
        ip
        for finding in findings
        if finding.blockable and SEVERITY_RANK[finding.severity] >= threshold
        for ip in finding.ips
    }
    return sorted(ips, key=lambda ip: (ipaddress.ip_address(ip).version, ipaddress.ip_address(ip)))


def render_blocklist(ips: List[str], fmt: str = "plain") -> str:
    lines = ["# Generated by ssh-sentinel. Review before applying."]
    for ip in ips:
        if fmt == "plain":
            lines.append(ip)
        elif fmt == "iptables":
            tool = "ip6tables" if ipaddress.ip_address(ip).version == 6 else "iptables"
            lines.append(f"{tool} -I INPUT -s {ip} -p tcp --dport 22 -j DROP")
        elif fmt == "ufw":
            lines.append(f"ufw insert 1 deny from {ip} to any port 22 proto tcp")
        else:
            raise ValueError(f"unknown blocklist format: {fmt}")
    return "\n".join(lines) + "\n"
