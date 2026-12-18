"""Tie parsing and detection together into a single report."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable, List, Optional, Sequence, Tuple

from .detectors import DetectionConfig, Finding, run_detections
from .parser import FAILURE, SUCCESS, AuthEvent, LogParser, read_lines

__all__ = ["Report", "Summary", "analyze_events", "analyze_files"]

_TOP_N = 5


@dataclass
class Summary:
    files: List[str]
    lines_read: int
    sshd_lines: int
    events: int
    failures: int
    successes: int
    invalid_user_attempts: int
    unique_source_ips: int
    first_event: Optional[datetime]
    last_event: Optional[datetime]
    top_source_ips: List[Tuple[str, int]] = field(default_factory=list)
    top_usernames: List[Tuple[str, int]] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "files": list(self.files),
            "lines_read": self.lines_read,
            "sshd_lines": self.sshd_lines,
            "auth_events": self.events,
            "failed_logins": self.failures,
            "successful_logins": self.successes,
            "failed_logins_for_nonexistent_users": self.invalid_user_attempts,
            "unique_source_ips": self.unique_source_ips,
            "first_event": self.first_event.isoformat() if self.first_event else None,
            "last_event": self.last_event.isoformat() if self.last_event else None,
            "top_source_ips": [{"ip": ip, "failed_logins": n} for ip, n in self.top_source_ips],
            "top_usernames": [{"user": user, "failed_logins": n} for user, n in self.top_usernames],
        }


@dataclass
class Report:
    summary: Summary
    findings: List[Finding]

    def to_dict(self) -> dict:
        return {
            "tool": "ssh-sentinel",
            "summary": self.summary.to_dict(),
            "findings": [finding.to_dict() for finding in self.findings],
        }


def analyze_events(
    events: Sequence[AuthEvent],
    config: Optional[DetectionConfig] = None,
    *,
    files: Iterable[str] = (),
    lines_read: int = 0,
    sshd_lines: int = 0,
) -> Report:
    failures = [event for event in events if event.kind == FAILURE]
    successes = [event for event in events if event.kind == SUCCESS]
    stamps = [event.timestamp for event in events]
    summary = Summary(
        files=list(files),
        lines_read=lines_read,
        sshd_lines=sshd_lines,
        events=len(failures) + len(successes),
        failures=len(failures),
        successes=len(successes),
        invalid_user_attempts=sum(1 for event in failures if event.invalid_user),
        unique_source_ips=len({event.ip for event in events}),
        first_event=min(stamps) if stamps else None,
        last_event=max(stamps) if stamps else None,
        top_source_ips=Counter(event.ip for event in failures).most_common(_TOP_N),
        top_usernames=Counter(event.user for event in failures).most_common(_TOP_N),
    )
    return Report(summary=summary, findings=run_detections(events, config))


def analyze_files(
    paths: Sequence[str],
    config: Optional[DetectionConfig] = None,
    year: Optional[int] = None,
) -> Report:
    """Parse one or more log files (oldest first) and run all detections."""
    parser = LogParser(year=year)
    events: List[AuthEvent] = []
    for path in paths:
        events.extend(parser.parse(read_lines(path)))
    return analyze_events(
        events,
        config,
        files=paths,
        lines_read=parser.lines_read,
        sshd_lines=parser.sshd_lines,
    )
