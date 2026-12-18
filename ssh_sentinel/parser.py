"""Parse OpenSSH authentication logs into structured events.

Supported inputs:

* classic syslog lines from ``/var/log/auth.log`` (Debian/Ubuntu) and
  ``/var/log/secure`` (RHEL/Fedora), e.g.
  ``Dec  3 02:14:07 web01 sshd[4121]: Failed password for root from 203.0.113.45 port 51234 ssh2``
* RFC 3339 timestamps from rsyslog's high-precision template or
  ``journalctl -u ssh -o short-iso``, e.g.
  ``2026-12-03T02:14:07+0000 web01 sshd[4121]: ...``
* gzip-compressed rotations (``auth.log.2.gz``) and standard input.
"""

from __future__ import annotations

import gzip
import ipaddress
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator, List, Optional, Tuple

__all__ = [
    "AuthEvent",
    "FAILURE",
    "INVALID_USER",
    "LogParser",
    "SUCCESS",
    "read_lines",
]

FAILURE = "failure"
SUCCESS = "success"
INVALID_USER = "invalid_user"

_MONTHS = {
    name: number
    for number, name in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
        start=1,
    )
}

# OpenSSH 9.8+ logs authentication from "sshd-session" rather than "sshd".
_SSHD = r"(?P<host>\S+)\s+sshd(?:-session|-auth)?(?:\[\d+\])?:\s+(?P<msg>.*)$"

_SYSLOG_LINE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+" + _SSHD
)
_ISO_LINE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+" + _SSHD
)

_IP = r"(?P<ip>[0-9A-Fa-f:.]+)"
_FAILED = re.compile(
    r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>.*?) from "
    + _IP
    + r" port (?P<port>\d+)"
)
_ACCEPTED = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<user>.*?) from " + _IP + r" port (?P<port>\d+)"
)
_INVALID = re.compile(
    r"^Invalid user (?P<user>.*?) from " + _IP + r"(?: port (?P<port>\d+))?\s*$"
)
# rsyslog collapses identical consecutive lines into
# "message repeated N times: [ <original message>]", meaning N more occurrences.
_REPEATED = re.compile(r"^message repeated (?P<n>\d+) times: \[ ?(?P<msg>.*?) ?\]$")

# A month jump backwards bigger than this means the log crossed New Year.
_ROLLOVER_MONTHS = 6


@dataclass(frozen=True)
class AuthEvent:
    """One SSH authentication attempt."""

    timestamp: datetime
    host: str
    kind: str  # FAILURE, SUCCESS or INVALID_USER
    user: str
    ip: str
    port: Optional[int] = None
    method: Optional[str] = None
    invalid_user: bool = False
    raw: str = ""


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _parse_iso(value: str) -> datetime:
    """Parse an RFC 3339 timestamp; aware values are converted to naive UTC."""
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    # journalctl writes "+0000"; datetime.fromisoformat before 3.11 needs "+00:00".
    value = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", value)
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is not None:
        stamp = stamp.astimezone(timezone.utc).replace(tzinfo=None)
    return stamp


class LogParser:
    """Stateful parser: tracks the year for syslog lines, which omit it.

    Feed rotated files oldest first so New Year rollover is detected correctly.
    """

    def __init__(self, year: Optional[int] = None) -> None:
        self.year = year if year is not None else datetime.now().year
        self._last_month: Optional[int] = None
        self.lines_read = 0
        self.sshd_lines = 0

    def parse(self, lines: Iterable[str]) -> Iterator[AuthEvent]:
        for line in lines:
            yield from self.parse_line(line)

    def parse_line(self, line: str) -> List[AuthEvent]:
        self.lines_read += 1
        line = line.rstrip("\r\n")
        header = self._parse_header(line)
        if header is None:
            return []
        timestamp, host, message = header
        self.sshd_lines += 1

        repeats = 1
        repeated = _REPEATED.match(message)
        if repeated:
            repeats = int(repeated.group("n"))
            message = repeated.group("msg")

        event = self._parse_message(timestamp, host, message, line)
        return [event] * repeats if event else []

    def _parse_header(self, line: str) -> Optional[Tuple[datetime, str, str]]:
        match = _SYSLOG_LINE.match(line)
        if match:
            month = _MONTHS.get(match.group("mon"))
            if month is None:
                return None
            if self._last_month is not None and self._last_month - month > _ROLLOVER_MONTHS:
                self.year += 1
            self._last_month = month
            try:
                hour, minute, second = (int(part) for part in match.group("time").split(":"))
                timestamp = datetime(self.year, month, int(match.group("day")), hour, minute, second)
            except ValueError:  # e.g. Feb 29 in a non-leap year
                return None
            return timestamp, match.group("host"), match.group("msg")

        match = _ISO_LINE.match(line)
        if match:
            try:
                timestamp = _parse_iso(match.group("ts"))
            except ValueError:
                return None
            return timestamp, match.group("host"), match.group("msg")
        return None

    @staticmethod
    def _parse_message(
        timestamp: datetime, host: str, message: str, raw: str
    ) -> Optional[AuthEvent]:
        match = _FAILED.match(message)
        if match and _is_ip(match.group("ip")):
            return AuthEvent(
                timestamp=timestamp,
                host=host,
                kind=FAILURE,
                user=match.group("user"),
                ip=match.group("ip"),
                port=int(match.group("port")),
                method=match.group("method"),
                invalid_user=bool(match.group("invalid")),
                raw=raw,
            )

        match = _ACCEPTED.match(message)
        if match and _is_ip(match.group("ip")):
            return AuthEvent(
                timestamp=timestamp,
                host=host,
                kind=SUCCESS,
                user=match.group("user"),
                ip=match.group("ip"),
                port=int(match.group("port")),
                method=match.group("method"),
                raw=raw,
            )

        match = _INVALID.match(message)
        if match and _is_ip(match.group("ip")):
            port = match.group("port")
            return AuthEvent(
                timestamp=timestamp,
                host=host,
                kind=INVALID_USER,
                user=match.group("user"),
                ip=match.group("ip"),
                port=int(port) if port else None,
                invalid_user=True,
                raw=raw,
            )
        return None


def read_lines(path: str) -> Iterator[str]:
    """Yield lines from a log file, a ``.gz`` rotation, or ``-`` for stdin."""
    if path == "-":
        yield from sys.stdin
        return
    file_path = Path(path)
    if file_path.suffix == ".gz":
        with gzip.open(file_path, "rt", encoding="utf-8", errors="replace") as handle:
            yield from handle
    else:
        with open(file_path, "r", encoding="utf-8", errors="replace") as handle:
            yield from handle
