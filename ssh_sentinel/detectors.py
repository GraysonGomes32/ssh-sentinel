"""Detection rules that turn authentication events into security findings.

Each rule maps to a MITRE ATT&CK technique so findings speak the same
language as a SOC's alert queue.

| Rule    | Detects                                   | ATT&CK     |
|---------|-------------------------------------------|------------|
| SSH-001 | Brute force from a single IP              | T1110.001  |
| SSH-002 | Password spraying / username enumeration  | T1110.003  |
| SSH-003 | Distributed brute force on one account    | T1110.001  |
| SSH-004 | Successful login after repeated failures  | T1078      |
| SSH-005 | Attempts against the root account         | T1078.003  |
| SSH-006 | Root authenticated with a password        | T1078.003  |
"""

from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .parser import FAILURE, SUCCESS, AuthEvent

__all__ = [
    "DetectionConfig",
    "Finding",
    "SEVERITIES",
    "SEVERITY_RANK",
    "Technique",
    "run_detections",
]

SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}

_PASSWORD_METHODS = {"password", "keyboard-interactive/pam"}
_EVIDENCE_LINES = 3


@dataclass(frozen=True)
class Technique:
    """A MITRE ATT&CK technique."""

    id: str
    name: str

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.id.replace(".", "/") + "/"


PASSWORD_GUESSING = Technique("T1110.001", "Brute Force: Password Guessing")
PASSWORD_SPRAYING = Technique("T1110.003", "Brute Force: Password Spraying")
VALID_ACCOUNTS = Technique("T1078", "Valid Accounts")
LOCAL_ACCOUNTS = Technique("T1078.003", "Valid Accounts: Local Accounts")


@dataclass
class Finding:
    """A suspicious pattern found in the logs."""

    rule_id: str
    title: str
    severity: str
    subject: str  # the IP or account the finding is about
    description: str
    technique: Technique
    first_seen: datetime
    last_seen: datetime
    count: int
    ips: List[str] = field(default_factory=list)
    users: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)
    blockable: bool = True  # whether its IPs belong on a firewall blocklist

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "subject": self.subject,
            "description": self.description,
            "mitre_attack": {
                "id": self.technique.id,
                "name": self.technique.name,
                "url": self.technique.url,
            },
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "count": self.count,
            "ips": list(self.ips),
            "users": list(self.users),
            "evidence": list(self.evidence),
        }


@dataclass
class DetectionConfig:
    """Thresholds for the detection rules. Defaults suit a typical internet-facing host."""

    brute_force_threshold: int = 10
    window: timedelta = timedelta(minutes=5)
    spray_user_threshold: int = 5
    distributed_ip_threshold: int = 5
    compromise_min_failures: int = 5
    allowlist: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for name in (
            "brute_force_threshold",
            "spray_user_threshold",
            "distributed_ip_threshold",
            "compromise_min_failures",
        ):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be at least 1")
        if self.window <= timedelta(0):
            raise ValueError("window must be positive")
        try:
            self._networks = tuple(
                ipaddress.ip_network(entry, strict=False) for entry in self.allowlist
            )
        except ValueError as exc:
            raise ValueError(f"invalid allowlist entry: {exc}") from None

    def is_allowlisted(self, ip: str) -> bool:
        address = ipaddress.ip_address(ip)
        return any(address in network for network in self._networks)


# --------------------------------------------------------------------------- helpers


def _ordered_unique(values: Iterable[str]) -> List[str]:
    return list(dict.fromkeys(values))


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def _format_window(window: timedelta) -> str:
    seconds = int(window.total_seconds())
    if seconds % 60 == 0:
        return _plural(seconds // 60, "minute")
    return _plural(seconds, "second")


def _evidence(events: Sequence[AuthEvent]) -> List[str]:
    return [event.raw for event in events[:_EVIDENCE_LINES] if event.raw]


def _peak_count(times: Sequence[datetime], window: timedelta) -> int:
    """Most timestamps (sorted) that fall inside any span of ``window``."""
    best = 0
    start = 0
    for end, stamp in enumerate(times):
        while stamp - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def _peak_distinct(
    events: Sequence[AuthEvent], window: timedelta, key: Callable[[AuthEvent], str]
) -> Tuple[int, List[AuthEvent]]:
    """Most distinct ``key`` values among events (sorted) inside any span of ``window``.

    Returns the count and the events in that busiest span.
    """
    counts: Counter = Counter()
    best, best_span = 0, (0, 0)
    start = 0
    for end, event in enumerate(events):
        counts[key(event)] += 1
        while event.timestamp - events[start].timestamp > window:
            old = key(events[start])
            counts[old] -= 1
            if counts[old] == 0:
                del counts[old]
            start += 1
        if len(counts) > best:
            best, best_span = len(counts), (start, end + 1)
    return best, list(events[best_span[0]:best_span[1]])


# --------------------------------------------------------------------------- rules


def _detect_brute_force(
    failures_by_ip: Dict[str, List[AuthEvent]], config: DetectionConfig
) -> List[Finding]:
    findings = []
    for ip, events in failures_by_ip.items():
        peak = _peak_count([event.timestamp for event in events], config.window)
        if peak < config.brute_force_threshold:
            continue
        users = _ordered_unique(event.user for event in events)
        findings.append(
            Finding(
                rule_id="SSH-001",
                title="SSH brute force",
                severity="high",
                subject=ip,
                description=(
                    f"{peak} failed logins within {_format_window(config.window)} "
                    f"({len(events)} in total) against {_plural(len(users), 'account')}."
                ),
                technique=PASSWORD_GUESSING,
                first_seen=events[0].timestamp,
                last_seen=events[-1].timestamp,
                count=len(events),
                ips=[ip],
                users=users,
                evidence=_evidence(events),
            )
        )
    return findings


def _detect_password_spraying(
    failures_by_ip: Dict[str, List[AuthEvent]], config: DetectionConfig
) -> List[Finding]:
    findings = []
    for ip, events in failures_by_ip.items():
        users = _ordered_unique(event.user for event in events)
        if len(users) < config.spray_user_threshold:
            continue
        nonexistent = len({event.user for event in events if event.invalid_user})
        findings.append(
            Finding(
                rule_id="SSH-002",
                title="Password spraying / username enumeration",
                severity="high",
                subject=ip,
                description=(
                    f"Tried {len(users)} different usernames, {nonexistent} of which do not "
                    "exist on this host. Cycling through a username list is typical of "
                    "password spraying and account discovery."
                ),
                technique=PASSWORD_SPRAYING,
                first_seen=events[0].timestamp,
                last_seen=events[-1].timestamp,
                count=len(events),
                ips=[ip],
                users=users,
                evidence=_evidence(events),
            )
        )
    return findings


def _detect_distributed(failures: List[AuthEvent], config: DetectionConfig) -> List[Finding]:
    by_user: Dict[str, List[AuthEvent]] = defaultdict(list)
    for event in failures:
        by_user[event.user].append(event)

    findings = []
    for user, events in by_user.items():
        peak, burst = _peak_distinct(events, config.window, key=lambda event: event.ip)
        if peak < config.distributed_ip_threshold:
            continue
        total_ips = len({event.ip for event in events})
        findings.append(
            Finding(
                rule_id="SSH-003",
                title="Distributed brute force",
                severity="medium",
                subject=user,
                description=(
                    f"{peak} different IPs failed to log in as '{user}' within "
                    f"{_format_window(config.window)} ({total_ips} IPs tried this account "
                    "overall). Spreading attempts across many addresses keeps each one under "
                    "per-IP limits like fail2ban."
                ),
                technique=PASSWORD_GUESSING,
                first_seen=burst[0].timestamp,
                last_seen=burst[-1].timestamp,
                count=len(burst),
                ips=_ordered_unique(event.ip for event in burst),
                users=[user],
                evidence=_evidence(burst),
            )
        )
    return findings


def _detect_compromise(
    failures_by_ip: Dict[str, List[AuthEvent]],
    successes: List[AuthEvent],
    config: DetectionConfig,
) -> List[Finding]:
    findings = []
    reported: Set[str] = set()
    for success in successes:
        if success.ip in reported:
            continue
        prior = [
            event
            for event in failures_by_ip.get(success.ip, [])
            if event.timestamp <= success.timestamp
        ]
        if len(prior) < config.compromise_min_failures:
            continue
        reported.add(success.ip)
        users = _ordered_unique([success.user] + [event.user for event in prior])
        how = "a password" if success.method in _PASSWORD_METHODS else success.method
        findings.append(
            Finding(
                rule_id="SSH-004",
                title="Successful login after brute force",
                severity="critical",
                subject=success.ip,
                description=(
                    f"{success.ip} logged in as '{success.user}' with {how} after "
                    f"{len(prior)} failed attempts. Treat the account as compromised: lock it, "
                    "rotate its credentials and review everything it did after "
                    f"{success.timestamp:%Y-%m-%d %H:%M:%S}."
                ),
                technique=VALID_ACCOUNTS,
                first_seen=prior[0].timestamp,
                last_seen=success.timestamp,
                count=len(prior) + 1,
                ips=[success.ip],
                users=users,
                evidence=[event.raw for event in (prior[0], prior[-1], success) if event.raw],
            )
        )
    return findings


def _detect_root_targeting(failures: List[AuthEvent]) -> List[Finding]:
    root = [event for event in failures if event.user == "root"]
    if not root:
        return []
    ips = _ordered_unique(event.ip for event in root)
    return [
        Finding(
            rule_id="SSH-005",
            title="Root account targeted",
            severity="medium",
            subject="root",
            description=(
                f"{_plural(len(root), 'failed login')} for root from {_plural(len(ips), 'IP')}. "
                "Set 'PermitRootLogin no' in sshd_config so these attempts can never succeed."
            ),
            technique=LOCAL_ACCOUNTS,
            first_seen=root[0].timestamp,
            last_seen=root[-1].timestamp,
            count=len(root),
            ips=ips,
            users=["root"],
            evidence=_evidence(root),
            blockable=False,
        )
    ]


def _detect_root_password_login(successes: List[AuthEvent]) -> List[Finding]:
    by_ip: Dict[str, List[AuthEvent]] = defaultdict(list)
    for event in successes:
        if event.user == "root" and event.method in _PASSWORD_METHODS:
            by_ip[event.ip].append(event)

    return [
        Finding(
            rule_id="SSH-006",
            title="Root logged in with a password",
            severity="medium",
            subject=ip,
            description=(
                f"root authenticated with a password from {ip} "
                f"({_plural(len(events), 'time')}). Use SSH keys and set "
                "'PermitRootLogin prohibit-password' (or 'no') plus "
                "'PasswordAuthentication no'."
            ),
            technique=LOCAL_ACCOUNTS,
            first_seen=events[0].timestamp,
            last_seen=events[-1].timestamp,
            count=len(events),
            ips=[ip],
            users=["root"],
            evidence=_evidence(events),
            blockable=False,
        )
        for ip, events in by_ip.items()
    ]


def run_detections(
    events: Iterable[AuthEvent], config: Optional[DetectionConfig] = None
) -> List[Finding]:
    """Run every rule and return findings, most severe first."""
    config = config or DetectionConfig()
    ordered = sorted(
        (event for event in events if not config.is_allowlisted(event.ip)),
        key=lambda event: event.timestamp,
    )
    failures = [event for event in ordered if event.kind == FAILURE]
    successes = [event for event in ordered if event.kind == SUCCESS]

    failures_by_ip: Dict[str, List[AuthEvent]] = defaultdict(list)
    for event in failures:
        failures_by_ip[event.ip].append(event)

    findings: List[Finding] = []
    findings += _detect_brute_force(failures_by_ip, config)
    findings += _detect_password_spraying(failures_by_ip, config)
    findings += _detect_distributed(failures, config)
    findings += _detect_compromise(failures_by_ip, successes, config)
    findings += _detect_root_targeting(failures)
    findings += _detect_root_password_login(successes)

    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.first_seen, f.rule_id))
    return findings
