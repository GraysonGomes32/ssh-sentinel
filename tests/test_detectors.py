from datetime import datetime, timedelta

import pytest

from ssh_sentinel.detectors import DetectionConfig, run_detections
from ssh_sentinel.parser import FAILURE, SUCCESS, AuthEvent

BASE = datetime(2026, 12, 3, 12, 0, 0)


def fail(ip, user="root", seconds=0, invalid=False):
    return AuthEvent(BASE + timedelta(seconds=seconds), "h", FAILURE, user, ip, 22, "password", invalid, f"fail {ip} {user}")


def ok(ip, user="alice", seconds=0, method="publickey"):
    return AuthEvent(BASE + timedelta(seconds=seconds), "h", SUCCESS, user, ip, 22, method, False, f"ok {ip} {user}")


def rules(findings):
    return sorted(finding.rule_id for finding in findings)


def test_brute_force_fires_at_threshold():
    events = [fail("203.0.113.1", "admin", seconds=i * 5) for i in range(10)]
    [finding] = run_detections(events)
    assert finding.rule_id == "SSH-001"
    assert finding.severity == "high"
    assert finding.subject == "203.0.113.1"
    assert finding.count == 10
    assert finding.technique.id == "T1110.001"


def test_brute_force_below_threshold_is_quiet():
    events = [fail("203.0.113.1", "admin", seconds=i * 5) for i in range(9)]
    assert run_detections(events) == []


def test_brute_force_respects_window():
    # 20 failures but only one per minute: never 10 inside a 5-minute window.
    events = [fail("203.0.113.1", "admin", seconds=i * 60) for i in range(20)]
    assert run_detections(events) == []
    wide = DetectionConfig(window=timedelta(minutes=10))
    assert rules(run_detections(events, wide)) == ["SSH-001"]


def test_password_spraying():
    users = ["admin", "test", "oracle", "git", "pi"]
    events = [fail("198.51.100.9", user, seconds=i * 60, invalid=True) for i, user in enumerate(users)]
    [finding] = run_detections(events)
    assert finding.rule_id == "SSH-002"
    assert finding.users == users
    assert finding.technique.id == "T1110.003"
    assert "5 of which do not exist" in finding.description


def test_distributed_brute_force_lists_only_the_burst():
    events = [fail(f"192.0.2.{n}", "admin", seconds=n * 10) for n in range(1, 6)]
    events.append(fail("192.0.2.200", "admin", seconds=3 * 3600))  # unrelated, hours later
    [finding] = run_detections(events)
    assert finding.rule_id == "SSH-003"
    assert finding.subject == "admin"
    assert finding.ips == [f"192.0.2.{n}" for n in range(1, 6)]
    assert "6 IPs tried this account overall" in finding.description


def test_success_after_brute_force_is_critical():
    events = [fail("203.0.113.77", "deploy", seconds=i) for i in range(6)]
    events.append(ok("203.0.113.77", "deploy", seconds=30, method="password"))
    findings = run_detections(events)
    assert findings[0].rule_id == "SSH-004"
    assert findings[0].severity == "critical"
    assert findings[0].technique.id == "T1078"
    assert "with a password after 6 failed attempts" in findings[0].description


def test_success_without_prior_failures_is_fine():
    events = [fail("203.0.113.77", "deploy", seconds=100 + i) for i in range(6)]
    events.append(ok("203.0.113.77", "deploy", seconds=0))  # success came first
    assert "SSH-004" not in rules(run_detections(events))


def test_root_targeting_and_root_password_login():
    events = [fail("192.0.2.5", "root"), ok("10.0.0.5", "root", seconds=60, method="password")]
    findings = run_detections(events)
    assert rules(findings) == ["SSH-005", "SSH-006"]
    assert all(not finding.blockable for finding in findings)


def test_root_key_login_is_fine():
    assert run_detections([ok("10.0.0.5", "root", method="publickey")]) == []


def test_allowlist_accepts_cidr():
    events = [fail("10.1.2.3", "admin", seconds=i) for i in range(20)]
    assert run_detections(events, DetectionConfig(allowlist=("10.0.0.0/8",))) == []


def test_findings_sorted_most_severe_first():
    events = [fail("192.0.2.5", "root", seconds=0)]
    events += [fail("203.0.113.77", "deploy", seconds=10 + i) for i in range(10)]
    events.append(ok("203.0.113.77", "deploy", seconds=60, method="password"))
    severities = [finding.severity for finding in run_detections(events)]
    assert severities == ["critical", "high", "medium"]


@pytest.mark.parametrize(
    "kwargs",
    [{"brute_force_threshold": 0}, {"window": timedelta(0)}, {"allowlist": ("not-an-ip",)}],
)
def test_invalid_config_rejected(kwargs):
    with pytest.raises(ValueError):
        DetectionConfig(**kwargs)
