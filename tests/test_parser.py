import gzip
from datetime import datetime

from ssh_sentinel.parser import FAILURE, INVALID_USER, SUCCESS, LogParser, read_lines


def parse(line, year=2026):
    return LogParser(year=year).parse_line(line)


def test_failed_password_for_existing_user():
    [event] = parse(
        "Dec  3 02:14:05 web01 sshd[48874]: Failed password for root from 203.0.113.45 port 45995 ssh2"
    )
    assert event.kind == FAILURE
    assert event.user == "root"
    assert event.ip == "203.0.113.45"
    assert event.port == 45995
    assert event.method == "password"
    assert event.invalid_user is False
    assert event.host == "web01"
    assert event.timestamp == datetime(2026, 12, 3, 2, 14, 5)


def test_failed_password_for_invalid_user():
    [event] = parse(
        "Dec  3 05:41:12 web01 sshd[1]: Failed password for invalid user oracle from 198.51.100.23 port 40000 ssh2"
    )
    assert event.user == "oracle"
    assert event.invalid_user is True


def test_empty_username():
    [event] = parse(
        "Dec  3 05:41:12 web01 sshd[1]: Failed password for invalid user  from 198.51.100.23 port 40000 ssh2"
    )
    assert event.user == ""
    assert event.invalid_user is True


def test_accepted_publickey():
    [event] = parse(
        "Dec  3 08:57:12 web01 sshd[9]: Accepted publickey for alice from 10.0.0.15 port 50000 ssh2: ED25519 SHA256:abc"
    )
    assert event.kind == SUCCESS
    assert event.user == "alice"
    assert event.method == "publickey"


def test_invalid_user_line():
    [event] = parse("Dec  3 05:41:10 web01 sshd[1]: Invalid user admin from 198.51.100.23 port 40000")
    assert event.kind == INVALID_USER
    assert event.user == "admin"
    assert event.port == 40000


def test_message_repeated_expands_to_individual_attempts():
    events = parse(
        "Dec  3 02:14:16 web01 sshd[1]: message repeated 5 times: "
        "[ Failed password for root from 203.0.113.45 port 45995 ssh2]"
    )
    assert len(events) == 5
    assert all(event.kind == FAILURE and event.user == "root" for event in events)


def test_ipv6_source():
    [event] = parse("Dec  3 02:14:05 web01 sshd[1]: Failed password for root from 2001:db8::1 port 22 ssh2")
    assert event.ip == "2001:db8::1"


def test_sshd_session_process_name():
    # OpenSSH 9.8+ logs authentication from sshd-session.
    [event] = parse(
        "Dec  3 02:14:05 web01 sshd-session[77]: Failed password for root from 203.0.113.45 port 1 ssh2"
    )
    assert event.ip == "203.0.113.45"


def test_iso_timestamp_converted_to_utc():
    [event] = parse(
        "2026-12-03T02:14:05.123456-06:00 web01 sshd[1]: Failed password for root from 203.0.113.45 port 1 ssh2"
    )
    assert event.timestamp == datetime(2026, 12, 3, 8, 14, 5, 123456)


def test_journalctl_short_iso_offset_without_colon():
    [event] = parse(
        "2026-12-03T02:14:05+0000 web01 sshd[1]: Accepted password for bob from 10.0.0.22 port 1 ssh2"
    )
    assert event.timestamp == datetime(2026, 12, 3, 2, 14, 5)


def test_irrelevant_lines_are_ignored():
    parser = LogParser(year=2026)
    lines = [
        "Dec  3 00:17:01 web01 CRON[1]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)",
        "Dec  3 02:14:16 web01 sshd[1]: Disconnecting authenticating user root 203.0.113.45 port 1: Too many authentication failures [preauth]",
        "Dec  3 02:14:16 web01 sshd[1]: pam_unix(sshd:session): session closed for user root",
        "Dec  3 02:14:16 web01 sshd[1]: Failed password for root from not-an-ip port 1 ssh2",
        "garbage",
        "",
    ]
    assert list(parser.parse(lines)) == []
    assert parser.lines_read == len(lines)
    assert parser.sshd_lines == 3


def test_new_year_rollover():
    parser = LogParser(year=2026)
    events = list(
        parser.parse(
            [
                "Dec 31 23:59:58 h sshd[1]: Failed password for root from 203.0.113.1 port 1 ssh2",
                "Jan  1 00:00:02 h sshd[1]: Failed password for root from 203.0.113.1 port 1 ssh2",
            ]
        )
    )
    assert [event.timestamp.year for event in events] == [2026, 2027]


def test_invalid_date_is_skipped():
    assert parse("Feb 29 10:00:00 h sshd[1]: Failed password for root from 203.0.113.1 port 1 ssh2", year=2026) == []


def test_read_lines_handles_gzip(tmp_path):
    path = tmp_path / "auth.log.2.gz"
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        handle.write("line one\nline two\n")
    assert [line.strip() for line in read_lines(str(path))] == ["line one", "line two"]
