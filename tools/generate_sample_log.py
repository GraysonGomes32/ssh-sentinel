#!/usr/bin/env python3
"""Generate a reproducible sshd auth.log that contains known attacks.

The day's story, so you can check the detector against ground truth:

  02:14  203.0.113.45  hammers root: 10 connections x 6 tries        -> SSH-001, SSH-005
  03:00  10.0.0.30     nightly backup job logs in with a key         (benign)
  05:41  198.51.100.23 tries 14 usernames, one password each         -> SSH-002
  09:31  10.0.0.22     bob mistypes his password once, then gets in  (benign)
  11:02  10.0.0.5      an admin logs in as root with a password      -> SSH-006
  19:22  192.0.2.10-17 eight IPs take turns guessing 'admin'         -> SSH-003
  21:07  203.0.113.77  19 failures on 'deploy', then a success       -> SSH-001, SSH-004
  all day              internet scanners: 1-3 tries each             (background noise)

Every public address comes from the documentation ranges reserved by RFC 5737
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), so nothing points at a real host.
"""

from __future__ import annotations

import argparse
import random
import string
from datetime import datetime, timedelta
from pathlib import Path

MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
HOST = "web01"
UIDS = {"root": 0, "backup": 34, "alice": 1000, "bob": 1001, "deploy": 1002}


class Log:
    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self._entries = []

    def write(self, ts: datetime, process: str, message: str) -> None:
        stamp = f"{MONTHS[ts.month - 1]} {ts.day:>2} {ts:%H:%M:%S}"
        self._entries.append((ts, len(self._entries), f"{stamp} {HOST} {process}: {message}"))

    def pid(self) -> int:
        return self.rng.randint(1000, 64000)

    def port(self) -> int:
        return self.rng.randint(32768, 60999)

    def seconds(self, low: float, high: float) -> timedelta:
        return timedelta(seconds=self.rng.uniform(low, high))

    def render(self) -> str:
        return "\n".join(line for _, _, line in sorted(self._entries)) + "\n"


def _label(user: str) -> str:
    return user if user in UIDS else f"invalid user {user}"


def failed_connection(log: Log, ts: datetime, ip: str, user: str, attempts: int) -> datetime:
    """One TCP connection with `attempts` wrong passwords (sshd's MaxAuthTries is 6)."""
    pid, port = log.pid(), log.port()
    sshd = f"sshd[{pid}]"
    known = user in UIDS
    if not known:
        log.write(ts, sshd, f"Invalid user {user} from {ip} port {port}")
    ts += log.seconds(0.5, 2)
    if known:
        log.write(
            ts, sshd,
            "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 "
            f"tty=ssh ruser= rhost={ip}  user={user}",
        )
    else:
        log.write(ts, sshd, "pam_unix(sshd:auth): check pass; user unknown")
    ts += log.seconds(1, 2.5)
    failed = f"Failed password for {_label(user)} from {ip} port {port} ssh2"
    log.write(ts, sshd, failed)
    if attempts > 1:
        ts += log.seconds(1.5, 2.5) * (attempts - 1)
        log.write(ts, sshd, f"message repeated {attempts - 1} times: [ {failed}]")

    kind = "authenticating" if known else "invalid"
    if attempts >= 6:
        log.write(
            ts, sshd,
            f"error: maximum authentication attempts exceeded for {_label(user)} "
            f"from {ip} port {port} ssh2 [preauth]",
        )
        log.write(
            ts, sshd,
            f"Disconnecting {kind} user {user} {ip} port {port}: "
            "Too many authentication failures [preauth]",
        )
    else:
        ts += log.seconds(0.5, 1.5)
        log.write(ts, sshd, f"Connection closed by {kind} user {user} {ip} port {port} [preauth]")
    return ts


def login(log: Log, ts: datetime, ip: str, user: str, method: str, minutes: float) -> None:
    pid, port = log.pid(), log.port()
    sshd = f"sshd[{pid}]"
    if method == "publickey":
        fingerprint = "".join(log.rng.choices(string.ascii_letters + string.digits + "+/", k=43))
        log.write(ts, sshd, f"Accepted publickey for {user} from {ip} port {port} ssh2: ED25519 SHA256:{fingerprint}")
    else:
        log.write(ts, sshd, f"Accepted password for {user} from {ip} port {port} ssh2")
    log.write(ts, sshd, f"pam_unix(sshd:session): session opened for user {user}(uid={UIDS[user]}) by (uid=0)")
    log.write(ts, "systemd-logind[612]", f"New session {log.rng.randint(10, 999)} of user {user}.")
    end = ts + timedelta(minutes=minutes)
    log.write(end, sshd, f"Received disconnect from {ip} port {port}:11: disconnected by user")
    log.write(end, sshd, f"pam_unix(sshd:session): session closed for user {user}")


def generate(day: datetime, seed: int) -> str:
    rng = random.Random(seed)
    log = Log(rng)

    def at(clock: str) -> datetime:
        hour, minute, second = (int(part) for part in clock.split(":"))
        return day.replace(hour=hour, minute=minute, second=second)

    # Routine system noise that the parser must ignore.
    for hour in range(24):
        log.write(at(f"{hour:02d}:17:01"), f"CRON[{log.pid()}]",
                  "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)")
        log.write(at(f"{hour:02d}:17:01"), f"CRON[{log.pid()}]",
                  "pam_unix(cron:session): session closed for user root")

    # Benign activity.
    for clock, minutes in (("08:57:12", 95), ("13:04:40", 48), ("17:41:03", 30)):
        login(log, at(clock), "10.0.0.15", "alice", "publickey", minutes)
    login(log, at("03:00:01"), "10.0.0.30", "backup", "publickey", 6)
    failed_connection(log, at("09:31:02"), "10.0.0.22", "bob", 1)
    login(log, at("09:31:14"), "10.0.0.22", "bob", "password", 120)
    login(log, at("11:02:44"), "10.0.0.5", "root", "password", 12)

    # Background internet scanners: a few tries each, never enough to alert on their own.
    scanners = [f"192.0.2.{n}" for n in rng.sample(range(130, 250), 8)]
    scanners += [f"198.51.100.{n}" for n in rng.sample(range(130, 250), 8)]
    for ip in scanners:
        start = day + timedelta(seconds=rng.randint(0, 23 * 3600))
        user = rng.choice(["root", "root", "admin", "ubuntu", "test", "user", "oracle"])
        failed_connection(log, start, ip, user, rng.randint(1, 3))

    # 02:14 Brute force against root from a single IP.
    ts = at("02:14:03")
    for _ in range(10):
        ts = failed_connection(log, ts, "203.0.113.45", "root", 6) + log.seconds(1, 4)

    # 05:41 Password spraying: one try per username, paced to slip under per-IP rate limits.
    ts = at("05:41:10")
    for user in ["admin", "test", "oracle", "postgres", "ubuntu", "git", "deploy",
                 "jenkins", "guest", "ftpuser", "pi", "support", "alice", "backup"]:
        failed_connection(log, ts, "198.51.100.23", user, 1)
        ts += log.seconds(35, 50)

    # 19:22 Distributed brute force: eight IPs share the work on one account.
    for n in range(10, 18):
        for _ in range(2):
            offset = log.seconds(0, 240)
            failed_connection(log, at("19:22:00") + offset, f"192.0.2.{n}", "admin", 1)

    # 21:07 Brute force that succeeds: the account is now compromised.
    ts = at("21:07:30")
    for _ in range(3):
        ts = failed_connection(log, ts, "203.0.113.77", "deploy", 6) + log.seconds(1, 3)
    pid, port = log.pid(), log.port()
    sshd = f"sshd[{pid}]"
    log.write(ts, sshd, f"Failed password for deploy from 203.0.113.77 port {port} ssh2")
    ts += log.seconds(2, 3)
    log.write(ts, sshd, f"Accepted password for deploy from 203.0.113.77 port {port} ssh2")
    log.write(ts, sshd, "pam_unix(sshd:session): session opened for user deploy(uid=1002) by (uid=0)")
    ts += timedelta(minutes=3, seconds=12)
    log.write(ts, "sudo", "  deploy : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash")
    ts += timedelta(minutes=21)
    log.write(ts, sshd, f"Received disconnect from 203.0.113.77 port {port}:11: disconnected by user")
    log.write(ts, sshd, "pam_unix(sshd:session): session closed for user deploy")

    return log.render()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-o", "--output", default="samples/auth.log")
    parser.add_argument("--date", default="2026-12-03", help="day to simulate (YYYY-MM-DD)")
    parser.add_argument("--seed", type=int, default=1337)
    args = parser.parse_args()

    day = datetime.strptime(args.date, "%Y-%m-%d")
    text = generate(day, args.seed)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(text, encoding="utf-8")
    print(f"Wrote {text.count(chr(10))} lines to {output}")


if __name__ == "__main__":
    main()
