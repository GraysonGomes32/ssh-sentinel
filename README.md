# SSH Sentinel

[![tests](https://github.com/GraysonGomes32/ssh-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/GraysonGomes32/ssh-sentinel/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![license](https://img.shields.io/badge/license-MIT-lightgrey)

A blue-team tool that reads Linux SSH authentication logs and finds the attacks
hiding in them: brute force, password spraying, distributed attacks and, most
importantly, **the moment one of them succeeds**. Every finding is mapped to
[MITRE ATT&CK](https://attack.mitre.org/), and the tool can turn its results
into firewall rules.

Any server with port 22 open to the internet is attacked within minutes of
coming online. The evidence lands in `/var/log/auth.log`, buried among thousands
of routine lines. SSH Sentinel does the triage a SOC analyst would do by hand
and tells you what matters first.

```text
$ ssh-sentinel samples/auth.log --year 2026

SSH Sentinel report
===================
Files      samples/auth.log
Period     2026-12-03 01:57:05 -> 2026-12-03 21:31:59
Logins     7 successful, 143 failed (53 for users that don't exist)
Sources    31 unique IPs, 340 lines read

  Top sources (failed)            Top targeted accounts
  203.0.113.45            60      root                    67
  203.0.113.77            19      admin                   25
  198.51.100.23           14      deploy                  20

Findings (7: 1 critical, 3 high, 3 medium)

[CRITICAL] SSH-004  Successful login after brute force  -  203.0.113.77
    203.0.113.77 logged in as 'deploy' with a password after 19 failed attempts. Treat the
    account as compromised: lock it, rotate its credentials and review everything it did after
    2026-12-03 21:08:13.
    ATT&CK T1078 Valid Accounts  |  2026-12-03 21:07:32 -> 2026-12-03 21:08:13  |  20 events

[HIGH] SSH-001  SSH brute force  -  203.0.113.45
    60 failed logins within 5 minutes (60 in total) against 1 account.
    ATT&CK T1110.001 Brute Force: Password Guessing  |  2026-12-03 02:14:05 -> 2026-12-03 02:16:36  |  60 events

[HIGH] SSH-002  Password spraying / username enumeration  -  198.51.100.23
    Tried 14 different usernames, 11 of which do not exist on this host. Cycling through a
    username list is typical of password spraying and account discovery.
    ...
```

See the complete output in [`samples/report.md`](samples/report.md) (Markdown)
and [`samples/report.json`](samples/report.json) (JSON).

## Features

- **Six detection rules** mapped to MITRE ATT&CK techniques (table below)
- **Sliding-window analysis**, so a burst of 60 attempts in 3 minutes is caught
  while 20 attempts spread over a day are not
- **Compromise detection**: flags a successful login from an address that had
  just been guessing passwords, which is the alert that matters most
- **Real-world log formats**: Debian/Ubuntu `auth.log`, RHEL/Fedora `secure`,
  `journalctl -o short-iso`, rsyslog high-precision timestamps, `.gz`
  rotations, stdin, IPv6, OpenSSH 9.8's `sshd-session`, and rsyslog's
  `message repeated N times` compression (which naive parsers undercount)
- **Three output formats**: colored terminal text, Markdown and JSON (for SIEM
  ingestion or scripting)
- **Response actions**: generate a blocklist as plain IPs, `iptables` or `ufw` rules
- **Allowlisting** of trusted IPs and CIDR ranges
- **Alerting exit code** (`--fail-on high`) for cron jobs and CI pipelines
- **No dependencies**: Python standard library only, so it runs on any server
  with Python 3.10+

## Detection rules

| Rule | Detects | Severity | MITRE ATT&CK |
|---|---|---|---|
| SSH-001 | Brute force: many failures from one IP inside the window | High | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing |
| SSH-002 | Password spraying / username enumeration: one IP tries many usernames | High | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password Spraying |
| SSH-003 | Distributed brute force: many IPs share the work on one account to evade per-IP limits | Medium | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing |
| SSH-004 | Successful login after repeated failures from the same IP | **Critical** | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts |
| SSH-005 | Attempts against the `root` account | Medium | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) Local Accounts |
| SSH-006 | `root` logged in with a password (hardening gap) | Medium | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) Local Accounts |

Thresholds are configurable: see `ssh-sentinel --help`.

## Quick start

```bash
git clone https://github.com/GraysonGomes32/ssh-sentinel.git
cd ssh-sentinel

# Run it straight away, nothing to install
python3 -m ssh_sentinel samples/auth.log --year 2026

# Or install the `ssh-sentinel` command
pip install .
```

### Usage

```bash
# Analyse a live server (rotated files oldest first)
sudo ssh-sentinel /var/log/auth.log.1 /var/log/auth.log

# Systems that log to journald
journalctl -u ssh -o short-iso | ssh-sentinel -

# Markdown report for a ticket or incident write-up
ssh-sentinel auth.log -f markdown -o report.md

# JSON for a SIEM or another script
ssh-sentinel auth.log -f json | jq '.findings[] | select(.severity=="critical")'

# Ignore your own network and produce ufw rules for the attackers
ssh-sentinel auth.log --allow 10.0.0.0/8 --blocklist block.sh --blocklist-format ufw

# Hourly cron check that alerts on anything high or critical
ssh-sentinel /var/log/auth.log --fail-on high -o /dev/null || notify-admin
```

Blocklists only include attacker IPs from high and critical findings by default
(`--blocklist-severity` changes that) and never include sources from the
root-hardening rules, so you won't lock out your own admin. Review them before
applying.

## How it works

```
auth.log ──> parser.py ──> AuthEvent stream ──> detectors.py ──> Findings ──> report.py
             regex-based     (time, ip, user,      six rules,                   text / markdown /
             multi-format    result, method)       sliding windows              json / blocklist
```

- **`parser.py`** turns raw lines into structured `AuthEvent`s. Syslog
  timestamps have no year, so the parser tracks it and detects New Year
  rollover. ISO timestamps with offsets are normalised to UTC.
- **`detectors.py`** groups failures by IP and by account and runs two-pointer
  sliding windows over them: `O(n)` per group, so large logs stay fast.
- **`analyzer.py`** combines the two and builds summary statistics.
- **`report.py`** renders the results and builds blocklists.

## Sample data

[`samples/auth.log`](samples/auth.log) is a simulated day on a web server with
a known story, built by [`tools/generate_sample_log.py`](tools/generate_sample_log.py):

| Time | Source | What happens | Expected |
|---|---|---|---|
| 02:14 | 203.0.113.45 | 10 connections x 6 password guesses on `root` | SSH-001, SSH-005 |
| 05:41 | 198.51.100.23 | 14 usernames, one guess each, paced to dodge rate limits | SSH-002 |
| 09:31 | 10.0.0.22 | `bob` mistypes his password once, then logs in | nothing |
| 11:02 | 10.0.0.5 | An admin logs in as `root` with a password | SSH-006 |
| 19:22 | 192.0.2.10-17 | Eight IPs take turns guessing `admin` | SSH-003 |
| 21:07 | 203.0.113.77 | 19 failures on `deploy`, then a successful login | SSH-001, **SSH-004** |
| all day | various | Internet scanners trying 1-3 passwords each | background noise |

All public addresses come from the documentation ranges reserved by
[RFC 5737](https://www.rfc-editor.org/rfc/rfc5737), so the sample never points
at a real host. The generator is seeded and the test suite checks that it is
reproducible.

## Tests

```bash
pip install pytest
python3 -m pytest
```

The suite covers parser edge cases (IPv6, empty usernames, repeated-message
expansion, time zones, New Year rollover, gzip), each detection rule's
thresholds and windows, allowlisting, and end-to-end CLI runs that check every
planted attack in the sample is found and no benign user is flagged. GitHub
Actions runs it on Python 3.10, 3.12 and 3.13.

## Hardening checklist

If SSH Sentinel finds activity on your server, these `sshd_config` settings
shut most of it down:

```
PermitRootLogin no
PasswordAuthentication no      # keys only: defeats brute force and spraying
MaxAuthTries 3
AllowUsers alice bob           # only the accounts that need SSH
```

Pair them with [fail2ban](https://github.com/fail2ban/fail2ban) for automatic
blocking, and rotate credentials for any account flagged by SSH-004.

## Roadmap

- [ ] Post-compromise activity: `sudo` failures and new `authorized_keys` after an SSH-004 hit
- [ ] Impossible travel / GeoIP enrichment (offline MaxMind database)
- [ ] Watch mode that tails the log and alerts in real time
- [ ] Sigma rule export so the detections can run in a SIEM

## License

[MIT](LICENSE)
