# SSH Sentinel report

| | |
|---|---|
| Files | `samples/auth.log` |
| Period | 2026-12-03 01:57:05 to 2026-12-03 21:31:59 |
| Successful logins | 7 |
| Failed logins | 143 (53 for users that don't exist) |
| Unique source IPs | 31 |
| Lines read | 340 |

## Findings (7)

1 critical, 3 high, 3 medium.

| Severity | Rule | Finding | Subject | MITRE ATT&CK | Events |
|---|---|---|---|---|---:|
| **CRITICAL** | SSH-004 | Successful login after brute force | `203.0.113.77` | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts | 20 |
| **HIGH** | SSH-001 | SSH brute force | `203.0.113.45` | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Brute Force: Password Guessing | 60 |
| **HIGH** | SSH-002 | Password spraying / username enumeration | `198.51.100.23` | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Brute Force: Password Spraying | 14 |
| **HIGH** | SSH-001 | SSH brute force | `203.0.113.77` | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Brute Force: Password Guessing | 19 |
| **MEDIUM** | SSH-005 | Root account targeted | `root` | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) Valid Accounts: Local Accounts | 67 |
| **MEDIUM** | SSH-006 | Root logged in with a password | `10.0.0.5` | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) Valid Accounts: Local Accounts | 1 |
| **MEDIUM** | SSH-003 | Distributed brute force | `admin` | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Brute Force: Password Guessing | 12 |

### 1. Successful login after brute force: `203.0.113.77` (critical)

203.0.113.77 logged in as 'deploy' with a password after 19 failed attempts. Treat the account as compromised: lock it, rotate its credentials and review everything it did after 2026-12-03 21:08:13.

- **Rule:** SSH-004
- **MITRE ATT&CK:** [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/)
- **Seen:** 2026-12-03 21:07:32 to 2026-12-03 21:08:13
- **Accounts:** `deploy`
- **Source IPs:** `203.0.113.77`

<details><summary>Evidence</summary>

```text
Dec  3 21:07:32 web01 sshd[19723]: Failed password for deploy from 203.0.113.77 port 36518 ssh2
Dec  3 21:08:11 web01 sshd[5991]: Failed password for deploy from 203.0.113.77 port 38269 ssh2
Dec  3 21:08:13 web01 sshd[5991]: Accepted password for deploy from 203.0.113.77 port 38269 ssh2
```

</details>

### 2. SSH brute force: `203.0.113.45` (high)

60 failed logins within 5 minutes (60 in total) against 1 account.

- **Rule:** SSH-001
- **MITRE ATT&CK:** [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/)
- **Seen:** 2026-12-03 02:14:05 to 2026-12-03 02:16:36
- **Accounts:** `root`
- **Source IPs:** `203.0.113.45`

<details><summary>Evidence</summary>

```text
Dec  3 02:14:05 web01 sshd[48874]: Failed password for root from 203.0.113.45 port 45995 ssh2
Dec  3 02:14:16 web01 sshd[48874]: message repeated 5 times: [ Failed password for root from 203.0.113.45 port 45995 ssh2]
Dec  3 02:14:16 web01 sshd[48874]: message repeated 5 times: [ Failed password for root from 203.0.113.45 port 45995 ssh2]
```

</details>

### 3. Password spraying / username enumeration: `198.51.100.23` (high)

Tried 14 different usernames, 11 of which do not exist on this host. Cycling through a username list is typical of password spraying and account discovery.

- **Rule:** SSH-002
- **MITRE ATT&CK:** [T1110.003 Brute Force: Password Spraying](https://attack.mitre.org/techniques/T1110/003/)
- **Seen:** 2026-12-03 05:41:12 to 2026-12-03 05:50:28
- **Accounts:** `admin`, `test`, `oracle`, `postgres`, `ubuntu`, `git`, `deploy`, `jenkins`, `guest`, `ftpuser`, `pi`, `support`
- **Source IPs:** `198.51.100.23`

<details><summary>Evidence</summary>

```text
Dec  3 05:41:12 web01 sshd[43154]: Failed password for invalid user admin from 198.51.100.23 port 51372 ssh2
Dec  3 05:41:57 web01 sshd[9569]: Failed password for invalid user test from 198.51.100.23 port 44171 ssh2
Dec  3 05:42:35 web01 sshd[26388]: Failed password for invalid user oracle from 198.51.100.23 port 55669 ssh2
```

</details>

### 4. SSH brute force: `203.0.113.77` (high)

19 failed logins within 5 minutes (19 in total) against 1 account.

- **Rule:** SSH-001
- **MITRE ATT&CK:** [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/)
- **Seen:** 2026-12-03 21:07:32 to 2026-12-03 21:08:11
- **Accounts:** `deploy`
- **Source IPs:** `203.0.113.77`

<details><summary>Evidence</summary>

```text
Dec  3 21:07:32 web01 sshd[19723]: Failed password for deploy from 203.0.113.77 port 36518 ssh2
Dec  3 21:07:41 web01 sshd[19723]: message repeated 5 times: [ Failed password for deploy from 203.0.113.77 port 36518 ssh2]
Dec  3 21:07:41 web01 sshd[19723]: message repeated 5 times: [ Failed password for deploy from 203.0.113.77 port 36518 ssh2]
```

</details>

### 5. Root account targeted: `root` (medium)

67 failed logins for root from 5 IPs. Set 'PermitRootLogin no' in sshd_config so these attempts can never succeed.

- **Rule:** SSH-005
- **MITRE ATT&CK:** [T1078.003 Valid Accounts: Local Accounts](https://attack.mitre.org/techniques/T1078/003/)
- **Seen:** 2026-12-03 02:14:05 to 2026-12-03 15:54:19
- **Accounts:** `root`
- **Source IPs:** `203.0.113.45`, `198.51.100.200`, `192.0.2.204`, `192.0.2.130`, `192.0.2.133`

<details><summary>Evidence</summary>

```text
Dec  3 02:14:05 web01 sshd[48874]: Failed password for root from 203.0.113.45 port 45995 ssh2
Dec  3 02:14:16 web01 sshd[48874]: message repeated 5 times: [ Failed password for root from 203.0.113.45 port 45995 ssh2]
Dec  3 02:14:16 web01 sshd[48874]: message repeated 5 times: [ Failed password for root from 203.0.113.45 port 45995 ssh2]
```

</details>

### 6. Root logged in with a password: `10.0.0.5` (medium)

root authenticated with a password from 10.0.0.5 (1 time). Use SSH keys and set 'PermitRootLogin prohibit-password' (or 'no') plus 'PasswordAuthentication no'.

- **Rule:** SSH-006
- **MITRE ATT&CK:** [T1078.003 Valid Accounts: Local Accounts](https://attack.mitre.org/techniques/T1078/003/)
- **Seen:** 2026-12-03 11:02:44 to 2026-12-03 11:02:44
- **Accounts:** `root`
- **Source IPs:** `10.0.0.5`

<details><summary>Evidence</summary>

```text
Dec  3 11:02:44 web01 sshd[56590]: Accepted password for root from 10.0.0.5 port 54050 ssh2
```

</details>

### 7. Distributed brute force: `admin` (medium)

8 different IPs failed to log in as 'admin' within 5 minutes (12 IPs tried this account overall). Spreading attempts across many addresses keeps each one under per-IP limits like fail2ban.

- **Rule:** SSH-003
- **MITRE ATT&CK:** [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/)
- **Seen:** 2026-12-03 19:22:06 to 2026-12-03 19:24:47
- **Accounts:** `admin`
- **Source IPs:** `192.0.2.16`, `192.0.2.10`, `192.0.2.17`, `192.0.2.11`, `192.0.2.14`, `192.0.2.13`, `192.0.2.12`, `192.0.2.15`

<details><summary>Evidence</summary>

```text
Dec  3 19:22:06 web01 sshd[45552]: Failed password for invalid user admin from 192.0.2.16 port 40194 ssh2
Dec  3 19:22:14 web01 sshd[1879]: Failed password for invalid user admin from 192.0.2.10 port 58301 ssh2
Dec  3 19:23:08 web01 sshd[36429]: Failed password for invalid user admin from 192.0.2.17 port 59976 ssh2
```

</details>

## Top sources of failed logins

| IP | Failed logins |
|---|---:|
| `203.0.113.45` | 60 |
| `203.0.113.77` | 19 |
| `198.51.100.23` | 14 |
| `198.51.100.137` | 3 |
| `198.51.100.246` | 3 |

## Most targeted accounts

| Account | Failed logins |
|---|---:|
| `root` | 67 |
| `admin` | 25 |
| `deploy` | 20 |
| `oracle` | 9 |
| `ubuntu` | 6 |
