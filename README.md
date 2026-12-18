# SSH Login Review for SmileCare Dental Clinic (sample data)

> **Sample data notice:** `auth.log` is **generated sample data**. Every username, IP address and event in this repository is invented for training and does not show real activity at the clinic.

## 1. Purpose

SmileCare Dental Clinic's IT lead wants to know what a break-in attempt looks like in server logs. This project generates a fake SSH `auth.log` and uses a script to print a triage summary: failed-login counts, top source IPs and suspicious patterns with the exact log lines.

## 2. Files

| File | Description |
|---|---|
| `generate_log.py` | Creates the sample `auth.log` (normal logins plus four patterns) |
| `analyze_log.py` | Reads the log and prints the triage summary |
| `auth.log` | Generated sample log, 96 lines, 14 to 16 Dec 2026 |
| `report.txt` | Saved output of the analysis |

## 3. How to run

Requires Python 3.7 or later and nothing else. Run on your own machine and your own generated data only.

```bash
python3 generate_log.py                       # creates auth.log
python3 analyze_log.py auth.log > report.txt  # creates the report
python3 analyze_log.py auth.log --all         # optional: print every matching line
```

The generator uses a fixed random seed, so it produces the same log on every run.

## 4. What is in the sample log

- Normal logins by four fake staff accounts from internal `10.0.5.x` addresses
- One harmless typo (one failure, then success)
- **Brute force on `root`:** 40 failures from `203.0.113.45`, no success
- **Brute force that succeeds:** 15 failures on `cjones` from `198.51.100.23`, then a successful login
- **Password spraying:** 14 failures across 7 usernames from `192.0.2.77`

Attacker addresses come from ranges reserved for documentation.

## 5. Detection rules

- **Brute force:** 5 or more failures from one IP within 10 minutes.
- **Password spray:** the same, with 4 or more different usernames.
- **Login after failures:** a successful login from an IP that had failures in the previous 10 minutes. HIGH with 5 or more failures, otherwise LOW.

## 6. Evidence: command and output

Command run:

```bash
python3 analyze_log.py auth.log > report.txt
```

Output (`report.txt`):

```text
=== SUMMARY ===
Log file: auth.log
Login events: 96   Failed: 70   Accepted: 26

=== FAILED LOGINS BY USERNAME ===
  root          40
  cjones        15
  admin          2
  reception      2
  nurse          2
  test           2
  backup         2
  asmith         2
  dlee           2
  bkhan          1

=== TOP SOURCE IPs (by failed logins) ===
  IP               fails  peak/10m  users  flag
  203.0.113.45        40        40      1  BRUTE FORCE
  198.51.100.23       15        15      1  BRUTE FORCE
  192.0.2.77          14        14      7  PASSWORD SPRAY
  10.0.5.12            1         1      1  -

=== SUSPICIOUS PATTERNS (matching log lines) ===
  [BRUTE FORCE] 203.0.113.45: 40 failures, 2026-12-14 23:10:00 to 23:11:57
      2026-12-14T23:10:00 clinic-srv sshd[8573]: Failed password for root from 203.0.113.45 port 52433 ssh2
      2026-12-14T23:10:03 clinic-srv sshd[5422]: Failed password for root from 203.0.113.45 port 58250 ssh2
      2026-12-14T23:10:06 clinic-srv sshd[4598]: Failed password for root from 203.0.113.45 port 50626 ssh2
      ... 37 more matching lines (use --all)
  [BRUTE FORCE] 198.51.100.23: 15 failures, 2026-12-15 02:30:00 to 02:31:52
      2026-12-15T02:30:00 clinic-srv sshd[4923]: Failed password for cjones from 198.51.100.23 port 41898 ssh2
      2026-12-15T02:30:08 clinic-srv sshd[4946]: Failed password for cjones from 198.51.100.23 port 58591 ssh2
      2026-12-15T02:30:16 clinic-srv sshd[2290]: Failed password for cjones from 198.51.100.23 port 42806 ssh2
      ... 12 more matching lines (use --all)
  [PASSWORD SPRAY] 192.0.2.77: 14 failures, 2026-12-16 03:15:00 to 03:19:20
      2026-12-16T03:15:00 clinic-srv sshd[4770]: Failed password for invalid user admin from 192.0.2.77 port 59282 ssh2
      2026-12-16T03:15:20 clinic-srv sshd[4608]: Failed password for invalid user reception from 192.0.2.77 port 40235 ssh2
      2026-12-16T03:15:40 clinic-srv sshd[2163]: Failed password for invalid user nurse from 192.0.2.77 port 41929 ssh2
      ... 11 more matching lines (use --all)

=== SUCCESSFUL LOGINS AFTER FAILURES (same IP, within 10 min) ===
  [LOW] bkhan from 10.0.5.12 after 1 failure(s)
      2026-12-14T09:02:10 clinic-srv sshd[3803]: Failed password for bkhan from 10.0.5.12 port 57502 ssh2
      2026-12-14T09:02:25 clinic-srv sshd[5010]: Accepted password for bkhan from 10.0.5.12 port 45354 ssh2
  [HIGH] cjones from 198.51.100.23 after 15 failure(s)
      2026-12-15T02:31:36 clinic-srv sshd[9479]: Failed password for cjones from 198.51.100.23 port 54794 ssh2
      2026-12-15T02:31:44 clinic-srv sshd[2982]: Failed password for cjones from 198.51.100.23 port 48123 ssh2
      2026-12-15T02:31:52 clinic-srv sshd[4681]: Failed password for cjones from 198.51.100.23 port 42098 ssh2
      2026-12-15T02:32:05 clinic-srv sshd[6539]: Accepted password for cjones from 198.51.100.23 port 40689 ssh2
```

Cross-check with grep and awk, which agrees with the script:

```bash
$ grep -c "Failed password" auth.log
70
$ grep "Failed password" auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn
     40 203.0.113.45
     15 198.51.100.23
     14 192.0.2.77
      1 10.0.5.12
```

## 7. What each finding means for the clinic

| Priority | Finding | Meaning | Recommended action |
|---|---|---|---|
| **Urgent** | `cjones` logged in from `198.51.100.23` (15 Dec, 02:32) after 15 failures | The password was probably guessed. An outsider may have reached the server and any patient data this account can access. | Disable the account and end its sessions, preserve the logs, reset the password, review what was done after 02:32, and report to the IT lead. |
| High | `192.0.2.77` tried 7 usernames, 14 failures (16 Dec, 03:15) | A few guesses per account can avoid lockout limits. | Block the IP, check for weak or shared passwords, disable unused accounts such as `test`. |
| Medium | `203.0.113.45` made 40 failed `root` attempts (14 Dec, 23:10) | Automated attack. No success from this IP appears in the log. | Disable root SSH login, block the IP, add automatic banning such as fail2ban. |
| Low | `bkhan` failed once, then logged in from the usual address | Most likely a typing mistake. | No action. |

## 8. Recommended protections

- Use SSH keys and turn off password login.
- Allow SSH only through a VPN or from approved addresses.
- Require multi-factor authentication for remote access.
- Review authentication logs regularly and alert on these patterns.

## 9. Limitations

- Parses only SSH password and public key lines with ISO timestamps (`2026-12-14T08:01:00`). Logs using `Dec 14 08:01:00` need a parser change.
- Does not handle "message repeated N times" lines or attacks spread across many IPs.
- A flag is a reason to investigate, not proof of a breach.
