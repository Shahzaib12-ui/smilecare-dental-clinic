# SSH Authentication Log Review: Clinic Server

> **Sample data notice:** every username, IP address and event in this project is **invented** for training. Nothing here shows real activity at the clinic.

## 1. Purpose

Show how failed logins and brute-force patterns can be found in an SSH `auth.log`, and explain what each finding would mean for a clinic that holds patient data.

## 2. Contents

| File | Description |
|---|---|
| `generate_log.py` | Creates a realistic sample `auth.log` with normal staff logins and four attack patterns |
| `analyze_log.py` | Reads a log and reports failed logins, repeated attempts per IP and logins that followed failures |
| `auth.log` | Generated sample log (96 lines) |
| `report.txt` | Saved output of the analysis |

## 3. Usage

Requires Python 3.7 or later. No packages to install.

```bash
python3 generate_log.py                       # creates auth.log
python3 analyze_log.py auth.log > report.txt  # creates the report
```

The generator uses a fixed random seed, so it produces the same log every time and the results can be checked.

## 4. Sample data

The log covers three days (14 to 16 Dec 2026) and contains:

- Normal logins by four fake staff accounts from internal `10.0.5.x` addresses
- One harmless typo (a single failure, then success)
- **Brute force on `root`:** 40 failures from `203.0.113.45`, no success
- **Brute force with success:** 15 failures on `cjones` from `198.51.100.23`, then a successful login
- **Password spraying:** 14 failures across 7 usernames from `192.0.2.77`

Attacker addresses come from ranges reserved for documentation.

## 5. Detection rules

- **Brute force:** 5 or more failures from one IP within 10 minutes.
- **Password spray:** the same, with 4 or more different usernames.
- **Login after failures:** a successful login from an IP that had failures in the previous 10 minutes. It is rated HIGH with 5 or more failures and LOW otherwise.

## 6. Results

```
Login events: 96   Failed: 70

REPEATED ATTEMPTS PER IP
  IP               fails  peak/10m  users  flag
  203.0.113.45        40        40      1  BRUTE FORCE
  198.51.100.23       15        15      1  BRUTE FORCE
  192.0.2.77          14        14      7  PASSWORD SPRAY
  10.0.5.12            1         1      1  -

SUCCESSFUL LOGINS AFTER FAILURES (same IP, within 10 min)
  [LOW] 2026-12-14 09:02:25  bkhan from 10.0.5.12 after 1 failure(s)
  [HIGH] 2026-12-15 02:32:05  cjones from 198.51.100.23 after 15 failure(s)
```

The full output, including failures by username, is in `report.txt`.

## 7. What each finding means for the clinic

| Priority | Finding | Meaning | Recommended action |
|---|---|---|---|
| **Urgent** | `cjones` logged in from `198.51.100.23` (15 Dec, 02:32) after 15 failures | The password was probably guessed. An outsider may have reached the server and any patient data this account can access. | Disable the account and end its sessions, preserve the logs, reset the password, review what was done after 02:32, and report to the clinic's security or privacy lead. |
| High | `192.0.2.77` tried 7 usernames, 14 failures (16 Dec, 03:15) | A few guesses per account can avoid lockout limits. | Block the IP, check for weak or shared passwords, disable unused accounts such as `test`. |
| Medium | `203.0.113.45` made 40 failed `root` attempts (14 Dec, 23:10) | Automated attack. No success from this IP appears in the log. | Disable root SSH login, block the IP, add automatic banning such as fail2ban. |
| Low | `bkhan` failed once, then logged in from the usual address | Most likely a typing mistake. | No action. |

## 8. Recommended protections

- Use SSH keys and turn off password login.
- Allow SSH only through a VPN or from approved addresses.
- Require multi-factor authentication for remote access.
- Review authentication logs regularly and alert on the patterns above.

## 9. Limitations

- Parses only SSH password and public key lines with ISO timestamps (`2026-12-14T08:01:00`). Logs using `Dec 14 08:01:00` need a parser change.
- Does not handle "message repeated N times" lines or attacks spread across many IPs.
- A flag is a reason to investigate, not proof of a breach.
- Use real logs only with permission, and store them securely.
