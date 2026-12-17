# Clinic SSH login review (sample data)

All names, IPs and events are **invented** for training. They do not show real activity at the clinic.

## How to run

```bash
python3 generate_log.py                      # creates auth.log
python3 analyze_log.py auth.log > report.txt # creates the report
```

A source is flagged when it has 5 or more failures within 10 minutes. It is labelled a password spray if it also tried 4 or more usernames.

## Findings and what they mean for the clinic

| Priority | Finding | What it means | What to do |
|---|---|---|---|
| **Urgent** | `198.51.100.23` failed 15 times on `cjones`, then logged in (15 Dec, 02:32) | The password was probably guessed. An outsider may have had access to the server and any patient data that account can reach. | Disable the account and end its sessions, keep a copy of the logs, reset the password, check what was done after 02:32, and tell the clinic's security or privacy lead. |
| High | `192.0.2.77` tried 7 usernames, 14 failures (16 Dec, 03:15) | Someone is trying a few guesses on many accounts, which can avoid account lockouts. | Block the IP, check for weak or shared passwords, disable unused accounts such as `test`. |
| Medium | `203.0.113.45` failed 40 times on `root` (14 Dec, 23:10) | An automated attack. No success from this IP appears in the log. | Turn off root SSH login, block the IP, add fail2ban or similar. |
| Low | `bkhan` failed once, then logged in from the usual address | Most likely a typing mistake. | No action. |

## Recommended protections

- Use SSH keys and turn off password login.
- Allow SSH only through a VPN or from known addresses.
- Require multi-factor authentication for remote access.

## Limits

- The script reads only SSH password and public key lines with ISO timestamps (`2026-12-14T08:01:00`). Older logs using `Dec 14 08:01:00` need a change to the parser.
- It does not count "message repeated N times" lines, or follow attacks spread across many IPs.
- A flag is a reason to investigate, not proof of a break-in.
