#!/usr/bin/env python3
"""Report failed logins, attempts per IP and successes after failures."""
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta

LINE = re.compile(r"^(\S+) \S+ sshd\[\d+\]: (Failed|Accepted) (?:password|publickey) "
                  r"for (?:invalid user )?(\S+) from (\S+) port")
WINDOW = timedelta(minutes=10)
THRESHOLD = 5  # failures from one IP within WINDOW

path = sys.argv[1] if len(sys.argv) > 1 else "auth.log"
events = []
with open(path, errors="replace") as f:
    for line in f:
        m = LINE.match(line)
        if m:
            when, result, user, ip = m.groups()
            events.append((datetime.fromisoformat(when), result, user, ip))
events.sort()
if not events:
    sys.exit("No matching login lines found. Check the log's timestamp format.")

failures = defaultdict(list)
after = []
for when, result, user, ip in events:
    if result == "Failed":
        failures[ip].append((when, user))
    else:
        recent = [u for t, u in failures.get(ip, []) if when - t <= WINDOW]
        if recent:
            after.append((when, user, ip, len(recent)))

total = sum(len(v) for v in failures.values())
print(f"Login events: {len(events)}   Failed: {total}\n")

print("FAILED LOGINS BY USERNAME")
for user, n in Counter(u for v in failures.values() for _, u in v).most_common():
    print(f"  {user:<12}{n:>4}")

print("\nREPEATED ATTEMPTS PER IP")
print(f"  {'IP':<16}{'fails':>6}{'peak/10m':>10}{'users':>7}  flag")
for ip, items in sorted(failures.items(), key=lambda kv: -len(kv[1])):
    times = [t for t, _ in items]
    peak = max(sum(1 for t in times if s <= t <= s + WINDOW) for s in times)
    users = len({u for _, u in items})
    flag = "-"
    if peak >= THRESHOLD:
        flag = "PASSWORD SPRAY" if users >= 4 else "BRUTE FORCE"
    print(f"  {ip:<16}{len(items):>6}{peak:>10}{users:>7}  {flag}")

print("\nSUCCESSFUL LOGINS AFTER FAILURES (same IP, within 10 min)")
for when, user, ip, n in after:
    level = "HIGH" if n >= THRESHOLD else "LOW"
    print(f"  [{level}] {when}  {user} from {ip} after {n} failure(s)")
if not after:
    print("  none")
