#!/usr/bin/env python3
"""Triage an SSH auth.log: failed logins, top source IPs, suspicious patterns.

Usage: python3 analyze_log.py [auth.log] [--all]
  --all  print every matching log line instead of a short sample
"""
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta

LINE = re.compile(r"^(\S+) \S+ sshd\[\d+\]: (Failed|Accepted) (?:password|publickey) "
                  r"for (?:invalid user )?(\S+) from (\S+) port")
WINDOW = timedelta(minutes=10)
THRESHOLD = 5      # failures from one IP inside WINDOW
SPRAY_USERS = 4    # distinct usernames that make it a spray
SAMPLE = 3         # lines shown per pattern unless --all

args = [a for a in sys.argv[1:] if a != "--all"]
show_all = "--all" in sys.argv
path = args[0] if args else "auth.log"

events = []
with open(path, errors="replace") as f:
    for raw in f:
        m = LINE.match(raw)
        if m:
            when, result, user, ip = m.groups()
            events.append((datetime.fromisoformat(when), result, user, ip, raw.rstrip()))
events.sort(key=lambda e: e[0])
if not events:
    sys.exit("No matching login lines found. Check the log's timestamp format.")

failures = defaultdict(list)   # ip -> [(time, user, raw)]
after = []                     # successes that followed failures
for when, result, user, ip, raw in events:
    if result == "Failed":
        failures[ip].append((when, user, raw))
    else:
        recent = [x for x in failures.get(ip, []) if when - x[0] <= WINDOW]
        if recent:
            after.append((when, user, ip, raw, recent))

def show(lines):
    shown = lines if show_all else lines[:SAMPLE]
    for l in shown:
        print(f"      {l}")
    if len(lines) > len(shown):
        print(f"      ... {len(lines) - len(shown)} more matching lines (use --all)")

total_failed = sum(len(v) for v in failures.values())
print("=== SUMMARY ===")
print(f"Log file: {path}")
print(f"Login events: {len(events)}   Failed: {total_failed}   "
      f"Accepted: {len(events) - total_failed}")

print("\n=== FAILED LOGINS BY USERNAME ===")
for user, n in Counter(u for v in failures.values() for _, u, _ in v).most_common():
    print(f"  {user:<12}{n:>4}")

print("\n=== TOP SOURCE IPs (by failed logins) ===")
print(f"  {'IP':<16}{'fails':>6}{'peak/10m':>10}{'users':>7}  flag")
flagged = []
for ip, items in sorted(failures.items(), key=lambda kv: -len(kv[1])):
    times = [t for t, _, _ in items]
    peak = max(sum(1 for t in times if s <= t <= s + WINDOW) for s in times)
    users = len({u for _, u, _ in items})
    flag = "-"
    if peak >= THRESHOLD:
        flag = "PASSWORD SPRAY" if users >= SPRAY_USERS else "BRUTE FORCE"
        flagged.append((ip, flag, items))
    print(f"  {ip:<16}{len(items):>6}{peak:>10}{users:>7}  {flag}")

print("\n=== SUSPICIOUS PATTERNS (matching log lines) ===")
for ip, flag, items in flagged:
    print(f"  [{flag}] {ip}: {len(items)} failures, "
          f"{items[0][0]:%Y-%m-%d %H:%M:%S} to {items[-1][0]:%H:%M:%S}")
    show([raw for _, _, raw in items])
if not flagged:
    print("  none")

print("\n=== SUCCESSFUL LOGINS AFTER FAILURES (same IP, within 10 min) ===")
for when, user, ip, raw, recent in after:
    level = "HIGH" if len(recent) >= THRESHOLD else "LOW"
    print(f"  [{level}] {user} from {ip} after {len(recent)} failure(s)")
    for l in [x[2] for x in recent[-SAMPLE:]] + [raw]:
        print(f"      {l}")
if not after:
    print("  none")
