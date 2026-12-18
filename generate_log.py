#!/usr/bin/env python3
"""Write a FAKE auth.log for training. All names and IPs are invented."""
import random
from datetime import datetime, timedelta

random.seed(42)  # same log every run
START = datetime(2026, 12, 14, 8, 0, 0)
STAFF = {"asmith": "10.0.5.11", "bkhan": "10.0.5.12",
         "cjones": "10.0.5.13", "dlee": "10.0.5.14"}
events = []

def add(when, result, user, ip, invalid=False):
    who = f"invalid user {user}" if invalid else user
    pid, port = random.randint(1000, 9999), random.randint(40000, 60000)
    events.append((when, f"{when.isoformat()} clinic-srv sshd[{pid}]: "
                         f"{result} password for {who} from {ip} port {port} ssh2"))

def at(day, hour, minute=0, second=0):
    return START.replace(hour=hour, minute=minute, second=second) + timedelta(days=day)

# Normal staff logins over three days
for day in range(3):
    for user, ip in STAFF.items():
        add(at(day, 8, random.randint(0, 45)), "Accepted", user, ip)
        add(at(day, 13, random.randint(0, 45)), "Accepted", user, ip)

# Innocent typo: one failure, then success
add(at(0, 9, 2, 10), "Failed", "bkhan", STAFF["bkhan"])
add(at(0, 9, 2, 25), "Accepted", "bkhan", STAFF["bkhan"])

# Pattern 1: fast brute force on root, never succeeds
for i in range(40):
    add(at(0, 23, 10) + timedelta(seconds=3 * i), "Failed", "root", "203.0.113.45")

# Pattern 2: brute force on one account that SUCCEEDS
for i in range(15):
    add(at(1, 2, 30) + timedelta(seconds=8 * i), "Failed", "cjones", "198.51.100.23")
add(at(1, 2, 32, 5), "Accepted", "cjones", "198.51.100.23")

# Pattern 3: password spraying (many usernames, few tries each)
names = ["admin", "reception", "nurse", "test", "backup", "asmith", "dlee"]
for i, name in enumerate(names * 2):
    add(at(2, 3, 15) + timedelta(seconds=20 * i), "Failed", name,
        "192.0.2.77", invalid=name not in STAFF)

with open("auth.log", "w") as f:
    f.writelines(line + "\n" for _, line in sorted(events))
print(f"Wrote {len(events)} lines to auth.log")
