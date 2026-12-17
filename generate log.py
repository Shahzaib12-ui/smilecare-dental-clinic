"""Create a fake auth.log for practice. All names and IPs are made up."""
import random
from datetime import datetime, timedelta

random.seed(42)  # same log every run

USERS = ["ayesha", "bilal", "reception", "drkhan"]
NORMAL_IPS = ["192.0.2.10", "192.0.2.11", "192.0.2.12"]  # documentation-only ranges

time = datetime(2026, 12, 14, 9, 0, 0)
lines = []


def add(result, user, ip):
    global time
    time += timedelta(seconds=random.randint(2, 90))
    lines.append(
        f"{time:%b %d %H:%M:%S} smilecare sshd[{random.randint(1000, 9999)}]: "
        f"{result} password for {user} from {ip} port {random.randint(40000, 60000)} ssh2"
    )


# Normal activity, including an occasional typo
for _ in range(15):
    user, ip = random.choice(USERS), random.choice(NORMAL_IPS)
    if random.random() < 0.2:
        add("Failed", user, ip)
    add("Accepted", user, ip)

# Attack 1: guesses several names, then gets into one account
for name in ["admin", "root", "test"]:
    add("Failed", f"invalid user {name}", "203.0.113.50")
for _ in range(6):
    add("Failed", "drkhan", "203.0.113.50")
add("Accepted", "drkhan", "203.0.113.50")

# Attack 2: repeated guessing that never succeeds
for name in ["admin", "backup", "oracle", "guest", "admin", "root"]:
    add("Failed", f"invalid user {name}", "198.51.100.23")

with open("auth.log", "w") as f:
    f.write("\n".join(lines) + "\n")

print(f"Wrote {len(lines)} lines to auth.log")