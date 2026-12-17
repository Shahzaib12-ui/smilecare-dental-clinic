"""Print a triage summary of failed and suspicious logins."""
import re
import sys
from collections import Counter, defaultdict

THRESHOLD = 5  # failures from one IP before we call it repeated

PATTERN = re.compile(
    r"sshd\[\d+\]: (?P<result>Failed|Accepted) password for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\S+)"
)

path = sys.argv[1] if len(sys.argv) > 1 else "auth.log"

failures = Counter()          # IP -> total failures
failed_lines = defaultdict(list)  # IP -> its failed log lines
streak = defaultdict(list)    # IP -> failed lines since its last success
after_failures = []

with open(path) as log:
    for line in log:
        line = line.rstrip()
        match = PATTERN.search(line)
        if not match:
            continue
        ip = match["ip"]
        if match["result"] == "Failed":
            failures[ip] += 1
            failed_lines[ip].append(line)
            streak[ip].append(line)
        elif streak[ip]:
            after_failures.append((ip, match["user"], len(streak[ip]), line))
            streak[ip] = []

print(f"Total failed logins: {sum(failures.values())}")

print("\nTop source IPs by failed logins:")
for ip, count in failures.most_common(5):
    print(f"  {ip:<15} {count}")

print(f"\nSUSPICIOUS: {THRESHOLD}+ failures from one IP")
for ip, count in failures.most_common():
    if count >= THRESHOLD:
        print(f"\n  {ip} ({count} failures)")
        for line in failed_lines[ip]:
            print(f"    {line}")

print("\nSuccessful logins after failures:")
for ip, user, count, line in after_failures:
    level = "HIGH RISK" if count >= THRESHOLD else "likely a typo"
    print(f"  {user} from {ip} after {count} failure(s): {level}")
    print(f"    {line}")