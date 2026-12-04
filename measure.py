import json
from datetime import datetime
import config

# measures the login log so we can justify the threshold.
# run normal_traffic.py first, then: python measure.py

logins = 0
fails = {}  # ip -> times of failed logins
users = set()
typo_users = set()

for line in open(config.LOG):
    e = json.loads(line)
    if e["event"] != "login":
        continue
    logins += 1
    users.add(e["username"])
    if e["result"] == "fail":
        typo_users.add(e["username"])
        fails.setdefault(e["ip"], []).append(datetime.fromisoformat(e["time"]).timestamp())

total_fails = sum(len(t) for t in fails.values())
print(f"Login attempts: {logins}, failed: {total_fails} ({total_fails * 100 // max(logins, 1)}%)")
print(f"Users who typed a wrong password at least once: {len(typo_users)} of {len(users)}")

# for each IP, the most fails it made inside any 60 second window
print(f"Most fails from one IP within {config.WINDOW}s:")
worst = {}
for ip, times in fails.items():
    worst[ip] = max(len([t for t in times if start <= t < start + config.WINDOW]) for start in times)
for ip, n in sorted(worst.items(), key=lambda x: -x[1])[:5]:
    print(f"  {ip:<15} {n}")

print(f"Current rule: {config.FAIL_LIMIT} fails in {config.WINDOW}s")
