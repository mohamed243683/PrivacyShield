import json
from datetime import datetime
import config

# measures the login log so we can justify the threshold.
# run normal_traffic.py (a few times) and the attacks with the detector OFF (otherwise the
# attacker is blocked after 5 fails and we can't see how far it would have gone), then:
# python measure.py
#
# we know which IPs are normal because our own generator gives normal customers 192.168.1.x;
# every other IP with failed logins came from attack.py.
NORMAL_PREFIX = "192.168."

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

# threshold table: for each possible limit, how many normal IPs would be blocked by mistake
# (false positives) and how many attacking IPs would never be caught (missed attacks)
normal = [ip for ip in worst if ip.startswith(NORMAL_PREFIX)]
attack = [ip for ip in worst if not ip.startswith(NORMAL_PREFIX)]
print()
print(f"Threshold table ({len(normal)} normal IPs with typos, {len(attack)} attacking IPs: {', '.join(attack) or 'none'})")
print(f"  {'fails in ' + str(config.WINDOW) + 's':<14} {'false positives':<17} missed attacks")
for limit in range(2, 11):
    fp = [ip for ip in normal if worst[ip] >= limit]
    missed = [ip for ip in attack if worst[ip] < limit]
    mark = "  <- current rule" if limit == config.FAIL_LIMIT else ""
    print(f"  {limit:<14} {len(fp):<17} {len(missed)}" + (f" ({', '.join(missed)})" if missed else "") + mark)

