import os
import sys
import json
import time
from datetime import datetime
import config
import db
import audit

recent_fails = {}  # ip -> times of failed logins inside the window
total_fails = {}   # ip -> all failed logins
r1_ips = set()     # ips that triggered R1
breached = set()   # ips that logged in after R1
reported = set()   # (ip, event) already reported for R3
account_fails = {} # username -> [(time, ip)] of failed logins inside the slow window (for R5)
r5_accounts = set()  # accounts that already triggered R5
found = []         # every alert raised in this run


def save_alert(rule, entry, details):
    found.append(rule)
    conn = db.connect()
    row = (entry["time"], rule, entry["ip"], entry["username"], details)
    # running the batch detector again on the same log must not save the same alert twice
    if not conn.execute("SELECT 1 FROM alerts WHERE time = ? AND type = ? AND ip = ? AND username = ? AND details = ?",
                        row).fetchone():
        conn.execute("INSERT INTO alerts (time, type, ip, username, details) VALUES (?, ?, ?, ?, ?)", row)
        audit.record("alert", "detector", f"{rule} - IP {entry['ip']} - {entry['username']}")
    conn.commit()
    conn.close()


def block_ip(ip, reason):
    conn = db.connect()
    new = conn.execute("INSERT OR IGNORE INTO blocked_ips VALUES (?, ?, ?)",
                       (ip, datetime.now().isoformat(timespec="seconds"), reason)).rowcount
    conn.commit()
    conn.close()
    if new:  # an IP that was already blocked is not a new action, so it is not audited twice
        audit.record("block_ip", "detector", f"{ip} - {reason}")
    print(f"   -> blocked IP {ip}")


def lock_account(username):
    conn = db.connect()
    conn.execute("UPDATE users SET is_locked = 1, must_reset = 1 WHERE username = ?", (username,))
    conn.execute("DELETE FROM sessions WHERE username = ?", (username,))
    conn.commit()
    conn.close()
    audit.record("lock_account", "detector", username)
    print(f"   -> locked '{username}', killed session, password reset required")


def check(entry):
    ip = entry["ip"]
    user = entry["username"]
    event = entry["event"]
    result = entry.get("result")

    # R1: too many fails from one IP in the time window
    if event == "login" and result == "fail":
        now = datetime.fromisoformat(entry["time"]).timestamp()
        recent_fails[ip] = [t for t in recent_fails.get(ip, []) if t > now - config.WINDOW] + [now]
        total_fails[ip] = total_fails.get(ip, 0) + 1
        if len(recent_fails[ip]) >= config.FAIL_LIMIT and ip not in r1_ips:
            r1_ips.add(ip)
            seconds = int(now - recent_fails[ip][0])
            took = "within a second" if seconds < 1 else f"in {seconds}s"
            details = f"{len(recent_fails[ip])} fails {took} - target: {user}"
            print(f"[ALERT]  R1 Brute force - IP {ip} - {details}")
            save_alert("R1", entry, details)
            block_ip(ip, "R1 brute force")

        # R5: slow / low-and-slow brute force. R1 counts fails per IP in 60s, so an attacker
        # trying a few passwords a minute (optionally from several IPs) stays under it. R5
        # counts fails per ACCOUNT over a long window instead, catching what R1 misses.
        # Fails from an IP that R1 already caught are left out: that attack is handled, and
        # counting it would make every fast brute force raise R5 as well.
        if ip in r1_ips:
            return
        account_fails[user] = [(t, i) for (t, i) in account_fails.get(user, [])
                               if t > now - config.SLOW_WINDOW] + [(now, ip)]
        if len(account_fails[user]) >= config.SLOW_LIMIT and user not in r5_accounts:
            r5_accounts.add(user)
            ips = sorted({i for _, i in account_fails[user]})
            minutes = max(1, int(now - account_fails[user][0][0]) // 60)
            details = (f"{len(account_fails[user])} fails against '{user}' over ~{minutes} min "
                       f"from {len(ips)} IP(s) - under the per-minute rule")
            print(f"[ALERT]  R5 Slow brute force - account {user} - {details}")
            save_alert("R5", entry, details)
            for slow_ip in ips:
                block_ip(slow_ip, "R5 slow brute force")

    # R2: the same IP then logs in successfully = breach
    elif event == "login" and result == "success" and ip in r1_ips and ip not in breached:
        breached.add(ip)
        details = f"Success after {total_fails[ip]} fails - account: {user}"
        print(f"[BREACH] R2 {details} - IP {ip}")
        save_alert("R2", entry, details)
        lock_account(user)

    # R3: the attacker opened the customer's data
    elif event in ("view_account", "export_statement") and ip in breached and (ip, event) not in reported:
        reported.add((ip, event))
        if event == "view_account":
            details = "account page viewed (name, national ID, phone, balance, transactions)"
        else:
            details = "statement downloaded as CSV"
        print(f"[BREACH] R3 Data viewed - {details} - IP {ip}")
        save_alert("R3", entry, details)

    # R4: insider - a staff account exports all customers outside work hours
    elif event == "staff_export":
        hour = datetime.fromisoformat(entry["time"]).hour
        if hour < config.WORK_START or hour >= config.WORK_END:
            details = f"{user} exported {entry['rows']} customer records at {entry['time'][11:16]}"
            print(f"[INSIDER] R4 Night export - {details} - IP {ip}")
            save_alert("R4", entry, details)
            lock_account(user)


def _time_of(line):
    try:
        return json.loads(line).get("time", "")
    except (json.JSONDecodeError, AttributeError, UnicodeDecodeError):
        return ""


def follow(path, idle=None, pause=0.2):
    """Yield new log entries as they are written (live mode). retention.py and admin.py erase
    rewrite the log in place, so the reader checks that the last line it read is still where it
    left it; if not, the file was rewritten and it finds its place again. The file is read as
    bytes so positions stay right on Windows, where lines end in \\r\\n.
    idle: optional function called whenever there is nothing new; returning False stops (tests)."""
    with open(path, "rb") as f:
        lines = [l for l in f.readlines() if l.endswith(b"\n")]  # already there: not checked again
        pos = sum(len(l) for l in lines)
        last = lines[-1] if lines else None  # last line we have seen
        while True:
            if last is not None:
                f.seek(pos - len(last))
                if f.read(len(last)) != last:
                    # rewritten: carry on after the last line we saw. If that line is gone
                    # (pruned or pseudonymised), only take lines that are newer than it.
                    f.seek(0)
                    lines = [l for l in f.readlines() if l.endswith(b"\n")]
                    key = [l.strip() for l in lines]  # a rewrite may change \\r\\n to \\n
                    if last.strip() in key:
                        start = len(key) - key[::-1].index(last.strip())
                    else:
                        t = _time_of(last)
                        start = next((i for i, l in enumerate(lines) if _time_of(l) > t), len(lines))
                    pos = sum(len(l) for l in lines[:start])
                    last = lines[start - 1] if start else None
            f.seek(pos)
            line = f.readline()
            if line.endswith(b"\n"):      # a half-written line is left until it is complete
                pos += len(line)
                last = line
                if line.strip():
                    yield json.loads(line)
                continue
            if idle is not None and idle() is False:
                return
            time.sleep(pause)


if __name__ == "__main__":
    if "--live" in sys.argv:
        # live mode: keep reading new lines as they are written
        print(f"Watching {config.LOG} (rule: {config.FAIL_LIMIT} fails in {config.WINDOW}s)")
        for entry in follow(config.LOG):
            check(entry)
    else:
        # batch mode: check the whole log once
        for line in open(config.LOG):
            check(json.loads(line))
        if not found:
            print("No alerts, everything looks normal.")
