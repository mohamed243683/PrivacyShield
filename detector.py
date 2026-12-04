import sys
import json
import time
from datetime import datetime
import config
import db

recent_fails = {}  # ip -> times of failed logins inside the window
total_fails = {}   # ip -> all failed logins
r1_ips = set()     # ips that triggered R1
breached = set()   # ips that logged in after R1
reported = set()   # (ip, event) already reported for R3
found = []         # every alert raised in this run


def save_alert(rule, entry, details):
    found.append(rule)
    conn = db.connect()
    row = (entry["time"], rule, entry["ip"], entry["username"], details)
    # running the batch detector again on the same log must not save the same alert twice
    if not conn.execute("SELECT 1 FROM alerts WHERE time = ? AND type = ? AND ip = ? AND username = ? AND details = ?",
                        row).fetchone():
        conn.execute("INSERT INTO alerts (time, type, ip, username, details) VALUES (?, ?, ?, ?, ?)", row)
    conn.commit()
    conn.close()


def block_ip(ip, reason):
    conn = db.connect()
    conn.execute("INSERT OR IGNORE INTO blocked_ips VALUES (?, ?, ?)", (ip, datetime.now().isoformat(timespec="seconds"), reason))
    conn.commit()
    conn.close()
    print(f"   -> blocked IP {ip}")


def lock_account(username):
    conn = db.connect()
    conn.execute("UPDATE users SET is_locked = 1, must_reset = 1 WHERE username = ?", (username,))
    conn.execute("DELETE FROM sessions WHERE username = ?", (username,))
    conn.commit()
    conn.close()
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


if __name__ == "__main__":
    if "--live" in sys.argv:
        # live mode: keep reading new lines as they are written
        print(f"Watching {config.LOG} (rule: {config.FAIL_LIMIT} fails in {config.WINDOW}s)")
        f = open(config.LOG)
        f.seek(0, 2)
        while True:
            line = f.readline()
            if line:
                check(json.loads(line))
            else:
                time.sleep(0.2)
    else:
        # batch mode: check the whole log once
        for line in open(config.LOG):
            check(json.loads(line))
        if not found:
            print("No alerts, everything looks normal.")
