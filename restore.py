import os
import sys
import time
import shutil
import signal
import subprocess
import urllib.request
import config
import db
from backup import sha256

backups = []
if os.path.isdir(config.BACKUP_DIR):
    backups = sorted(f for f in os.listdir(config.BACKUP_DIR) if f.endswith(".db"))
if not backups:
    sys.exit("No backups yet. Run python backup.py first.")

for i, name in enumerate(backups, 1):
    print(f"{i}. {name}")
choice = input("Which backup? (Enter = latest) ")
path = f"{config.BACKUP_DIR}/{backups[int(choice) - 1] if choice else backups[-1]}"

start = time.time()
if sha256(path) != open(path + ".sha256").read():
    sys.exit("Backup hash doesn't match, it was changed. Not restoring.")
print("Hash OK")

# save the security info first, otherwise an old backup would unblock the attacker
conn = db.connect()
blocked = conn.execute("SELECT * FROM blocked_ips").fetchall()
alerts = conn.execute("SELECT time, type, ip, username, details FROM alerts").fetchall()
# accounts to keep locked: the ones locked now, plus every account named in a breach alert (R2, R4).
# the alerts matter because an attacker may have deleted the user rows, and then "locked now" misses them
locked = conn.execute("SELECT username FROM users WHERE is_locked = 1"
                      " UNION SELECT username FROM alerts WHERE type IN ('R2', 'R4')").fetchall()
conn.close()

def running(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


# stop the app, put the backup in place, start the app again
if os.path.exists("app.pid") and running(int(open("app.pid").read())):
    pid = int(open("app.pid").read())
    os.kill(pid, signal.SIGTERM)
    # wait until it has really exited (no fixed sleep, so the measured time is real)
    for _ in range(100):
        if not running(pid):
            break
        time.sleep(0.05)
    else:
        sys.exit("The app did not stop within 5 seconds. Not restoring.")
    print("App stopped")
else:
    print("App was not running")
shutil.copy(path, config.DB)
print("Database replaced with", path)

conn = db.connect()
conn.execute("DELETE FROM alerts")
conn.execute("DELETE FROM sessions")
conn.executemany("INSERT OR IGNORE INTO blocked_ips VALUES (?, ?, ?)", blocked)
conn.executemany("INSERT INTO alerts (time, type, ip, username, details) VALUES (?, ?, ?, ?, ?)", alerts)
for row in locked:
    conn.execute("UPDATE users SET is_locked = 1, must_reset = 1 WHERE username = ?", (row["username"],))
conn.commit()
conn.close()

subprocess.Popen([sys.executable, "app.py"], stdout=open("logs/app_output.txt", "w"), stderr=subprocess.STDOUT)

# the restore is only finished when customers can use the app again: wait until it answers
for _ in range(150):
    try:
        urllib.request.urlopen(config.URL + "/login", timeout=1)
        break
    except OSError:
        time.sleep(0.1)
else:
    sys.exit("App did not come back within 15 seconds - check logs/app_output.txt")
print(f"App is answering again. Restore took {time.time() - start:.1f} seconds")
