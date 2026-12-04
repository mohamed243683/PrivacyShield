import os
import sys
import time
import shutil
import signal
import subprocess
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
locked = conn.execute("SELECT username FROM users WHERE is_locked = 1").fetchall()
conn.close()

# stop the app, put the backup in place, start the app again
if os.path.exists("app.pid"):
    try:
        os.kill(int(open("app.pid").read()), signal.SIGTERM)
        time.sleep(1)
        print("App stopped")
    except ProcessLookupError:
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
time.sleep(1)
print(f"App started again. Restore took {time.time() - start:.1f} seconds")
