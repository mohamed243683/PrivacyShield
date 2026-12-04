import os
import sys
import time
import shutil
import hashlib
from datetime import datetime
import config


def sha256(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def backup():
    os.makedirs(config.BACKUP_DIR, exist_ok=True)
    path = f"{config.BACKUP_DIR}/nilepay_{datetime.now():%Y-%m-%d_%H-%M-%S}.db"
    shutil.copy(config.DB, path)
    open(path + ".sha256", "w").write(sha256(path))  # to prove later it wasn't changed
    print("Backup saved:", path)

    # keep only the newest 5
    old = sorted(f for f in os.listdir(config.BACKUP_DIR) if f.endswith(".db"))[:-config.KEEP_BACKUPS]
    for name in old:
        os.remove(f"{config.BACKUP_DIR}/{name}")
        os.remove(f"{config.BACKUP_DIR}/{name}.sha256")


if __name__ == "__main__":
    backup()
    while "--loop" in sys.argv:  # python backup.py --loop  -> backup every 15 minutes
        time.sleep(config.BACKUP_EVERY * 60)
        backup()
