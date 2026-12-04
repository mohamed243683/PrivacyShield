import os

DB = "nilepay.db"
LOG = "logs/login.log"
BACKUP_DIR = "backups"

HOST = "127.0.0.1"
# not 5000: macOS AirPlay Receiver already listens on 5000
PORT = 5050
URL = f"http://{HOST}:{PORT}"
SECRET_KEY = "nilepay-lab-key"

# lab only: our scripts send a fake IP (X-Forwarded-For) and a fake time (X-Fake-Time). turn this off for a real deployment.
DEMO_MODE = True

# detection rule: 5 failed logins from the same IP within 60 seconds
FAIL_LIMIT = 5
WINDOW = 60

# hardening: if True, the app itself refuses an IP after 5 fails (works even if detector.py is off)
APP_LOCKOUT = False

# least privilege: True = only the admin can open /admin/alerts, staff exports go through a
# read-only database connection that hides national IDs and password hashes, and are capped.
# to show the "before" picture, start the app with:  LEAST_PRIVILEGE=off python app.py
LEAST_PRIVILEGE = os.environ.get("LEAST_PRIVILEGE", "on") != "off"
STAFF_EXPORT_LIMIT = 10  # most customer rows one staff export may return

# insider rule: staff exporting customer data outside work hours
WORK_START = 8
WORK_END = 18

BACKUP_EVERY = 15  # minutes
KEEP_BACKUPS = 5
#pmoro