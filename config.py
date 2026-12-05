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

# --- added features ---

# log retention (storage limitation): the login log is personal data, so we don't keep it
# forever. retention.py removes log lines older than this many days. Detection only needs the
# last WINDOW seconds, so retention never weakens it. Set small (e.g. 0.001) to demo the cutoff.
LOG_RETENTION_DAYS = 90

# R5 slow / low-and-slow brute force: a per-account fail count over a long window, to catch an
# attacker who stays under the 5-in-60s rule (R1). SLOW_LIMIT fails against one account within
# SLOW_WINDOW seconds raises R5, however slowly they are spread out.
SLOW_LIMIT = 20
SLOW_WINDOW = 2 * 60 * 60  # 2 hours

# breach notice: who signs/sends the regulator notification (used by breach_notice.py)
BREACH_CONTACT = "privacy@nilepay.example - NilePay Data Protection Officer"
