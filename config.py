DB = "nilepay.db"
LOG = "logs/login.log"
BACKUP_DIR = "backups"

HOST = "127.0.0.1"
PORT = 5000
URL = "http://127.0.0.1:5000"
SECRET_KEY = "nilepay-lab-key"

# lab only: lets our scripts fake the IP (X-Forwarded-For) and the time (X-Fake-Time).
# a real deployment sets this to False and never trusts the client for either.
DEMO_MODE = True

# detection rule: 5 failed logins from the same IP within 60 seconds
FAIL_LIMIT = 5
WINDOW = 60

# hardening: if True, the app itself refuses an IP after 5 fails (works even if detector.py is off)
APP_LOCKOUT = False

# insider rule: staff exporting customer data outside work hours
WORK_START = 8
WORK_END = 18

BACKUP_EVERY = 15  # minutes
KEEP_BACKUPS = 5
