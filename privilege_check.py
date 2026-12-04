import sqlite3
from datetime import datetime
import requests
import config
import db

# shows the least-privilege hardening working (or not, when LEAST_PRIVILEGE = False).
# the app must be running. python privilege_check.py
#
# 1. staff (samir) and admin both try to open the security page /admin/alerts
# 2. staff exports customers: how many rows, and are national IDs visible?
# 3. the read-only database connection tries to change data


def login(username, password, ip):
    s = requests.Session()
    s.headers["X-Forwarded-For"] = ip
    s.headers["X-Fake-Time"] = datetime.now().strftime("%Y-%m-%d") + "T11:00:00"  # work hours, so R4 stays quiet
    s.post(config.URL + "/login", data={"username": username, "password": password})
    return s


print(f"LEAST_PRIVILEGE = {config.LEAST_PRIVILEGE} in config.py (the app must have been started with the same value)")
staff = login("samir", "samir_staff1", "10.10.0.5")
admin = login("admin", "admin_secure1", "10.10.0.2")

print("\n1. Security page /admin/alerts")
for name, s in [("staff samir", staff), ("admin", admin)]:
    r = s.get(config.URL + "/admin/alerts", allow_redirects=False)
    print(f"   {name:<12} -> {r.status_code} {'allowed' if r.status_code == 200 else 'refused'}")

print("\n2. Staff export of customer data")
r = staff.get(config.URL + "/staff/export")
if r.status_code == 200:
    rows = r.text.splitlines()[1:]
    print(f"   rows returned: {len(rows)}")
    print(f"   first row:     {rows[0] if rows else '-'}")
else:
    print(f"   refused ({r.status_code}) - is samir locked? python admin.py new-password samir samir_staff1")

print("\n3. Read-only database connection (the app only uses it for the staff export and admin page when LEAST_PRIVILEGE = True)")
conn = db.connect_read_only()
row = conn.execute("SELECT username, national_id, password_hash FROM users WHERE username = 'ahmed'").fetchone()
print(f"   SELECT ahmed  -> national_id={row['national_id']}, password_hash={row['password_hash']}")
try:
    conn.execute("UPDATE users SET balance = 0 WHERE username = 'ahmed'")
    print("   UPDATE balance -> allowed (!)")
except sqlite3.DatabaseError as e:
    print(f"   UPDATE balance -> refused: {e}")
try:
    conn.execute("DELETE FROM transactions")
    print("   DELETE transactions -> allowed (!)")
except sqlite3.DatabaseError as e:
    print(f"   DELETE transactions -> refused: {e}")
conn.close()
