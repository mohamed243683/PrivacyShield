import os
import sys
from werkzeug.security import generate_password_hash
import config
import db

# python admin.py reset                       new database + empty log (before a demo)
# python admin.py status                      alerts, blocked IPs, locked accounts
# python admin.py balance ahmed               show a customer's balance and transactions
# python admin.py new-password ahmed Pass123  set new password and unlock the account
# python admin.py unblock 10.0.0.66

cmd = sys.argv[1]
conn = db.connect() if cmd != "reset" else None

if cmd == "reset":
    for f in [config.DB, config.LOG, "app.pid"]:
        if os.path.exists(f):
            os.remove(f)
    db.setup()
    os.makedirs("logs", exist_ok=True)
    open(config.LOG, "w").close()
    print("Fresh database with 20 customers, log cleared")

elif cmd == "status":
    print("Alerts:")
    for a in conn.execute("SELECT * FROM alerts"):
        print(f"  {a['type']}  {a['ip']}  {a['details']}")
    print("Blocked IPs:", [r["ip"] for r in conn.execute("SELECT ip FROM blocked_ips")])
    print("Locked accounts:", [r["username"] for r in conn.execute("SELECT username FROM users WHERE is_locked = 1")])

elif cmd == "balance":
    user = conn.execute("SELECT * FROM users WHERE username = ?", (sys.argv[2],)).fetchone()
    print(f"{user['full_name']}: EGP {user['balance']:,.2f}")
    for t in conn.execute("SELECT * FROM transactions WHERE user_id = ? ORDER BY date DESC", (user["id"],)):
        print(f"  {t['date']}  {t['description']:<20} {t['amount']:>10,.2f}")

elif cmd == "new-password":
    conn.execute("UPDATE users SET password_hash = ?, is_locked = 0, must_reset = 0 WHERE username = ?",
                 (generate_password_hash(sys.argv[3]), sys.argv[2]))
    conn.commit()
    print("Password changed and account unlocked")

elif cmd == "unblock":
    conn.execute("DELETE FROM blocked_ips WHERE ip = ?", (sys.argv[2],))
    conn.commit()
    print("Unblocked", sys.argv[2])
