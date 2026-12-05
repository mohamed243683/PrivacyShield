import hashlib
import hmac
import json
import os
import re
import sqlite3
import random
from werkzeug.security import generate_password_hash
import config

# fake customers (plain passwords are only here so normal_traffic.py can log in)
CUSTOMERS = [
    ("ahmed", "Ahmed Hassan", "ahmed1990"),
    ("mona", "Mona Adel", "mona2020"),
    ("youssef", "Youssef Ibrahim", "youssef12"),
    ("nour", "Nour El-Sayed", "nour1234"),
    ("karim", "Karim Mostafa", "karim_99"),
    ("salma", "Salma Fathy", "salma555"),
    ("omar", "Omar Khaled", "omar2023"),
    ("hana", "Hana Mahmoud", "hana2026"),
    ("tarek", "Tarek Samir", "tarek404"),
    ("laila", "Laila Ashraf", "laila777"),
    ("mostafa", "Mostafa Gamal", "mostafa1"),
    ("dina", "Dina Hosny", "dina_maadi"),
    ("amr", "Amr Nabil", "amr2468"),
    ("farida", "Farida Wael", "farida88"),
    ("hassan", "Hassan Ragab", "hassan321"),
    ("yasmine", "Yasmine Tawfik", "yasmine9"),
    ("ali", "Ali Sherif", "ali_1122"),
    ("rana", "Rana Magdy", "rana2024"),
    ("sherif", "Sherif Lotfy", "sherif_l"),
    ("mariam", "Mariam Osama", "mariam06"),
]

# pbkdf2 instead of Werkzeug's default scrypt: the Python that ships with macOS
# (LibreSSL) has no hashlib.scrypt, so the default crashes there.
def hash_password(password):
    return generate_password_hash(password, method="pbkdf2:sha256")


PLACES = ["Salary", "Vodafone Cash", "Carrefour", "Uber", "Talabat", "Fawry bill", "ATM withdrawal", "Rent"]


def connect():
    conn = sqlite3.connect(config.DB)
    conn.row_factory = sqlite3.Row
    return conn


# least privilege: columns a read-only connection is never allowed to see (they come back as NULL)
HIDDEN_COLUMNS = {("users", "password_hash"), ("users", "national_id")}


def read_only_rule(action, table, column, dbname, source):
    if action == sqlite3.SQLITE_READ:
        return sqlite3.SQLITE_IGNORE if (table, column) in HIDDEN_COLUMNS else sqlite3.SQLITE_OK
    if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION):
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY  # INSERT, UPDATE, DELETE, DROP, ATTACH, PRAGMA ... all refused


def connect_read_only():
    # SQLite has no users or roles, so we do least privilege on the connection instead:
    # 1) the file is opened read-only, 2) an authorizer refuses anything that isn't a read
    # and hides the sensitive columns.
    conn = sqlite3.connect(f"file:{config.DB}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    conn.set_authorizer(read_only_rule)
    return conn


def erase_customer(username):
    """Right to erasure (PDPL Law 151/2020; GDPR Art. 17): delete a customer's personal data -
    their account row, transactions and sessions. Refuses staff/admin accounts. Returns the
    number of transactions removed. The caller also pseudonymises the login log (below), so the
    security record survives without the person's identifier."""
    conn = connect()
    row = conn.execute("SELECT id, role FROM users WHERE username = ?", (username,)).fetchone()
    if row is None:
        conn.close()
        raise ValueError(f"No such user: {username}")
    if row["role"] != "customer":
        conn.close()
        raise ValueError(f"Refusing to erase non-customer account '{username}' (role: {row['role']}).")
    tx_count = conn.execute("SELECT COUNT(*) FROM transactions WHERE user_id = ?", (row["id"],)).fetchone()[0]
    conn.execute("DELETE FROM transactions WHERE user_id = ?", (row["id"],))
    conn.execute("DELETE FROM sessions WHERE username = ?", (username,))
    conn.execute("DELETE FROM users WHERE id = ?", (row["id"],))
    conn.commit()
    conn.close()
    return tx_count


def pseudonym(username):
    """Stable pseudonym for an erased customer. Keyed (HMAC with the app's secret key), because a
    plain hash of a username can be undone by hashing every known username and comparing."""
    digest = hmac.new(config.SECRET_KEY.encode(), username.encode(), hashlib.sha256).hexdigest()
    return "erased-" + digest[:12]


def rewrite_log(transform):
    """Rewrite the login log line by line. transform(line) returns the new line, or None to drop
    it. The app may append while we work, so anything written after we read the file is copied
    over unchanged instead of being lost. Returns False if there is no log."""
    if not os.path.exists(config.LOG):
        return False
    with open(config.LOG, "rb") as f:
        data = f.read()
    out = []
    for raw in data.decode("utf-8").splitlines():
        if raw.strip():
            line = transform(raw)
            if line is not None:
                out.append(line)
    text = "\n".join(out) + ("\n" if out else "")
    with open(config.LOG, "r+b") as f:
        f.seek(len(data))
        late = f.read()           # lines the app appended since we read the file
        f.seek(0)
        f.write(text.encode("utf-8") + late)
        f.truncate()
    return True


def pseudonymise_in_log(username):
    """Replace a username in the login log with a stable pseudonym, so an erased customer is no
    longer identifiable there while the lines still count toward security stats. Covers both the
    'username' field and the 'to' field of transfers made to them. Returns (lines_changed, pseudonym)."""
    pseudo = pseudonym(username)
    changed = 0

    def swap(line):
        nonlocal changed
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            return line
        hit = False
        for key in ("username", "to"):
            if entry.get(key) == username:
                entry[key] = pseudo
                hit = True
        if not hit:
            return line
        changed += 1
        return json.dumps(entry)

    if not rewrite_log(swap):
        return 0, None
    return changed, pseudo


def pseudonymise_alerts(username):
    """Alerts name the targeted account (column and details text), so an erased customer is
    pseudonymised there too. The alert itself stays: it is part of the security record.
    Returns the number of alerts changed."""
    pseudo = pseudonym(username)
    word = re.compile(rf"\b{re.escape(username)}\b")
    conn = connect()
    changed = 0
    for a in conn.execute("SELECT id, username, details FROM alerts").fetchall():
        new_user = pseudo if a["username"] == username else a["username"]
        new_details = word.sub(pseudo, a["details"] or "")
        if new_user != a["username"] or new_details != (a["details"] or ""):
            conn.execute("UPDATE alerts SET username = ?, details = ? WHERE id = ?", (new_user, new_details, a["id"]))
            changed += 1
    conn.commit()
    conn.close()
    return changed


def setup():
    conn = connect()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT,
        full_name TEXT, national_id TEXT, phone TEXT, balance REAL,
        is_locked INTEGER DEFAULT 0, must_reset INTEGER DEFAULT 0, role TEXT DEFAULT 'customer');
    CREATE TABLE IF NOT EXISTS transactions (id INTEGER PRIMARY KEY, user_id INTEGER, amount REAL,
        date TEXT, description TEXT);
    CREATE TABLE IF NOT EXISTS blocked_ips (ip TEXT PRIMARY KEY, blocked_at TEXT, reason TEXT);
    CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, time TEXT, type TEXT, ip TEXT,
        username TEXT, details TEXT);
    CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, username TEXT, ip TEXT);
    """)

    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        random.seed(1)
        # x_mule is the attacker's account where the stolen money goes
        for username, name, password in CUSTOMERS + [("x_mule", "Mule Account", "mule")]:
            balance = 0 if username == "x_mule" else round(random.uniform(5000, 200000), 2)
            national_id = "2" + str(random.randint(10**12, 10**13 - 1))
            phone = "010" + str(random.randint(10**7, 10**8 - 1))
            cur = conn.execute("INSERT INTO users (username, password_hash, full_name, national_id, phone, balance)"
                               " VALUES (?, ?, ?, ?, ?, ?)",
                               (username, hash_password(password), name, national_id, phone, balance))
            for i in range(random.randint(5, 10)):
                place = random.choice(PLACES)
                amount = round(random.uniform(100, 4000), 2)
                if place != "Salary":
                    amount = -amount
                conn.execute("INSERT INTO transactions (user_id, amount, date, description) VALUES (?, ?, ?, ?)",
                             (cur.lastrowid, amount, f"2026-11-{random.randint(1, 28):02d}", place))
        # one bank employee, used for the insider scenario
        conn.execute("INSERT INTO users (username, password_hash, full_name, national_id, phone, balance, role)"
                     " VALUES ('samir', ?, 'Samir Adel (staff)', '29001011234567', '01011112222', 0, 'staff')",
                     (hash_password("samir_staff1"),))
        # the security admin, the only account allowed to open /admin/alerts
        conn.execute("INSERT INTO users (username, password_hash, full_name, national_id, phone, balance, role)"
                     " VALUES ('admin', ?, 'Security Admin', '28501011234567', '01033334444', 0, 'admin')",
                     (hash_password("admin_secure1"),))
        conn.commit()
    conn.close()
