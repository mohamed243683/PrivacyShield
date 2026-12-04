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

PLACES = ["Salary", "Vodafone Cash", "Carrefour", "Uber", "Talabat", "Fawry bill", "ATM withdrawal", "Rent"]


def connect():
    conn = sqlite3.connect(config.DB)
    conn.row_factory = sqlite3.Row
    return conn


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
                               (username, generate_password_hash(password), name, national_id, phone, balance))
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
                     (generate_password_hash("samir_staff1"),))
        conn.commit()
    conn.close()
