import os
import shutil
import sqlite3
import tempfile
import importlib
import unittest
import config
import db
import app as nilepay
import detector

# automated tests for the app, the least-privilege controls and the detection rules.
# every test gets its own temporary database and log, so the real nilepay.db is never touched.
# run with:  python -m unittest -v


# hashing 23 passwords is slow on purpose (PBKDF2), so build the test database once and copy it
TEMPLATE_DIR = tempfile.TemporaryDirectory()
config.DB = os.path.join(TEMPLATE_DIR.name, "template.db")
db.setup()
TEMPLATE_DB = config.DB


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        config.DB = os.path.join(self.tmp.name, "test.db")
        config.LOG = os.path.join(self.tmp.name, "login.log")
        config.LEAST_PRIVILEGE = True
        config.APP_LOCKOUT = False
        shutil.copy(TEMPLATE_DB, config.DB)
        nilepay.recent_fails.clear()
        self.client = nilepay.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def login(self, username, password, ip="192.168.1.50", client=None):
        client = client or self.client
        return client.post("/login", data={"username": username, "password": password},
                           headers={"X-Forwarded-For": ip})

    def sql(self, query, args=()):
        conn = db.connect()
        rows = conn.execute(query, args).fetchall()
        conn.commit()
        conn.close()
        return rows


class TestLogin(Base):
    def test_right_password_logs_in(self):
        r = self.login("mona", "mona2020")
        self.assertEqual(r.status_code, 302)
        self.assertTrue(r.location.endswith("/account"))

    def test_wrong_password_refused(self):
        self.assertEqual(self.login("mona", "wrong").status_code, 401)

    def test_unknown_user_refused(self):
        self.assertEqual(self.login("nobody", "x").status_code, 401)

    def test_passwords_are_hashed(self):
        stored = self.sql("SELECT password_hash FROM users WHERE username = 'mona'")[0][0]
        self.assertTrue(stored.startswith("pbkdf2:sha256"))
        self.assertNotIn("mona2020", stored)

    def test_every_login_is_logged(self):
        self.login("mona", "wrong")
        self.login("mona", "mona2020")
        with open(config.LOG) as f:
            log = f.read()
        self.assertIn('"result": "fail"', log)
        self.assertIn('"result": "success"', log)


class TestMitigation(Base):
    def test_blocked_ip_refused_at_login(self):
        self.sql("INSERT INTO blocked_ips VALUES ('6.6.6.6', 'now', 'test')")
        self.assertEqual(self.login("mona", "mona2020", ip="6.6.6.6").status_code, 403)

    def test_blocked_ip_loses_existing_session(self):
        self.login("mona", "mona2020", ip="6.6.6.6")
        headers = {"X-Forwarded-For": "6.6.6.6"}
        self.assertEqual(self.client.get("/account", headers=headers).status_code, 200)
        self.sql("INSERT INTO blocked_ips VALUES ('6.6.6.6', 'now', 'test')")
        self.assertEqual(self.client.get("/account", headers=headers).status_code, 403)
        r = self.client.post("/transfer", data={"to": "x_mule", "amount": "10"}, headers=headers)
        self.assertEqual(r.status_code, 403)
        self.assertEqual(self.sql("SELECT balance FROM users WHERE username = 'x_mule'")[0][0], 0)

    def test_locked_account_refused(self):
        self.sql("UPDATE users SET is_locked = 1 WHERE username = 'mona'")
        self.assertEqual(self.login("mona", "mona2020").status_code, 423)

    def test_locked_account_loses_existing_session(self):
        self.login("mona", "mona2020")
        self.sql("UPDATE users SET is_locked = 1, must_reset = 1 WHERE username = 'mona'")
        r = self.client.get("/account")
        self.assertEqual(r.status_code, 302)
        self.assertTrue(r.location.endswith("/login"))

    def test_app_lockout_after_five_fails(self):
        config.APP_LOCKOUT = True
        codes = [self.login("ahmed", "guess%d" % i, ip="7.7.7.7").status_code for i in range(7)]
        self.assertEqual(codes[:5], [401] * 5)
        self.assertEqual(codes[5:], [429, 429])


class TestLeastPrivilege(Base):
    def test_anonymous_sent_to_login(self):
        r = self.client.get("/admin/alerts")
        self.assertEqual(r.status_code, 302)

    def test_staff_refused_admin_page(self):
        self.login("samir", "samir_staff1")
        self.assertEqual(self.client.get("/admin/alerts").status_code, 403)

    def test_customer_refused_admin_page(self):
        self.login("mona", "mona2020")
        self.assertEqual(self.client.get("/admin/alerts").status_code, 403)

    def test_admin_allowed(self):
        self.login("admin", "admin_secure1")
        self.assertEqual(self.client.get("/admin/alerts").status_code, 200)

    def test_customer_refused_staff_export(self):
        self.login("mona", "mona2020")
        self.assertEqual(self.client.get("/staff/export").status_code, 403)

    def test_staff_export_capped_and_ids_hidden(self):
        self.login("samir", "samir_staff1")
        rows = self.client.get("/staff/export").get_data(as_text=True).splitlines()[1:]
        self.assertEqual(len(rows), config.STAFF_EXPORT_LIMIT)
        self.assertTrue(all(row.split(",")[2] == "hidden" for row in rows))

    def test_without_least_privilege_everything_leaks(self):
        config.LEAST_PRIVILEGE = False
        self.login("samir", "samir_staff1")
        self.assertEqual(self.client.get("/admin/alerts").status_code, 200)
        rows = self.client.get("/staff/export").get_data(as_text=True).splitlines()[1:]
        self.assertEqual(len(rows), 20)
        self.assertNotIn("hidden", rows[0])

    def test_read_only_connection_hides_secret_columns(self):
        conn = db.connect_read_only()
        row = conn.execute("SELECT national_id, password_hash, full_name FROM users WHERE username = 'mona'").fetchone()
        conn.close()
        self.assertIsNone(row["national_id"])
        self.assertIsNone(row["password_hash"])
        self.assertEqual(row["full_name"], "Mona Adel")

    def test_read_only_connection_refuses_writes(self):
        conn = db.connect_read_only()
        for query in ["UPDATE users SET balance = 0", "DELETE FROM transactions",
                      "INSERT INTO blocked_ips VALUES ('1.1.1.1', 'x', 'x')", "DROP TABLE users"]:
            with self.assertRaises(sqlite3.DatabaseError, msg=query):
                conn.execute(query)
        conn.close()


class TestTransfer(Base):
    def balance(self, username):
        return self.sql("SELECT balance FROM users WHERE username = ?", (username,))[0][0]

    def test_transfer_moves_money(self):
        mona, omar = self.balance("mona"), self.balance("omar")
        self.login("mona", "mona2020")
        self.client.post("/transfer", data={"to": "omar", "amount": "100"})
        self.assertAlmostEqual(self.balance("mona"), mona - 100)
        self.assertAlmostEqual(self.balance("omar"), omar + 100)

    def test_bad_amounts_rejected(self):
        mona = self.balance("mona")
        self.login("mona", "mona2020")
        for amount in ["abc", "-50", "0", str(mona + 1)]:
            r = self.client.post("/transfer", data={"to": "omar", "amount": amount})
            self.assertEqual(r.status_code, 302, amount)
        self.assertAlmostEqual(self.balance("mona"), mona)


class TestDetector(Base):
    def setUp(self):
        super().setUp()
        importlib.reload(detector)  # fresh rule state for every test

    def entry(self, ip, username, result, second, event="login", hour=12):
        return {"event": event, "ip": ip, "username": username, "result": result,
                "time": "2026-12-01T%02d:00:%02d" % (hour, second)}

    def alerts(self):
        return [row[0] for row in self.sql("SELECT type FROM alerts ORDER BY id")]

    def test_r1_fires_at_five_fails_and_blocks(self):
        for i in range(4):
            detector.check(self.entry("10.0.0.66", "ahmed", "fail", i))
        self.assertEqual(self.alerts(), [])
        detector.check(self.entry("10.0.0.66", "ahmed", "fail", 4))
        self.assertEqual(self.alerts(), ["R1"])
        self.assertEqual(len(self.sql("SELECT * FROM blocked_ips WHERE ip = '10.0.0.66'")), 1)

    def test_fails_spread_over_more_than_60s_do_not_fire(self):
        for minute in range(6):
            entry = self.entry("10.0.0.99", "ahmed", "fail", 0)
            entry["time"] = "2026-12-01T12:%02d:00" % (minute * 2)  # one fail every 2 minutes
            detector.check(entry)
        self.assertEqual(self.alerts(), [])

    def test_r2_fails_then_success_locks_account(self):
        for i in range(5):
            detector.check(self.entry("10.0.0.88", "ahmed", "fail", i))
        detector.check(self.entry("10.0.0.88", "ahmed", "success", 6))
        self.assertEqual(self.alerts(), ["R1", "R2"])
        self.assertEqual(self.sql("SELECT is_locked FROM users WHERE username = 'ahmed'")[0][0], 1)

    def test_normal_typos_no_alert(self):
        for i, ip in enumerate(["192.168.1.10", "192.168.1.11", "192.168.1.12"]):
            detector.check(self.entry(ip, "user%d" % i, "fail", i))
            detector.check(self.entry(ip, "user%d" % i, "fail", i + 5))
            detector.check(self.entry(ip, "user%d" % i, "success", i + 10))
        self.assertEqual(self.alerts(), [])

    def test_r4_night_export_locks_staff(self):
        night = self.entry("10.10.0.5", "samir", None, 0, event="staff_export", hour=2)
        night["rows"] = 10
        detector.check(night)
        self.assertEqual(self.alerts(), ["R4"])
        self.assertEqual(self.sql("SELECT is_locked FROM users WHERE username = 'samir'")[0][0], 1)

    def test_r4_quiet_during_work_hours(self):
        day = self.entry("10.10.0.5", "samir", None, 0, event="staff_export", hour=11)
        day["rows"] = 10
        detector.check(day)
        self.assertEqual(self.alerts(), [])


if __name__ == "__main__":
    unittest.main()
