"""Automated tests for the added features: log retention, login history, erase a customer,
breach notice, the R5 slow-attack rule and the audit trail. Same style as test_nilepay.py: each test uses its
own temporary database and log.

  python -m unittest test_features -v
"""
import json
import os
import shutil
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta

import config
import db

# build the seeded database once (PBKDF2 hashing is slow), then copy it per test
_TEMPLATE = tempfile.TemporaryDirectory()
config.DB = os.path.join(_TEMPLATE.name, "template.db")
db.setup()
TEMPLATE_DB = config.DB

import app as nilepay
import detector
import breach_notice
import retention
import audit


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        config.DB = os.path.join(self.tmp.name, "test.db")
        config.LOG = os.path.join(self.tmp.name, "login.log")
        shutil.copy(TEMPLATE_DB, config.DB)
        # reset the detector's in-memory state between tests
        for d in (detector.recent_fails, detector.total_fails, detector.account_fails):
            d.clear()
        for s in (detector.r1_ips, detector.breached, detector.reported, detector.r5_accounts):
            s.clear()
        detector.found.clear()

    def tearDown(self):
        self.tmp.cleanup()

    def write_log(self, entries):
        with open(config.LOG, "w", encoding="utf-8") as f:
            for e in entries:
                f.write(json.dumps(e) + "\n")

    def alerts(self):
        return [r["type"] for r in db.connect().execute("SELECT type FROM alerts")]


class Retention(Base):
    def test_old_lines_removed_recent_kept(self):
        old = (datetime.now() - timedelta(days=200)).isoformat(timespec="seconds")
        new = datetime.now().isoformat(timespec="seconds")
        self.write_log([{"event": "login", "ip": "1.1.1.1", "username": "ahmed", "result": "fail", "time": old},
                        {"event": "login", "ip": "1.1.1.1", "username": "ahmed", "result": "success", "time": new}])
        removed, kept = retention.prune(days=90)
        self.assertEqual((removed, kept), (1, 1))

    def test_dry_run_changes_nothing(self):
        old = (datetime.now() - timedelta(days=200)).isoformat(timespec="seconds")
        self.write_log([{"event": "login", "ip": "1.1.1.1", "username": "a", "result": "fail", "time": old}])
        retention.prune(days=90, dry_run=True)
        with open(config.LOG) as f:
            self.assertEqual(sum(1 for _ in f), 1)


class Erasure(Base):
    def test_erase_removes_customer_and_transactions(self):
        db.erase_customer("ahmed")
        self.assertIsNone(db.connect().execute("SELECT 1 FROM users WHERE username='ahmed'").fetchone())

    def test_erase_refuses_staff(self):
        with self.assertRaises(ValueError):
            db.erase_customer("samir")

    def test_log_is_pseudonymised(self):
        self.write_log([{"event": "login", "ip": "1.1.1.1", "username": "ahmed", "result": "success",
                         "time": datetime.now().isoformat(timespec="seconds")}])
        changed, pseudo = db.pseudonymise_in_log("ahmed")
        self.assertEqual(changed, 1)
        with open(config.LOG) as f:
            text = f.read()
        self.assertNotIn("ahmed", text)
        self.assertIn(pseudo, text)


class R5SlowAttack(Base):
    def slow_fails(self, n, account="ahmed", step=40):
        base = datetime(2026, 12, 5, 9, 0, 0)
        for i in range(n):
            detector.check({"event": "login", "ip": f"10.55.0.{i % 2}", "username": account,
                            "result": "fail", "time": (base + timedelta(seconds=step * i)).isoformat()})

    def test_r5_fires_without_r1(self):
        self.slow_fails(config.SLOW_LIMIT)       # 20 fails, one every 40s -> never 5 in 60s
        self.assertIn("R5", self.alerts())
        self.assertNotIn("R1", self.alerts())    # the per-minute rule never trips

    def test_below_limit_no_r5(self):
        self.slow_fails(config.SLOW_LIMIT - 1)
        self.assertNotIn("R5", self.alerts())


class BreachNotice(Base):
    def test_notice_has_key_fields(self):
        # one R2 breach alert for ahmed
        detector.save_alert("R2", {"time": datetime.now().isoformat(timespec="seconds"),
                                   "ip": "10.0.0.88", "username": "ahmed"}, "Success after 70 fails")
        text, err = breach_notice.build()
        self.assertIsNone(err)
        self.assertIn("Law 151/2020", text)
        self.assertIn("ahmed", text)
        self.assertIn("72h", text)

    def test_no_alerts_no_notice(self):
        text, err = breach_notice.build()
        self.assertIsNone(text)


class AuditTrail(Base):
    def test_chain_is_valid(self):
        audit.record("block_ip", "detector", "1.1.1.1")
        audit.record("lock_account", "detector", "ahmed")
        ok, bad = audit.verify()
        self.assertTrue(ok)
        self.assertIsNone(bad)

    def test_each_entry_links_to_the_previous(self):
        a = audit.record("alert", "detector", "R1")
        b = audit.record("block_ip", "detector", "2.2.2.2")
        self.assertEqual(b["prev"], a["hash"])

    def test_tampering_is_detected(self):
        audit.record("block_ip", "detector", "1.1.1.1")
        audit.record("lock_account", "detector", "ahmed")
        path = audit._path()
        with open(path) as f:
            lines = f.read().splitlines()
        first = json.loads(lines[0])
        first["detail"] = "9.9.9.9"          # change a past entry
        lines[0] = json.dumps(first)
        with open(path, "w") as f:
            f.write("\n".join(lines) + "\n")
        ok, bad = audit.verify()
        self.assertFalse(ok)
        self.assertEqual(bad, 1)

    def test_deleting_an_entry_is_detected(self):
        audit.record("a", "t")
        audit.record("b", "t")
        audit.record("c", "t")
        path = audit._path()
        with open(path) as f:
            lines = f.read().splitlines()
        del lines[1]                          # remove the middle entry
        with open(path, "w") as f:
            f.write("\n".join(lines) + "\n")
        ok, _ = audit.verify()
        self.assertFalse(ok)


class FixChecks(Base):
    """Checks for the problems found while testing the features."""

    def test_audit_truncated_tail_is_detected(self):
        for name in ("a", "b", "c"):
            audit.record(name, "t")
        path = audit._path()
        with open(path) as f:
            first = f.readline()
        with open(path, "w") as f:
            f.write(first)                    # cut the last two entries off; the chain is still valid
        ok, bad = audit.verify()
        self.assertFalse(ok)
        self.assertEqual(bad, 2)

    def test_pseudonym_cannot_be_reversed_with_a_plain_hash(self):
        import hashlib
        pseudo = db.pseudonym("ahmed")
        self.assertNotIn(hashlib.sha256(b"ahmed").hexdigest()[:8], pseudo)
        self.assertEqual(pseudo, db.pseudonym("ahmed"))   # still stable

    def test_erasure_reaches_alerts_and_transfers(self):
        detector.save_alert("R2", {"time": "2026-12-05T10:00:00", "ip": "1.2.3.4", "username": "ahmed"},
                            "Success after 9 fails - account: ahmed")
        self.write_log([{"event": "transfer", "ip": "1.1.1.1", "username": "mona", "to": "ahmed",
                         "amount": 5, "time": "2026-12-05T10:00:00"}])
        db.erase_customer("ahmed")
        db.pseudonymise_in_log("ahmed")
        self.assertEqual(db.pseudonymise_alerts("ahmed"), 1)
        with open(config.LOG) as f:
            self.assertNotIn("ahmed", f.read())
        row = db.connect().execute("SELECT username, details FROM alerts").fetchone()
        self.assertNotIn("ahmed", row["username"] + row["details"])

    def test_alert_pseudonymising_matches_whole_names_only(self):
        detector.save_alert("R2", {"time": "2026-12-05T10:00:00", "ip": "1.2.3.4", "username": "salma"},
                            "Success after 9 fails - account: salma")
        db.pseudonymise_alerts("ali")         # 'ali' is inside 'salma' but is a different customer
        self.assertEqual(db.connect().execute("SELECT username FROM alerts").fetchone()[0], "salma")

    def test_fast_attack_raises_r1_not_r5(self):
        base = datetime(2026, 12, 5, 9, 0, 0)
        for i in range(70):
            detector.check({"event": "login", "ip": "10.0.0.66", "username": "karim", "result": "fail",
                            "time": (base + timedelta(milliseconds=200 * i)).isoformat()})
        self.assertEqual(self.alerts(), ["R1"])

    def test_block_already_blocked_ip_is_audited_once(self):
        detector.block_ip("5.5.5.5", "test")
        detector.block_ip("5.5.5.5", "test")
        self.assertEqual(sum(1 for e in audit._entries() if e["action"] == "block_ip"), 1)

    def test_rewrite_keeps_lines_appended_meanwhile(self):
        self.write_log([{"event": "login", "username": "a", "time": "2026-12-05T10:00:00"}])

        def transform(line):
            with open(config.LOG, "a") as f:  # the app writes while the rewrite is running
                f.write(json.dumps({"event": "login", "username": "late", "time": "2026-12-05T10:00:01"}) + "\n")
            return line

        db.rewrite_log(transform)
        with open(config.LOG) as f:
            self.assertEqual([json.loads(l)["username"] for l in f], ["a", "late"])

    def test_live_detector_keeps_reading_after_log_rewrite(self):
        now = datetime.now()
        old = (now - timedelta(days=200)).isoformat(timespec="seconds")
        self.write_log([{"event": "login", "ip": "1.1.1.1", "username": "x", "result": "fail", "time": old}] * 50)
        seen = []
        gen = detector.follow(config.LOG)
        t = threading.Thread(target=lambda: [seen.append(e) for e in gen], daemon=True)
        t.start()
        time.sleep(0.3)
        retention.prune(days=90)              # file shrinks under the live reader
        with open(config.LOG, "a") as f:
            f.write(json.dumps({"event": "login", "ip": "2.2.2.2", "username": "y", "result": "fail",
                                "time": now.isoformat(timespec="seconds")}) + "\n")
        for _ in range(30):
            if seen:
                break
            time.sleep(0.1)
        self.assertEqual([e["username"] for e in seen], ["y"])

    def test_retention_keeps_timezone_aware_times(self):
        self.write_log([{"event": "login", "username": "a", "time": "2026-12-05T10:00:00+02:00"}])
        self.assertEqual(retention.prune(days=90), (0, 1))

    def test_notice_deadline_runs_from_detection_not_log_time(self):
        # the insider demo logs a fake 2am time; the alert itself is raised now
        detector.save_alert("R4", {"time": "2026-12-05T02:14:00", "ip": "10.10.0.5", "username": "samir"},
                            "samir exported 10 customer records at 02:14")
        detected = audit._entries()[-1]["time"]
        text, _ = breach_notice.build()
        deadline = (datetime.fromisoformat(detected) + timedelta(hours=72)).isoformat(timespec="seconds")
        self.assertIn(f"72h from detection {detected}): {deadline}", text)
        self.assertIn("Earliest suspicious activity in the log: 2026-12-05T02:14:00", text)


class LoginHistoryPage(Base):
    def test_customer_sees_only_their_own_logins(self):
        self.write_log([{"event": "login", "ip": "9.9.9.9", "username": "mona", "result": "fail",
                         "user_agent": "<script>x</script>", "time": "2026-12-05T10:00:00"},
                        {"event": "login", "ip": "8.8.8.8", "username": "ahmed", "result": "success",
                         "time": "2026-12-05T10:00:01"}])
        client = nilepay.app.test_client()
        client.post("/login", data={"username": "mona", "password": "mona2020"})
        page = client.get("/account/logins").get_data(as_text=True)
        self.assertIn("9.9.9.9", page)
        self.assertNotIn("8.8.8.8", page)         # ahmed's login is not shown to mona
        self.assertNotIn("<script>", page)        # device text is escaped

    def test_needs_login(self):
        r = nilepay.app.test_client().get("/account/logins")
        self.assertEqual(r.status_code, 302)


if __name__ == "__main__":
    unittest.main()
