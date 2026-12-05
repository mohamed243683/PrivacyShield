"""Breach notice generator.

Egypt's Personal Data Protection Law (Law 151/2020) requires the controller to notify the
Personal Data Protection Center within 72 hours of becoming aware of a breach. This script
turns the alerts the detector saved into a draft notification, so the communications lead is
not writing from a blank page during an incident. It fills the fields the regulator expects
from what actually happened, and writes a dated file to incidents/.

  python breach_notice.py                 # build a notice from the current alerts
  python breach_notice.py --print         # also print it to the screen
"""
import argparse
import os
from datetime import datetime, timedelta

import audit
import config
import db

SEVERITY = {"R1": "Medium", "R2": "Critical", "R3": "Critical", "R4": "Critical", "R5": "High"}
DATA_TYPES = {
    "R2": "account credentials and full customer profile (name, national ID, phone, balance)",
    "R3": "customer account data viewed or downloaded (name, national ID, phone, transactions)",
    "R4": "bulk customer records exported by a staff account",
    "R5": "attempted access to customer credentials (login attempts)",
    "R1": "login attempts only (no confirmed data access)",
}


def build():
    conn = db.connect()
    alerts = conn.execute("SELECT * FROM alerts ORDER BY id").fetchall()
    blocked = [r["ip"] for r in conn.execute("SELECT ip FROM blocked_ips")]
    locked = [r["username"] for r in conn.execute("SELECT username FROM users WHERE is_locked = 1")]
    conn.close()

    if not alerts:
        return None, "No alerts in the database - nothing to report. Run the detector first."

    rules = [a["type"] for a in alerts]
    worst = "Critical" if any(SEVERITY.get(r) == "Critical" for r in rules) else \
            "High" if "R5" in rules else "Medium"
    # affected customers = accounts named in confirmed-access alerts (R2/R3) + any R4 export count
    affected = {a["username"] for a in alerts if a["type"] in ("R2", "R3") and a["username"]}
    exported = sum(_rows_from_details(a["details"]) for a in alerts if a["type"] == "R4")
    # two different times: when the activity happened (the log time, which the insider demo fakes
    # as 2am) and when we became aware of it (the detector raised the alert). The 72 hours run
    # from awareness, so the deadline uses the audit trail's alert time when there is one.
    first_seen = min(a["time"] for a in alerts)
    alert_times = [e["time"] for e in audit._entries() if e.get("action") == "alert"]
    detected = min(alert_times) if alert_times else first_seen
    deadline = (datetime.fromisoformat(detected) + timedelta(hours=72)).isoformat(timespec="seconds")

    data_types = sorted({DATA_TYPES.get(r, "") for r in rules} - {""})

    lines = [
        "PERSONAL DATA BREACH NOTIFICATION",
        "To: Personal Data Protection Center (Egypt) - under Law 151/2020, Article 7",
        f"From: {config.BREACH_CONTACT}",
        f"Prepared: {datetime.now().isoformat(timespec='seconds')}",
        f"Notify by (72h from detection {detected}): {deadline}",
        "",
        f"1. Nature of the breach: automated detection raised {len(alerts)} alert(s) "
        f"[{', '.join(sorted(set(rules)))}]. Overall severity: {worst}.",
        f"2. Time detected: {detected}. Earliest suspicious activity in the log: {first_seen}.",
        "3. Categories of data affected:",
    ] + [f"     - {d}" for d in data_types] + [
        f"4. Customers affected: {len(affected)} account(s) with confirmed access"
        + (f" ({', '.join(sorted(affected))})" if affected else "")
        + (f"; up to {exported} record(s) in a staff export" if exported else "") + ".",
        "5. Likely consequences: possible exposure of customer identity and financial data; "
        "risk of fraud or unauthorised transfers on affected accounts.",
        "6. Measures taken:",
        f"     - Attacker IP(s) blocked: {', '.join(blocked) if blocked else 'none'}.",
        f"     - Account(s) locked and forced to reset: {', '.join(locked) if locked else 'none'}.",
        "     - Least-privilege limits on staff exports: "
        + ("on (read-only connection, national IDs hidden, row cap)." if config.LEAST_PRIVILEGE else "OFF."),
        "     - [CONFIRM BEFORE SENDING] Affected data restored from a verified backup (restore.py).",
        "7. Affected customers will be informed within 3 working days of this notice, advised to "
        "reset their password and review recent transactions.",
        f"8. Contact point: {config.BREACH_CONTACT}.",
        "",
        "(Draft generated from detection alerts. The incident lead must review and approve before sending.)",
    ]
    return "\n".join(lines), None


def _rows_from_details(details):
    import re
    m = re.search(r"exported (\d+)", details or "")
    return int(m.group(1)) if m else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--print", dest="show", action="store_true")
    args = ap.parse_args()
    notice, err = build()
    if err:
        print(err)
        return
    os.makedirs("incidents", exist_ok=True)
    path = os.path.join("incidents", datetime.now().strftime("breach_notice_%Y-%m-%d_%H-%M-%S.txt"))
    with open(path, "w", encoding="utf-8") as f:
        f.write(notice + "\n")
    print(f"Breach notice written to {path}")
    if args.show:
        print("\n" + notice)


if __name__ == "__main__":
    main()
