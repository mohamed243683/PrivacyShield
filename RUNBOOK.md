# NilePay Incident Runbook

Use when `detector.py` raises an alert, or customer data is lost or changed.

**RTO** target 30 min (people + systems); measured technical restore **0.3 s** (`restore.py`, hash check to app answering). **RPO** target 15 min (`backup.py --loop`); measured in demo: **0 rows lost** (backup taken just before the incident). Evidence: `evidence/run_*`.

| Role | Person | Job |
|---|---|---|
| Incident lead + technical responder | Mohamed Hazem Emam | Decides; runs `detector.py`, `admin.py`, `restore.py` |
| Communications + recorder | Marwan Mohamed Nabil | All messages; timeline of every action; keeps `logs/` and `evidence/` |

**Alerts:** R1 brute force (Medium) · R2 fails then success = breach (Critical) · R3 breached account's data opened (Critical) · R4 staff night export (Critical).

## 1. Detect (0-15 min)
- `detector.py --live` watches `logs/login.log`; alerts show on `/admin/alerts` (admin login).
- R1: responder checks within 15 min. R2-R4: tell the lead at once; recorder starts the timeline. This starts the 72-hour clock.

## 2. Contain (by 15 min)
- `python admin.py status`: attacker IP blocked, account locked. The detector does this automatically; blocked IPs and locked sessions are refused on their next request.
- If not: `python admin.py block <ip>`, `python admin.py lock <user>`. Detector down: `APP_LOCKOUT = True` and restart the app.
- R4: samir stays locked until management and HR decide. Least privilege already limited his export to 10 customers, national IDs hidden.

## 3. Investigate
- `python detector.py` (batch) lists all alerts. In `logs/login.log`, find the attacker's `login`, `view_account`, `export_statement`, `transfer`, `staff_export` lines.
- Record which customers and fields were exposed and what changed.

## 4. Recover
- Keep the damaged DB: `cp nilepay.db evidence/damaged_$(date +%F_%H-%M).db`.
- `python restore.py`; choose the last backup **before the first alert**. It refuses a backup whose SHA-256 doesn't match, and keeps blocks, locks and alerts.
- Check row counts and `python admin.py balance <user>` against the last good numbers. Re-enter legitimate writes made after the backup from the log.
- Verify the customer's identity, then `python admin.py new-password <user> <password>`.

## 5. Communicate

| Who | When | Sender | Content |
|---|---|---|---|
| Management | R2-R4: call within 1 h; written report same day | Lead + Comms | What happened, customers affected, actions, next steps |
| HR | R4, same day | Lead | Employee, what was exported, account locked |
| Personal Data Protection Center | Within 72 h of discovery (Law 151/2020, Art. 7) | Comms, lead approves | Nature and time of breach, data types, number of customers, likely impact, measures taken, contact |
| Affected customers | Within 3 working days of notifying the Center (Exec. Regulations, Decision 816/2025, Art. 5) | Comms | Which data, account secured, use new password, check transactions, contact |

No attacker names or technical details in external messages. The recorder files a copy of every message with its send time.

## 6. Lessons learned (within 2 weeks)
Per-account fail count over hours (slow attacks evade 5/60 s); MFA; block rather than alert on night exports; off-site backups; encrypt national IDs; `DEMO_MODE` off outside the lab.
