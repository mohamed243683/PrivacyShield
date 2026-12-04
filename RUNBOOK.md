# NilePay Incident Runbook

Use this when `detector.py` raises R1-R4, or customer data is lost or changed. Our tools: Flask app, SQLite database `nilepay.db`, `detector.py`, `admin.py`, `backup.py`, `restore.py`.

| Target | Goal | Measured (`demo.sh`, 3 runs, 4 Dec 2026) |
|---|---|---|
| **RTO** (service back) | 30 minutes, including people's time | **0.3 s** for the technical step: `restore.py` checks the hash, stops the app, copies the backup, restarts the app and waits until it answers. The rest of the 30 minutes is detecting, deciding and checking. |
| **RPO** (max data lost) | 15 minutes: `backup.py --loop` backs up every 15 min | In the demo the backup was 6 s before the incident, and 0 rows were lost (users 23, transactions 160, balances equal after restore). |

## Roles

| Role | Person | Job |
|---|---|---|
| Incident lead | Mohamed Hazem Emam | Decides, coordinates, approves the restore and every notification |
| Technical responder | Mohamed Hazem Emam | Runs `detector.py`, `admin.py`, `backup.py`, `restore.py` |
| Communications | Marwan Mohamed Nabil | Management, regulator and customer messages |
| Recorder | Marwan Mohamed Nabil | Timeline of every action with the time; keeps `logs/login.log` and `evidence/` |

## 1. Detect (minute 0)
- `detector.py --live` watches `logs/login.log`. The admin sees alerts at `/admin/alerts`, which needs the `admin` login.
- **R1** (Medium): the responder checks within 15 min. **R2/R3/R4** (Critical): tell the incident lead at once; the recorder starts the timeline. This time starts the 72-hour clock.

## 2. Contain (first 15 minutes)
- `python admin.py status`: check the attacker IP is blocked and the account is locked. The detector does this itself. A blocked IP is refused on every page, and a locked account's session ends on its next request.
- If not, do it by hand: `python admin.py block <ip>` and `python admin.py lock <user>`. If the detector is down, set `APP_LOCKOUT = True` and restart the app so it blocks fast attacks by itself.
- **R4 (insider):** samir stays locked until management and HR have spoken to him. Least privilege already capped his export at 10 customers with national IDs hidden.

## 3. Investigate
- `python detector.py` (batch) lists every alert. In `logs/login.log`, find the attacker's `login`, `view_account`, `export_statement`, `transfer`; for R4, find the `staff_export` line (who, when, how many rows).
- Record what was exposed (name, phone, national ID, balance, transactions), how many customers, and what was changed.

## 4. Recover
- Keep the damaged database as evidence: `cp nilepay.db evidence/damaged_$(date +%F_%H-%M).db` (not `backup.py`, or it becomes the "latest" backup). Then `python restore.py` and choose the last backup **from before the first alert**.
- `restore.py` refuses a backup whose SHA-256 hash doesn't match. It keeps the blocked IPs, alerts and locked accounts.
- Check: row counts and `python admin.py balance <user>` against the last known good numbers (`demo.sh` prints both).
- Anything written between the backup and the incident is lost (RPO): re-enter it from the log.
- Confirm the customer's identity, then `python admin.py new-password <user> <password>`.

## 5. Communicate

| Who | When | Who sends | What |
|---|---|---|---|
| Management | R2-R4: within 1 hour by phone; written report the same day | Incident lead + Communications | What happened, customers affected, what we did, next steps |
| HR | R4 only, same day | Incident lead | Which employee, what was exported, account locked |
| Personal Data Protection Center | **Within 72 hours** of finding the breach (Law 151/2020 Art. 7) | Communications, approved by lead | What happened and when, kind of data, number of customers, likely effect, what we did, our contact |
| Affected customers | **Within 3 working days** of telling the Center (Executive Regulations, Ministerial Decision 816/2025, Art. 5) | Communications | What happened, which of their data, account secured, use the new password, check transactions, how to contact us |

- Our messages don't name the attacker or give technical details that would help another attack.
- The recorder keeps a copy of every message and when it was sent.

## 6. Lessons learned (within 2 weeks)
- A slow attack (4 tries a minute) stays under 5 fails per 60 s. Add a per-account count over a longer time.
- MFA and a stronger password policy (the victim's password was in a 73-word list).
- R4 fires after the export. Consider blocking night exports instead of alerting on them.
- Keep backups on another machine; encrypt national IDs; turn `DEMO_MODE` off outside the lab.
