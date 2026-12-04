# NilePay Incident Runbook - Brute Force Breach

Use this when `detector.py` raises R1, R2, R3 or R4.

**Targets:** RTO 30 minutes, RPO 15 minutes (`backup.py --loop` runs every 15 min). Our restore with `restore.py` took about 2 seconds, so most of the 30 minutes is for checking and talking to people.

## Roles

| Role | Name | Job |
|---|---|---|
| Incident lead | Hazem | Makes the decisions and coordinates the team |
| Technical responder | Hazem | Runs `detector.py`, `admin.py` and `restore.py` |
| Communications | Marwan | Tells customers, management and the regulator |
| Recorder | Marwan | Writes down every action with the time |

## 1. Detection
- `detector.py --live` watches `logs/login.log`. Alerts also show on `/admin/alerts`.
- R1 (Medium): the technical responder checks it within 15 minutes.
- R2, R3 or R4 (Critical): tell the incident lead straight away. The recorder starts the timeline.
- R4 means a staff account (insider) exported customer data at night. Management and HR are told as well.

## 2. Containment (first 15 minutes)
- Run `python admin.py status` and check the attacker IP is blocked and the account is locked. The detector does this automatically.
- If not, block or lock it manually.
- The attacker's session is deleted when the account is locked.
- If the detector is down or falls behind, set `APP_LOCKOUT = True` in `config.py` and restart the app, so the app blocks fast attacks by itself.
- For R4: the staff account is locked by the detector. Keep it locked until management has spoken to the employee.

## 3. Investigation
- Run `python detector.py` on the log to get all the alerts.
- From `logs/login.log`, find which accounts the IP attacked, when it got in, and every `view_account`, `export_statement` and `transfer` it did.
- Write down what data was exposed (name, phone, national ID, balance, transactions) and what was changed (money moved).
- For R4: find the `staff_export` line in the log to see who exported, at what time and how many customer records.

## 4. Recovery
- Run `python restore.py` and pick the last backup from before the first R1 alert. The script checks the SHA-256 hash first, and blocked IPs and locked accounts stay as they are.
- Check with `python admin.py balance <user>` that the data is correct again.
- Anything done between the backup and the restore is lost (RPO), so re-enter real transactions from that gap using the log.
- Confirm the customer's identity, then `python admin.py new-password <user> <password>` unlocks the account.
- `logs/` is not inside the backup (only `nilepay.db` is), so the login log, our evidence, survives a restore.

## 5. Communication
- **Management:** an internal report on the same day.
- **Regulator:** we must tell the Personal Data Protection Center (the Center) within 72 hours of finding out about the breach. This comes from Egypt's Personal Data Protection Law (Law 151/2020), Article 7, and its Executive Regulations (Ministerial Decision 816/2025), Article 5.
- **Customers:** affected customers must be told within 3 working days after notifying the Center: what happened, that the account was secured, to use their new password and to check their transactions.

## 6. Lessons learned
- Review the threshold (5 fails / 60s). Slow attacks can stay under it.
- Turn on `APP_LOCKOUT` permanently, add MFA and a stronger password policy (the victim's password was in a small wordlist).
- Encrypt the national ID in the database and keep backups on a different server.
