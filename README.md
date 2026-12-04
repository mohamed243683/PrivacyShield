# PrivacyShield - Data Breach Detection & Recovery

Data Privacy (26CSCN26H) - Option 3

NilePay is a small fake banking app. We attack one account with a password brute force, detect it from the login log, block the attacker and lock the account, then restore the database from a backup.

Built with Python, Flask and SQLite. All customer data is fake.

## Setup

```
pip install -r requirements.txt
python admin.py reset
python app.py
```

Open http://127.0.0.1:5000. The security page is at http://127.0.0.1:5000/admin/alerts.

## Files

| File | What it does | Built by |
|---|---|---|
| `app.py`, `db.py`, `templates/` | NilePay website, database, 20 fake customers (hashed passwords), login log | Person 1 |
| `normal_traffic.py` | 12 normal customers logging in from different IPs | Person 2 |
| `attack.py`, `wordlist.txt` | Brute force on `ahmed`, then steals his data and moves his money | Person 2 |
| `detector.py`, `config.py` | Rules R1, R2, R3 with the threshold, blocks and locks automatically | Person 3 |
| `backup.py`, `restore.py` | Backup with SHA-256 hash, timed restore | Person 4 |
| `insider.py` | A staff member exports every customer's data at 2am (insider scenario) | Person 2 |
| `measure.py` | Measures the login log (fails per IP in 60s) to justify the threshold | Person 3 |
| `admin.py` | Reset, status, show balance, new password, unblock | Person 4 |
| `RUNBOOK.md` | What the team does when a breach happens | Person 4 |
| `BUILD_LOG.md` | Build log for the report appendix | Everyone |

Replace "Person 1-4" with your names.

## Detection rules

| Rule | When | Severity |
|---|---|---|
| R1 | 5+ failed logins from one IP within 60s | Medium |
| R2 | R1 and then a successful login from the same IP | Critical |
| R3 | R2 and then the account data is viewed or downloaded | Critical |
| R4 | A staff account exports all customers outside work hours (8am-6pm) | Critical |

On R1 the IP is blocked. On R2 and R4 the account is locked, its session is killed and it needs a new password. Every alert is saved in the `alerts` table.

## Demo

Run `python admin.py reset` and `python app.py` first.

1. **Normal day:** `python normal_traffic.py` then `python detector.py`. Result: no alerts.
2. **Backup:** `python backup.py`
3. **Attack:** `python attack.py`. It gets in on try 71 with `ahmed1990`, downloads his data and sends his money to `x_mule`.
4. **Detection:** `python detector.py` shows R1, R2 and R3, blocks the IP and locks the account.
5. **Blocked:** `python attack.py` again. It's blocked on the first try.
6. **Damage:** `python admin.py balance ahmed` shows EGP 0.00 and the transfer to x_mule.
7. **Recovery:** `python restore.py` (press Enter for the latest backup), then `python admin.py balance ahmed` again. The money is back and the attacker is still blocked.
8. **Give the account back:** `python admin.py new-password ahmed NewPass2026`

Extra:
- **Insider:** `python insider.py --day` exports all customers at 11:00 (work hours, no alert). Then `python insider.py` does it at 2am. `python detector.py` raises R4 and locks samir. Run `python insider.py` again and it's refused.
- **Measure the threshold:** `python admin.py reset`, run `python normal_traffic.py` a few times (a minute apart), then `python measure.py`. It shows the most fails any normal IP made in 60s. Run `python attack.py` and `python measure.py` again to compare.
- **Live mode:** run `python detector.py --live` in a second terminal, then `python attack.py 10.0.0.77`. The attacker is blocked after a few tries, in real time.
- **Hardening:** set `APP_LOCKOUT = True` in `config.py`, restart the app, stop the detector, run `python attack.py 10.0.0.88`. The app blocks it by itself.
- **Slow attack:** `python attack.py 10.0.0.99 --slow` tries 4 passwords a minute, so R1 never fires. This is a weakness of the 60s window.

## Our results

- The attack got in after 70 fails in about 6 seconds
- Live mode blocked a new attacker after 5 fails
- Restore took about 2 seconds
