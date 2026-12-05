# Build Log

PrivacyShield - Data Privacy (26CSCN26H), Coursework Option 3

Team: Mohamed Hazem Emam (Hazem), Marwan Mohamed Nabil (Marwan), Mohamed Ghazaly (Ghazaly), Tarek Waleed (Tarek)

## Design notes

- **SQLite.** The database is SQLite: one file, `nilepay.db`, no server. SQLite has no database users or roles, so least privilege is done on the connection in the app: a read-only file mode plus a `set_authorizer` callback (see README).
- **DEMO_MODE.** On one laptop all traffic comes from `127.0.0.1`, so while `DEMO_MODE = True` the app takes the client IP from `X-Forwarded-For` and the log time from `X-Fake-Time`. It is lab-only. The README explains what it changes and why it must be off in a real deployment.

## Setup

```
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python admin.py reset
python app.py                  # http://127.0.0.1:5050
```

Tools: Python 3.9 (macOS system Python), Flask 3.1, Werkzeug 3.1, requests 2.32, SQLite 3, VS Code, Git/GitHub.

## Key commands

| Command | What it does |
|---|---|
| `python -m unittest -v` | 27 automated tests (login, mitigation, least privilege, transfers, rules R1-R4) |
| `./demo.sh` | Whole demo end to end with PASS/FAIL checks, saves evidence to `evidence/` |
| `PAUSE=1 ./demo.sh` | Same, waits for Enter before each step |
| `./demo.sh privilege` | Least privilege before/after |
| `./demo.sh threshold` | Data for the threshold table (detector off) |
| `python app.py` | Starts NilePay on http://127.0.0.1:5050 |
| `python normal_traffic.py` | Normal customers log in |
| `python attack.py` | Brute force on ahmed (`<ip>` for another IP, `--slow` for 4 tries a minute) |
| `python insider.py` | Staff member exports customers at 2 am (`--day` for 11 am) |
| `python detector.py` | Checks the whole log once (batch mode) |
| `python detector.py --live` | Watches the log in real time |
| `python measure.py` | Fails per IP in 60 s and the threshold table |
| `python privilege_check.py` | Staff vs admin access, read-only connection |
| `python backup.py` | Makes a backup (`--loop` for every 15 min) |
| `python restore.py` | Restores a backup and times it |
| `python admin.py status` | Alerts, blocked IPs, locked accounts |
| `python admin.py block <ip>` / `lock <user>` | Block or lock by hand |
| `python admin.py unblock <ip>` / `new-password <user> <pw>` | Undo a block or lock |

## Log

| Date | Who | What was done |
|---|---|---|
| Week 2 | Ghazaly, Tarek | Project proposal |
| 28-30 Nov 2026 | Hazem | Flask app, database, login and logging |
| 28-30 Nov 2026 | Marwan | Normal traffic script, attack script and wordlist |
| 30 Nov-3 Dec 2026 | Hazem | Detector rules R1-R4, threshold config, auto blocking, `measure.py` |
| 30 Nov-3 Dec 2026 | Marwan | Insider script, backup, restore, app lockout, runbook |
| 4 Dec 2026 | Hazem, Marwan | Tested the full demo end to end |
| 4-5 Dec 2026 | Ghazaly | Testing and review of the demo, code and documentation |
| 28 Nov-5 Dec 2026 | Tarek | Research for the final report |
| 4 Dec 2026 | Marwan | Audit of the code against the brief; macOS fixes (password hashing, port 5050, double-start check) |
| 4 Dec 2026 | Marwan | Mitigation on every request (blocked IP, locked session); least privilege (admin role, read-only connection, export cap, `privilege_check.py`); threshold table in `measure.py`; `admin.py block`/`lock` |
| 4 Dec 2026 | Marwan | `demo.sh` with checks; `restore.py` timing without fixed sleeps; 3 full runs plus privilege and threshold runs saved in `evidence/` |
| 4 Dec 2026 | Marwan | Updated README, RUNBOOK (measured RTO/RPO, communications plan) and this build log |
| 5 Dec 2026 | Marwan | Demo step showing R2 (fails then a success) with automatic block and lock; 27 automated tests (`test_nilepay.py`); runbook cut to one page; contribution statement in the brief's format; fresh evidence runs |

## Problems we hit

- Restoring an old backup also removed the blocked IPs, so the attacker was unblocked again. Fixed by saving the blocked IPs, alerts and locked accounts before the restore and putting them back after.
- In live mode the detector blocks the attacker at R1, so no breach happens. To show R2 and R3 we run the attack with the detector off, then the detector in batch mode. Live mode has to be shown first: once ahmed is locked, a new attacker gets "account locked" before any password is checked, so R1 never fires.
- A slow attack (4 tries a minute) never reaches 5 fails in 60 s, so R1 doesn't fire. `APP_LOCKOUT` uses the same count, so it misses it too.
- After adding the `role` and `must_reset` columns, old databases crashed the login with a 500 error. `python admin.py reset` makes a fresh database.
- **macOS:** `admin.py reset` crashed with `module 'hashlib' has no attribute 'scrypt'`. The system Python has no scrypt, which is Werkzeug's default. We switched to PBKDF2-SHA256. This also makes the brute force slower (about 21 s instead of 5 s).
- **macOS:** port 5000 belongs to AirPlay Receiver, and `localhost:5000` in a browser could reach it instead of our app. We moved to 5050.
- Starting the app twice overwrote `app.pid` with the dead second process, so `restore.py` then stopped the wrong process. The app now refuses to start if the port is in use.
- A blocked IP was only refused at `/login`. A session it already had could still view, export and transfer money (we tested it: 10 EGP moved after the block). Now every request from a blocked IP gets 403, and a locked account's session ends on its next request.
- `restore.py` reported 2.0 s, but that was mostly two fixed `sleep(1)` calls. It now waits for the app to really stop and really answer again: 0.3 s.
- Running the batch detector twice saved every alert twice. It now skips alerts already in the table.
- The new demo step found a restore bug: the incident deleted ahmed's row, so `restore.py` didn't know he was locked, and the old backup brought him back **unlocked**, with the password the attacker knew. `restore.py` now also re-locks every account named in an R2 or R4 alert, because the alerts survive the restore.
