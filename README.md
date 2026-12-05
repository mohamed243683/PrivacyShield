# PrivacyShield - Data Breach Detection & Recovery

Data Privacy (26CSCN26H), British University in Egypt - Coursework Option 3: Data Breach Detection & Recovery Build

Team: Mohamed Hazem Emam, Marwan Mohamed Nabil, Mohamed Ghazaly, Tarek Waleed

NilePay is a small fake bank built for this project. We attack it (password brute force and an insider export), detect both from the login log, block or lock the attacker automatically, limit what staff can see (least privilege), then delete the data and restore it from a backup.

All customer data is synthetic: made-up names, national IDs and phone numbers.

## Design notes

- **Database:** **SQLite**, one file (`nilepay.db`) with no database server. SQLite has no database users or roles, so least privilege is done on the database connection inside the app (see [Least privilege](#least-privilege)).
- **DEMO_MODE:** everything runs on one laptop, so our scripts fake some request data. See [Lab-only shortcuts](#lab-only-shortcuts-demo_mode).

## Setup

Tested on macOS with the Python that ships with it (3.9). Any Python 3.9+ works.

```
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python admin.py reset        # fresh database and empty log
python app.py                # http://127.0.0.1:5050
```

- The app runs on port **5050**, not 5000, because macOS AirPlay Receiver already uses port 5000.
- Passwords are hashed with PBKDF2-SHA256. Werkzeug's default (scrypt) does not exist in the Python that comes with macOS.
- If you have a database from before 4 Dec 2026, run `python admin.py reset` once. Older databases have no `admin` account.

### Accounts (all fake)

| Username | Password | Role |
|---|---|---|
| `ahmed` | `ahmed1990` | customer, the brute force victim |
| `mona`, `karim`, ... | see `CUSTOMERS` in `db.py` | customers |
| `samir` | `samir_staff1` | staff, the insider |
| `admin` | `admin_secure1` | security admin, the only role that can open `/admin/alerts` |

## Running the demo

### Automated tests

```
python -m unittest -v        # 52 tests (27 original + 25 for the added features in FEATURES.md), on a temporary database
```

They cover login and password hashing, blocking and locking (including sessions that already exist), `APP_LOCKOUT`, least privilege (admin vs staff vs customer, export cap, read-only connection), transfers and bad input, and rules R1, R2 and R4.

### End-to-end demo

One command runs the whole thing and checks every step (about 2 minutes):

```
./demo.sh              # full demo, prints PASS/FAIL for each check
PAUSE=1 ./demo.sh      # waits for Enter before each step (live presentation)
./demo.sh privilege    # least privilege before/after
./demo.sh threshold    # data for the threshold table, detector off (about 3 minutes)
```

What `./demo.sh` does:

1. Resets the database and starts the app and the live detector (`detector.py --live`).
2. **Normal day:** 12 customers log in, some with typos. Check: no alerts.
3. **Backup:** `backup.py`, and records the row counts.
4. **Brute force:** `attack.py` against `ahmed`. The live detector raises R1 and blocks the IP after about 6 tries, and the attacker never gets in. A second attempt is refused on the first try.
5. **Breach while the detector is down:** a second attacker (`10.0.0.88`) gets in after 70 fails and moves ahmed's money. The detector, back up, checks the log: R2 (fails then a success) and R3 fire, `10.0.0.88` is blocked and ahmed is locked.
6. **Least privilege:** `privilege_check.py`. Staff is refused on `/admin/alerts` and the admin is allowed. The staff export is capped at 10 rows with national IDs hidden. The read-only connection refuses writes.
7. **Insider:** `insider.py` exports customers at 02:14. The live detector raises R4 and locks samir, and his next try is refused.
8. **Incident:** deletes every transaction and customer account.
9. **Restore:** `restore.py` with the latest backup.
10. **Proof:** users, transactions and total balance match the backup, and ahmed's stolen money is back. The app answers, both attackers are still blocked, ahmed and samir are still locked and the alerts are kept.

Every run saves its output to `evidence/run_<date-time>/`. Each folder has `output.txt`, `detector_live.txt`, `row_counts.csv`, `login.log`, `restore.txt` and `summary.txt`.

The app keeps running after the demo. Stop it with `kill $(cat app.pid)`.

### Doing it by hand

Run `python admin.py reset` and `python app.py` first. Keep `python detector.py --live` open in a second terminal.

| Step | Command |
|---|---|
| Normal traffic | `python normal_traffic.py` |
| Backup | `python backup.py` (`--loop` for every 15 minutes) |
| Brute force | `python attack.py` (`python attack.py 10.0.0.77` for another IP, `--slow` for 4 tries a minute) |
| Insider | `python insider.py` (night, alert) / `python insider.py --day` (work hours, no alert) |
| Least privilege | `python privilege_check.py` |
| Status | `python admin.py status`, or log in as `admin` and open http://127.0.0.1:5050/admin/alerts |
| Restore | `python restore.py`, then press Enter for the latest backup |
| Check data | `python admin.py balance ahmed` |
| Unlock | `python admin.py new-password ahmed NewPass2026`, `python admin.py unblock 10.0.0.66` |

**Showing the full breach (R2 and R3) by hand:** with the live detector running, the attacker is stopped at R1 and never gets in. To show a successful breach:

1. Stop the detector.
2. Run `python attack.py`. It gets in on try 71 and moves ahmed's money to `x_mule`.
3. Run `python detector.py` in batch mode. It raises R1, R2 and R3, blocks the IP and locks ahmed.

After that ahmed is locked, so any new attack on him gets "account locked" before a password is checked, and R1 will not fire. Show live detection **before** this, or run `python admin.py new-password ahmed ahmed1990` first.

**Careful in the browser:** your browser is `127.0.0.1`. Five wrong passwords in a minute blocks your own browser. Undo it with `python admin.py unblock 127.0.0.1`.

## Detection rules and mitigation

| Rule | When | Severity | Automatic action |
|---|---|---|---|
| R1 | 5+ failed logins from one IP within 60 s | Medium | IP blocked |
| R2 | R1, then a successful login from the same IP | Critical | Account locked, sessions deleted, new password required |
| R3 | R2, then the account data is viewed or downloaded | Critical | Alert (account already locked by R2) |
| R4 | A staff account exports customers outside 08:00-18:00 | Critical | Staff account locked, sessions deleted |

- A blocked IP is refused (403) on **every** page, so a session it already has stops working on its next request.
- A locked account's session is ended on its next request.
- Every alert is saved in the `alerts` table and shown on `/admin/alerts`.
- `APP_LOCKOUT = True` in `config.py` makes the app refuse an IP after 5 fails by itself, even if the detector is not running.

### Why 5 fails in 60 seconds

`./demo.sh threshold` sends 3 rounds of normal traffic, a fast attack and a slow attack (4 tries a minute) with the detector off. `measure.py` then counts the most fails each IP made in any 60 s window. Result from `evidence/threshold_2026-12-05_02-57-12/measure.txt`:

| Threshold (fails in 60 s) | False positives (normal IPs) | Missed attacks |
|---|---|---|
| 2 | 6 | 0 |
| 3 | 0 | 0 |
| 4 | 0 | 0 |
| **5 (our rule)** | **0** | **1 (slow attack)** |
| 6-10 | 0 | 1 (slow attack) |

- The worst normal IP made 2 fails in 60 s in this run. Earlier test runs reached 3, because the typos are random.
- We keep 5 for a margin above normal users.
- A slow attack can stay under any per-minute limit, so lowering the number does not really fix it. Counting fails per account over a longer time would.

## Least privilege

SQLite has no users or roles, so we enforce it in the app and on the database connection (`LEAST_PRIVILEGE` in `config.py`, on by default):

- `/admin/alerts` is for the `admin` role only. Staff and customers get 403.
- The staff export and the admin page use `db.connect_read_only()`:
  - the database file is opened read-only (`mode=ro`), and
  - a `set_authorizer` callback refuses anything that isn't a read, and returns `national_id` and `password_hash` as empty.
- A staff export returns at most 10 customers (`STAFF_EXPORT_LIMIT`).

Before/after, from `./demo.sh privilege` (`evidence/privilege_2026-12-05_02-56-55/`):

| | `LEAST_PRIVILEGE=off` | on |
|---|---|---|
| staff → `/admin/alerts` | 200 allowed | 403 refused |
| admin → `/admin/alerts` | 200 | 200 |
| staff export | 20 customers, full national IDs | 10 customers, IDs hidden |
| UPDATE / DELETE through the read-only connection | - | refused: not authorized |

This does not stop the insider. R4 fires after the export has happened. It limits how much a single export can leak.

## Backup and restore

- `backup.py` copies `nilepay.db` to `backups/` with a SHA-256 hash file and keeps the newest 5.
- `restore.py`:
  1. checks the hash,
  2. saves the current blocked IPs, alerts and locked accounts,
  3. stops the app and copies the backup in place,
  4. puts the security data back, so an old backup does not unblock the attacker,
  5. restarts the app and stops the clock only when the app answers again.
- `logs/` is not in the backup, so the login log (our evidence) survives a restore.

## Lab-only shortcuts (DEMO_MODE)

Everything runs on one laptop, so while `DEMO_MODE = True` in `config.py` the app trusts two request headers that our scripts send:

- `X-Forwarded-For` gives each simulated customer or attacker its own IP ([app.py](app.py) `before`).
- `X-Fake-Time` sets the time written in the log. `insider.py` uses it to pretend it is 2 am. It only changes the log line: transactions use the real time, and so does `APP_LOCKOUT`.

Nothing else depends on DEMO_MODE.

**With it off,** every script shows up as `127.0.0.1`. In our test, normal traffic alone then set off R1-R3, blocked `127.0.0.1` (the whole laptop) and locked an innocent customer. So the demo needs DEMO_MODE on.

**The risk of leaving it on:** any client can fake its IP (to dodge R1, or to get someone else blocked) and fake its log time (to spread fails outside the 60 s window). In a real deployment it must be off, and the IP and time must come from our own server.

## Results (measured on a MacBook, 5 Dec 2026)

| What | Result |
|---|---|
| Automated tests | 52/52 passed (`python -m unittest -v`) |
| End-to-end demo | 2 runs, 24/24 checks passed each time (`evidence/run_*`) |
| Brute force, detector off | Gets in on try 71, after 70 fails, in about 21 s. The detector then raises R2 and R3, blocks the IP and locks ahmed |
| Brute force, live detector | R1 after 5 fails, blocked on attempt 7, never gets in |
| Normal traffic | No alerts (worst normal IP: 2-3 fails in 60 s) |
| Insider | Daytime export: no alert. Night export: R4, samir locked, next try refused |
| Least privilege | Staff 403 on admin page. Export 20 → 10 rows, national IDs hidden |
| Restore | 0.3 s (hash check, stop app, copy, restart, app answers). Users 23, transactions 160, total balance EGP 2,016,156.64 before and after; ahmed's EGP 31,201.03 back |

## Files

| File | What it does | Built by |
|---|---|---|
| `app.py`, `db.py`, `templates/` | NilePay website, database, fake customers, login log, least-privilege checks | Hazem (least privilege and mitigation changes: Marwan, see build log) |
| `config.py` | Thresholds, DEMO_MODE, LEAST_PRIVILEGE, port | Hazem, Marwan |
| `normal_traffic.py` | 12 normal customers logging in from different IPs | Marwan |
| `attack.py`, `wordlist.txt` | Brute force on `ahmed`, then steals his data and moves his money | Marwan |
| `insider.py` | A staff member exports customer data at 2 am | Marwan |
| `detector.py` | Rules R1-R4, blocks and locks automatically, batch or `--live` | Hazem |
| `measure.py` | Fails per IP in 60 s and the threshold table | Hazem (table: Marwan) |
| `privilege_check.py` | Shows least privilege working (staff vs admin, read-only connection) | Marwan |
| `backup.py`, `restore.py` | Backup with SHA-256 hash, timed restore | Marwan |
| `admin.py` | Reset, status, balance, new password, unblock | Hazem, Marwan |
| `demo.sh` | End-to-end demo with checks, saves evidence | Marwan |
| `test_nilepay.py` | 27 automated tests | Marwan |
| `evidence/` | Output of our demo runs for the report appendix | - |
| `RUNBOOK.md` | What the team does when a breach happens | Marwan |
| `BUILD_LOG.md`, `CONTRIBUTION.md` | Build log and contribution statement | Hazem, Marwan |
