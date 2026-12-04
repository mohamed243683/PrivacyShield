# Build Log

## Setup

```
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python admin.py reset
python app.py
```

Tools: Python 3, Flask, SQLite, VS Code, Git/GitHub.

## Key commands

| Command | What it does |
|---|---|
| `python app.py` | Starts NilePay on http://127.0.0.1:5000 |
| `python normal_traffic.py` | Normal customers log in |
| `python attack.py` | Brute force attack on ahmed |
| `python detector.py` | Checks the whole log once (batch mode) |
| `python detector.py --live` | Watches the log in real time |
| `python backup.py` | Makes a backup (`--loop` for every 15 min) |
| `python restore.py` | Restores a backup and shows how long it took |
| `python insider.py` | Staff member exports all customers at 2am |
| `python measure.py` | Measures fails per IP in 60s from the log |
| `python admin.py status` | Shows alerts, blocked IPs, locked accounts |

## Log

| Date | Who | What was done |
|---|---|---|
| | Hazem | Flask app, database, login and logging |
| | Marwan | Normal traffic script, attack script and wordlist |
| | Hazem | Detector rules R1-R4, threshold config, auto blocking, `measure.py` |
| | Marwan | Insider script, backup, restore, app lockout, runbook |
| | Hazem, Marwan | Tested the full demo end to end |

## Problems we hit

- Restoring an old backup also removed the blocked IPs, so the attacker was unblocked again. Fixed by saving the blocked IPs, alerts and locked accounts before the restore and putting them back after.
- In live mode the detector blocks the attacker at R1, so no breach happens. To show R2 and R3 in the demo we run the detector in batch mode after the attack, and use live mode to show a second attacker getting stopped.
- A slow attack (4 tries a minute) never reaches 5 fails in 60 seconds, so R1 doesn't fire. The app lockout uses the same 60 second count, so it misses it too. Counting fails per account over a longer time would catch it.
- After adding the `role` and `must_reset` columns, old databases crashed the login with a 500 error. Running `python admin.py reset` makes a fresh database with the new columns.
