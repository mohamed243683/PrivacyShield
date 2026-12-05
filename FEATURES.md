# Added features (phase 2)

Six features added to PrivacyShield, agreed between both teams. Each maps to a data-privacy
principle from the module. The 27 original tests plus 27 new ones in `test_features.py`
(`python -m unittest`). New config values are in `config.py` under "added features".

## 1. Log retention — `retention.py`
**Principle: storage limitation / data minimisation (PDPL Law 151/2020; GDPR Art. 5(1)(e)).**
The login log is personal data (usernames, IPs, times), so we don't keep it forever.
`retention.py` removes log lines older than `LOG_RETENTION_DAYS` (default 90). Detection only
looks back 60 s, so retention never weakens it.
```
python retention.py --dry-run        # report what would be removed
python retention.py                  # apply the 90-day policy
python retention.py --days 30        # override
python retention.py --loop           # apply daily
```

## 2. Login history — `/account/logins`
**Principle: transparency / the data subject's right of access.**
A logged-in customer can see their own recent sign-ins (time, IP, result, device) and spot a
login they don't recognise. Added route `login_history` in `app.py` and template `logins.html`,
linked from the account page. Read-only; shows only the current user's lines from the log.

## 3. Erase a customer — `python admin.py erase <username>`
**Principle: right to erasure / right to be forgotten (PDPL; GDPR Art. 17).**
Deletes the customer's account row, transactions and sessions (`db.erase_customer`), then
pseudonymises their username in the login log (`username` and transfer `to` fields,
`db.pseudonymise_in_log`) and in saved alerts (`db.pseudonymise_alerts`), so the security record
survives without the person's identifier. The pseudonym is keyed (HMAC with the app's secret key),
so it cannot be reversed by hashing the list of known usernames. Refuses staff and admin accounts.
Backups in `backups/` still hold the customer until they rotate out (newest `KEEP_BACKUPS` kept);
the command prints this.
```
python admin.py erase ahmed
```

## 4. Breach notice — `breach_notice.py`
**Principle: breach notification duty (Law 151/2020, Art. 7 — within 72 hours).**
Turns the detector's saved alerts into a draft notification for the Personal Data Protection
Center: nature and time of the breach, data categories, customers affected, measures taken
(blocks, locks, restore), the 72-hour deadline, and a contact. Written to `incidents/`.
```
python detector.py            # raise alerts first
python breach_notice.py --print
```

## 5. R5 slow-attack rule — `detector.py`
**Principle: closing a detection gap the team documented.** R1 counts failures per IP in 60 s,
so a slow attacker (a few tries a minute, optionally across IPs) stays under it. R5 counts
failures per **account** over a long window (`SLOW_LIMIT` fails within `SLOW_WINDOW`, default
20 in 2 hours) and blocks the IPs involved. Fails from an IP that R1 already caught are not
counted, so a fast brute force raises R1 only, as before. It catches the low-and-slow brute force that R1 and
`APP_LOCKOUT` miss.

| Rule | Counts | Catches |
|---|---|---|
| R1 | fails per IP in 60 s | fast brute force |
| R5 | fails per account over hours | slow brute force |

## 6. Tamper-evident audit trail — `audit.py`
**Principle: integrity and accountability of the security record.**
The detector and admin actions (alerts, IP blocks, account locks, customer erasure) are written
to a hash-chained audit log (`logs/audit.log`): each entry's SHA-256 hash covers the previous
entry's hash, so altering, reordering or deleting any past entry breaks the chain. Cutting
entries off the end leaves a valid chain, so the newest entry's number and hash are also kept in
`logs/audit.head`, and `audit.py verify` compares the two. `audit.py verify` detects all four. This gives an investigator — and the breach notice — a record they
can trust.
```
python audit.py show       # list the audit entries
python audit.py verify     # confirm the chain is intact (exit 1 if tampered)
```
Note (defensible design point for the viva): audit entries are kept append-only even when a
customer is erased, because an accountability/security log is a recognised exception to erasure;
we store only the minimal action detail (rule, IP, account name), not full personal data. The
erasure entry itself records only the pseudonym, never the name.

## Fixes made after testing
- **Audit trail:** truncating the end of `audit.log` was not detected. Added the head file.
- **Erasure:** the pseudonym was a plain SHA-256 of the username, reversible by hashing the 21
  known usernames; now keyed. Alerts and transfer `to` fields still named the customer; now
  pseudonymised. The audit entry stored `ahmed -> erased-...`, which kept the link; now stores
  only the pseudonym.
- **R5:** every fast brute force (R1) also raised R5, because the same fails counted for both.
- **Log rewrites:** `retention.py` and `erase` rewrite `login.log` in place. Lines the app wrote
  during the rewrite were lost, and `detector.py --live` stopped seeing new lines after the file
  shrank. Both fixed (`db.rewrite_log`, `detector.follow`). The live reader works on raw bytes so
  it also handles Windows line endings (`\r\n`).
- **Tests on Windows:** some feature tests left the database open, so Windows could not delete the
  temporary files afterwards. They now close every connection. The same problem was in the
  original `/admin/alerts` page, which opened a read-only connection and never closed it; fixed
  in `app.py`.
- **Retention:** a time with a timezone (`+02:00`) crashed it; such lines are now kept.
- **Detector:** re-blocking an already blocked IP wrote a duplicate audit entry.
- **Breach notice:** the 72-hour deadline was counted from the earliest log time, which can be
  faked (the insider demo logs 2am), instead of from when the alert was raised. It now runs from
  the detection time in the audit trail and shows the earliest log time separately. It also always said data was "restored from a verified backup", even when no
  restore happened. That line is now marked `[CONFIRM BEFORE SENDING]`, and the least-privilege
  line reflects the actual setting.

## Files changed / added
- **New:** `retention.py`, `breach_notice.py`, `audit.py`, `test_features.py`,
  `templates/logins.html`, this file.
- **Changed:** `config.py` (new settings), `app.py` (login-history route), `db.py` (erase,
  keyed pseudonym, log and alert pseudonymise, safe log rewrite), `admin.py` (`erase` command,
  audit hook, reset clears audit log and head), `detector.py` (R5, audit hooks, live reader that
  survives log rewrites), `templates/account.html` (link).

Tests: 27 original + 27 new in `test_features.py` (54 total).
