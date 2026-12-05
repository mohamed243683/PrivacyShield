#!/bin/bash
# PrivacyShield end-to-end demo. Every step checks its own result and prints PASS or FAIL.
# Everything printed is also saved to evidence/ for the report appendix.
#
#   ./demo.sh              full demo (about 1.5 minutes)  -> evidence/run_<time>/
#   PAUSE=1 ./demo.sh      same, but waits for Enter before each step (for the live presentation)
#   ./demo.sh threshold    data for the threshold table, detector OFF (about 3 minutes) -> evidence/threshold_<time>/
#   ./demo.sh privilege    least privilege before/after                                -> evidence/privilege_<time>/
#
# Full demo: reset -> live detector on -> normal traffic (no alerts) -> backup -> brute force
# (R1 alert, IP blocked) -> second attacker while the detector is down gets in, detector finds it
# (R2/R3, IP blocked, account locked) -> least privilege check -> insider night export (R4 alert,
# account locked) -> customer data deleted -> restore -> row counts and balances match the backup.

set -u
cd "$(dirname "$0")"
PY=python3
[ -x venv/bin/python ] && PY=venv/bin/python
export PYTHONUNBUFFERED=1
URL=$($PY -c "import config; print(config.URL)")
MODE=${1:-run}
OUT="evidence/${MODE}_$(date +%Y-%m-%d_%H-%M-%S)"
mkdir -p "$OUT"
exec > >(tee "$OUT/output.txt") 2>&1
FAILS=0

step() {
    echo
    echo "=== $1"
    if [ "${PAUSE:-0}" = 1 ]; then read -r -p "    (press Enter)" < /dev/tty; fi
}

check() {  # check "what we expect" "shell test"
    if eval "$2"; then echo "  PASS  $1"; else echo "  FAIL  $1"; FAILS=$((FAILS + 1)); fi
}

now() { $PY -c "import time; print(time.time())"; }

wait_for_app() {
    for _ in $(seq 75); do
        curl -s -o /dev/null "$URL/login" && return 0
        sleep 0.2
    done
    echo "App did not start - see logs/app_output.txt"; exit 1
}

stop_all() {
    pkill -f "detector.py --live" 2>/dev/null
    pkill -f "attack.py" 2>/dev/null
    [ -f app.pid ] && kill "$(cat app.pid)" 2>/dev/null
    for _ in $(seq 50); do
        curl -s -o /dev/null "$URL/login" || return 0
        sleep 0.1
    done
    echo "Something else is still using $URL - stop it first"; exit 1
}

start_app() {  # runs in a subshell so the app keeps running after this script ends
    ( $PY app.py > logs/app_output.txt 2>&1 & )
    wait_for_app
}

fresh_start() {
    stop_all
    $PY admin.py reset
    rm -f backups/*.db backups/*.sha256 stolen_*.csv
    start_app
}

SHOWN=0
show_detector() {  # print the live detector lines we haven't shown yet
    sleep 1
    local total
    total=$(wc -l < "$OUT/detector_live.txt")
    if [ "$total" -gt "$SHOWN" ]; then
        tail -n +$((SHOWN + 1)) "$OUT/detector_live.txt" | sed 's/^/  detector | /'
    fi
    SHOWN=$total
}

counts() {  # one line of row_counts.csv
    $PY -c "
import db
c = db.connect()
q = lambda sql: c.execute(sql).fetchone()[0]
print('$1', q('SELECT COUNT(*) FROM users'), q('SELECT COUNT(*) FROM transactions'),
      '%.2f' % q('SELECT TOTAL(balance) FROM users'), q('SELECT COUNT(*) FROM blocked_ips'),
      q('SELECT COUNT(*) FROM alerts'), sep=',')" | tee -a "$OUT/row_counts.csv"
}

# ---------------------------------------------------------------- threshold data
if [ "$MODE" = threshold ]; then
    step "Fresh database, app on, detector OFF (so we see how far each attack would get)"
    fresh_start
    step "Slow attack in the background (10.0.0.99, 4 tries a minute) + 3 rounds of normal traffic + fast attack"
    ( $PY attack.py 10.0.0.99 --slow > "$OUT/slow_attack.txt" 2>&1 & )
    for i in 1 2 3; do
        $PY normal_traffic.py > "$OUT/normal_$i.txt"
        echo "  normal round $i: $(grep -c typo "$OUT/normal_$i.txt") typos"
        sleep 20
    done
    $PY attack.py 10.0.0.66 > "$OUT/fast_attack.txt"
    tail -1 "$OUT/fast_attack.txt"
    pkill -f "attack.py 10.0.0.99"
    step "Threshold table"
    $PY measure.py | tee "$OUT/measure.txt"
    cp logs/login.log "$OUT/login.log"
    exit 0
fi

# ---------------------------------------------------------------- least privilege before/after
if [ "$MODE" = privilege ]; then
    for setting in off on; do
        step "LEAST_PRIVILEGE=$setting"
        stop_all
        $PY admin.py reset > /dev/null
        export LEAST_PRIVILEGE=$setting
        start_app
        $PY privilege_check.py | tee "$OUT/privilege_$setting.txt"
    done
    stop_all
    unset LEAST_PRIVILEGE
    start_app
    echo; echo "App restarted with the normal setting (LEAST_PRIVILEGE on)."
    exit 0
fi

# ---------------------------------------------------------------- full demo
echo "users,transactions,total_balance,blocked_ips,alerts" | sed 's/^/stage,/' > "$OUT/row_counts.csv"

step "0. Fresh database, start the app and the live detector"
fresh_start
( $PY -u detector.py --live > "$OUT/detector_live.txt" 2>&1 & )
sleep 1
show_detector
echo "  security console: $URL/admin/alerts (log in as admin / admin_secure1)"

step "1. Normal day: 12 customers log in, some with typos"
$PY normal_traffic.py | tail -3
show_detector
check "no alerts from normal traffic" "! grep -qE '^\[(ALERT|BREACH|INSIDER)' $OUT/detector_live.txt"

step "2. Backup"
$PY backup.py
BACKUP_TIME=$(now)
counts "1 at backup"
AHMED_BEFORE=$($PY admin.py balance ahmed | head -1)
echo "  $AHMED_BEFORE"

step "3. Brute force on ahmed from 10.0.0.66 (detector is watching live)"
$PY attack.py | tee "$OUT/attack.txt" | tail -4
show_detector
check "R1 alert raised for 10.0.0.66" "grep -q 'R1 Brute force - IP 10.0.0.66' $OUT/detector_live.txt"
check "attacker was blocked" "grep -q BLOCKED $OUT/attack.txt"
check "attacker never got in" "! grep -q SUCCESS $OUT/attack.txt"

step "3b. Same attacker tries again"
$PY attack.py | tee "$OUT/attack_again.txt" | tail -1
check "refused on the very first try" "grep -q '123456 -> BLOCKED' $OUT/attack_again.txt"

step "3c. Breach: a second attacker (10.0.0.88) while the detector is DOWN - fails, then a success"
pkill -f "detector.py --live"
$PY attack.py 10.0.0.88 | tee "$OUT/breach_attack.txt" | tail -3
check "attacker got in after many fails (detector was down)" "grep -q SUCCESS $OUT/breach_attack.txt"
echo "  Detector back up, checking the whole log (batch mode):"
$PY detector.py | tee "$OUT/detector_batch.txt" | grep "10.0.0.88" | sed 's/^/  detector | /'
check "R2 alert: 5+ fails from one IP followed by a success" "grep -q 'R2 Success after 70 fails - account: ahmed - IP 10.0.0.88' $OUT/detector_batch.txt"
check "R3 alert: the attacker opened ahmed's data" "grep -q 'R3 Data viewed' $OUT/detector_batch.txt"
check "mitigation: 10.0.0.88 blocked and ahmed locked" "$PY admin.py status | grep \"10.0.0.88\" > /dev/null && $PY admin.py status | grep \"'ahmed'\" > /dev/null"
$PY admin.py balance ahmed | head -2
( $PY -u detector.py --live >> "$OUT/detector_live.txt" 2>&1 & )
sleep 1
SHOWN=$(wc -l < "$OUT/detector_live.txt")

step "4. Least privilege: staff vs admin"
$PY privilege_check.py | tee "$OUT/privilege.txt"
check "staff refused on /admin/alerts" "grep -q 'staff samir  -> 403' $OUT/privilege.txt"
check "admin allowed on /admin/alerts" "grep -q 'admin        -> 200' $OUT/privilege.txt"
check "staff export capped and national IDs hidden" "grep -q 'rows returned: 10' $OUT/privilege.txt && grep -q ',hidden,' $OUT/privilege.txt"
check "read-only connection refuses writes" "grep -q 'UPDATE balance -> refused' $OUT/privilege.txt"

step "5. Insider: samir (staff) exports customers at 02:14"
$PY insider.py | tee "$OUT/insider.txt"
show_detector
check "R4 alert raised for samir" "grep -q 'R4 Night export' $OUT/detector_live.txt"
$PY insider.py | tee "$OUT/insider_again.txt"
check "samir is locked out on the next try" "grep -q 'Export refused' $OUT/insider_again.txt"

step "6. Incident: all transactions and customer accounts are deleted"
$PY -c "
import db
c = db.connect()
c.execute('DELETE FROM transactions')
c.execute(\"DELETE FROM users WHERE role = 'customer'\")
c.commit()"
INCIDENT_TIME=$(now)
counts "2 after incident"
check "data is gone" "[ \"\$(cut -d, -f3 $OUT/row_counts.csv | tail -1)\" = 0 ]"

step "7. Restore the latest backup"
START=$(now)
echo "" | $PY restore.py | tee "$OUT/restore.txt"
END=$(now)

step "8. Check the restore"
counts "3 after restore"
BEFORE=$(sed -n 2p "$OUT/row_counts.csv" | cut -d, -f2-4)
AFTER=$(tail -1 "$OUT/row_counts.csv" | cut -d, -f2-4)
check "users, transactions and total balance match the backup ($BEFORE)" "[ '$BEFORE' = '$AFTER' ]"
check "app answers again" "curl -s -o /dev/null -w '%{http_code}' $URL/login | grep -q 200"
check "attacker 10.0.0.66 is still blocked" "curl -s -o /dev/null -w '%{http_code}' -H 'X-Forwarded-For: 10.0.0.66' $URL/account | grep -q 403"
check "samir is still locked" "$PY admin.py status | grep \"'samir'\" > /dev/null"
check "ahmed's stolen money is back ($AHMED_BEFORE)" "[ \"\$($PY admin.py balance ahmed | head -1)\" = '$AHMED_BEFORE' ]"
check "ahmed stays locked until he gets a new password" "$PY admin.py status | grep \"'ahmed'\" > /dev/null"
check "breach attacker 10.0.0.88 is still blocked" "$PY admin.py status | grep 10.0.0.88 > /dev/null"
check "alerts kept after the restore" "[ \"\$(tail -1 $OUT/row_counts.csv | cut -d, -f6)\" -ge 2 ]"

# ---------------------------------------------------------------- evidence and summary
pkill -f "detector.py --live"
cp logs/login.log "$OUT/login.log"
$PY admin.py status > "$OUT/status.txt"
RTO=$(grep -o 'Restore took [0-9.]* seconds' "$OUT/restore.txt" | grep -o '[0-9.]*')
WALL=$($PY -c "print(f'{$END - $START:.1f}')")
GAP=$($PY -c "print(f'{$INCIDENT_TIME - $BACKUP_TIME:.0f}')")
EVERY=$($PY -c "import config; print(config.BACKUP_EVERY)")
{
    echo
    echo "=== Summary"
    echo "  Restore (restore.py: check hash, stop app, copy backup, start app, app answers): $RTO s"
    echo "  Whole restore command, including Python start-up: $WALL s"
    echo "  Backup was taken $GAP s before the incident; rows written in that gap would be lost."
    echo "  In this run nothing legitimate was written after the backup, so 0 rows were lost."
    echo "  Configured backup interval (worst-case RPO): $EVERY minutes"
    echo "  Checks failed: $FAILS"
} | tee "$OUT/summary.txt"
echo "  Evidence saved in $OUT/"
echo "  The app is still running at $URL (stop it with: kill \$(cat app.pid))"
exit $FAILS
