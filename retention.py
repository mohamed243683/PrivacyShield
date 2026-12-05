"""Log retention (storage-limitation / data-minimisation).

The login log is personal data: it holds usernames, IP addresses and timestamps. Keeping it
forever breaks the storage-limitation principle (PDPL Law 151/2020; GDPR Art. 5(1)(e)), so we
keep only what we still need. This script rewrites logs/login.log, keeping lines newer than
config.LOG_RETENTION_DAYS and dropping older ones.

Detection only ever looks back config.WINDOW seconds (60s), so retention never weakens it.

  python retention.py                 # apply the configured retention period
  python retention.py --days 30       # override the period
  python retention.py --dry-run       # report what would be removed, change nothing
  python retention.py --loop          # apply once a day (for a long-running lab)
"""
import argparse
import json
import os
import time
from datetime import datetime, timedelta

import config
import db


def prune(days, dry_run=False):
    if not os.path.exists(config.LOG):
        print(f"No log at {config.LOG}; nothing to do.")
        return 0, 0
    cutoff = datetime.now() - timedelta(days=days)
    counts = {"kept": 0, "removed": 0}

    def keep_recent(line):
        try:
            recent = datetime.fromisoformat(json.loads(line)["time"]) >= cutoff
        except (json.JSONDecodeError, KeyError, ValueError, TypeError):
            counts["kept"] += 1
            return line                    # keep anything unparseable rather than lose evidence
        if recent:
            counts["kept"] += 1
            return line
        counts["removed"] += 1
        return None

    if dry_run:
        with open(config.LOG, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    keep_recent(line.rstrip("\n"))
    else:
        db.rewrite_log(keep_recent)
    removed, kept = counts["removed"], counts["kept"]
    verb = "would remove" if dry_run else "removed"
    print(f"Retention {days} days (cutoff {cutoff.isoformat(timespec='seconds')}): "
          f"{verb} {removed} line(s), kept {kept}.")
    return removed, kept


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--days", type=float, default=config.LOG_RETENTION_DAYS)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--loop", action="store_true")
    args = ap.parse_args()
    if args.loop:
        print(f"Applying {args.days}-day retention once a day (Ctrl-C to stop).")
        try:
            while True:
                prune(args.days, args.dry_run)
                time.sleep(24 * 60 * 60)
        except KeyboardInterrupt:
            print("\nStopped.")
    else:
        prune(args.days, args.dry_run)


if __name__ == "__main__":
    main()
