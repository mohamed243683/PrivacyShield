"""Tamper-evident audit trail.

The whole system trusts its logs, so we protect the record of security actions (alerts, IP
blocks, account locks, erasures) against quiet tampering. Each audit entry is hash-chained to
the one before it: its hash covers the previous entry's hash, so changing, reordering or
deleting any past entry breaks the chain and `verify()` finds it. This supports accountability
and gives an investigator (and the breach notice) a trustworthy record of what was done.

The audit file sits next to the login log (so it follows the configured log location, including
in tests). Other modules call audit.record(...); this file also runs as a tool:

  python audit.py verify     # check the chain is intact
  python audit.py show       # print the audit entries
"""
import hashlib
import json
import os
import sys
from datetime import datetime

import config

GENESIS = "0" * 64


def _path():
    folder = os.path.dirname(config.LOG) or "."
    return os.path.join(folder, "audit.log")


def _head_path():
    # the chain alone can't show that the LAST entries were cut off (what remains is still a
    # valid chain), so the newest entry's seq and hash are also kept in a separate head file
    return _path()[:-len(".log")] + ".head"


def _read_head():
    try:
        with open(_head_path(), encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return None


def _entries():
    path = _path()
    if not os.path.exists(path):
        return []
    entries = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue  # a corrupted line is caught as tampering by verify()
    return entries


def _digest(entry, prev):
    body = f"{entry['seq']}|{entry['time']}|{entry['action']}|{entry['actor']}|{entry['detail']}|{prev}"
    return hashlib.sha256(body.encode()).hexdigest()


def record(action, actor, detail=""):
    """Append one hash-chained audit entry. Returns the entry."""
    path = _path()
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    entries = _entries()
    prev = entries[-1]["hash"] if entries else GENESIS
    seq = entries[-1]["seq"] + 1 if entries else 1
    entry = {"seq": seq, "time": datetime.now().isoformat(timespec="seconds"),
             "action": action, "actor": actor, "detail": detail, "prev": prev}
    entry["hash"] = _digest(entry, prev)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
    with open(_head_path(), "w", encoding="utf-8") as f:
        json.dump({"seq": seq, "hash": entry["hash"]}, f)
    return entry


def verify():
    """Recompute the chain. Returns (True, None) if intact, else (False, first_bad_entry_number).
    Reads raw lines so a corrupted (unparseable) line is also caught as tampering, and compares
    the last entry with the head file so entries cut off the end are caught too."""
    path = _path()
    head = _read_head()
    if not os.path.exists(path):
        return (True, None) if head is None else (False, 1)
    prev = GENESIS
    i = 0
    with open(path, encoding="utf-8") as f:
        for raw in f:
            raw = raw.strip()
            if not raw:
                continue
            i += 1
            try:
                e = json.loads(raw)
            except json.JSONDecodeError:
                return False, i
            if e.get("seq") != i or e.get("prev") != prev or e.get("hash") != _digest(e, e.get("prev", "")):
                return False, e.get("seq", i)
            prev = e["hash"]
    if head is not None and (head.get("seq") != i or head.get("hash") != prev):
        return False, i + 1  # entries after #i are missing (or the head file was altered)
    return True, None


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "verify"
    if cmd == "verify":
        ok, bad = verify()
        n = len(_entries())
        if ok:
            print(f"Audit trail intact: {n} entr{'y' if n == 1 else 'ies'}, hash chain valid.")
        else:
            print(f"TAMPERING DETECTED at entry #{bad}: the audit log was altered, reordered or truncated.")
            sys.exit(1)
    elif cmd == "show":
        for e in _entries():
            print(f"  #{e['seq']:>3} {e['time']}  {e['action']:<12} by {e['actor']:<9} {e['detail']}")
    else:
        print(__doc__)
