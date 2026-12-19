"""SentinelLab foreground monitor. No external requests or automatic blocking."""
import argparse
import os
import shutil
import sqlite3
import subprocess
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from collectors import network_snapshot as network
from database import alerts
from database.import_events import DB, ingest

LOG = Path("/var/log/auth.log")
ERRORS = (OSError, sqlite3.Error, ValueError, RuntimeError, subprocess.SubprocessError)


def import_changes(log, auth):
    # Checkpoint only complete records after ingest commits. Replays are idempotent.
    with closing(sqlite3.connect(auth)) as state, state:
        state.execute("""CREATE TABLE IF NOT EXISTS monitor_cursor(
            path TEXT PRIMARY KEY, device INTEGER, inode INTEGER, position INTEGER)""")
        key = str(log)
        row = state.execute("SELECT device,inode,position FROM monitor_cursor WHERE path=?",
                            (key,)).fetchone()
        with log.open("rb") as stream:
            stat = os.fstat(stream.fileno())
            identity = (stat.st_dev, stat.st_ino)
            if row and identity == row[:2] and row[2] <= stat.st_size:
                stream.seek(row[2])
            batch = []
            position = stream.tell()
            for _ in range(10000):
                line = stream.readline()
                if not line.endswith(b"\n"):
                    break
                batch.append(line.decode("utf-8", errors="replace"))
                position = stream.tell()
        if not batch and row and row == (*identity, position):
            return "read=0 inserted=0 unparsed=0"
        added, skipped, _ = ingest(batch, auth)
        state.execute("INSERT OR REPLACE INTO monitor_cursor VALUES (?,?,?,?)",
                      (key, *identity, position))
        pending = " more_data_pending" if position < stat.st_size else ""
        return f"read={len(batch)} inserted={added} unparsed={skipped}{pending}"


def scan_ssh(auth):
    if not auth.exists():
        raise RuntimeError("Missing authentication database")
    with closing(sqlite3.connect(auth)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute(alerts.SCHEMA)
        new, updated, skipped = alerts.scan(db)
    return f"new={new} updated={updated} skipped={skipped}"


def snapshot(net):
    peers, skipped = network.capture()
    with closing(sqlite3.connect(net)) as db, db:
        sid = network.save(db, peers, skipped)
    return f"id={sid} sockets={sum(peers.values())} skipped={skipped}"


def cycle(log=LOG, auth=DB, net=network.DB):
    failed = []
    for label, task in (("Auth", lambda: import_changes(log, auth)),
                        ("SSH", lambda: scan_ssh(auth)),
                        ("TCP", lambda: snapshot(net))):
        try:
            print(label, task(), flush=True)
        except ERRORS as error:
            failed.append(label)
            print(label, "FAILED", type(error).__name__, str(error), flush=True)
    return failed


def run(interval, cycles):
    failures = 0
    number = 0
    while cycles == 0 or number < cycles:
        if shutil.disk_usage(DB.parent).free < 512 * 1024**2:
            raise SystemExit("Stopped: less than 512 MiB free.")
        number += 1
        print(f"Cycle {number} | {datetime.now(timezone.utc).isoformat(timespec='seconds')}", flush=True)
        failures += bool(cycle())
        if cycles and number >= cycles:
            break
        time.sleep(interval)
    print(f"Completed: {number} | Cycles with errors: {failures}")
    return int(bool(failures))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interval", type=int, default=30, help="Seconds between cycles (minimum 5)")
    parser.add_argument("--cycles", type=int, default=3, help="0 loops until Ctrl+C")
    args = parser.parse_args()
    if args.interval < 5 or args.cycles < 0:
        parser.error("Use interval >= 5 and cycles >= 0")
    os.umask(0o077)
    try:
        raise SystemExit(run(args.interval, args.cycles))
    except KeyboardInterrupt:
        print("\nMonitor stopped.")
