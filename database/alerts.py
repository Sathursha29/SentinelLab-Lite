"""Offline SSH alert management. Run with python -m database.alerts --help."""
import argparse
import sqlite3
import tempfile
from collections import deque
from contextlib import closing
from datetime import datetime, timezone
from itertools import groupby
from pathlib import Path

from database.import_events import DB, ingest
from detectors.ssh_failures import LIMIT, WINDOW

RULE = "ssh_repeated_failures"
STATES = ("open", "investigating", "resolved")
SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    alert_type TEXT NOT NULL,
    hostname TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    first_utc TEXT NOT NULL,
    last_utc TEXT NOT NULL,
    event_count INTEGER NOT NULL,
    peak INTEGER NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open'
        CHECK(status IN ('open','investigating','resolved')),
    UNIQUE(alert_type,hostname,source_ip,first_utc)
)
"""


def episodes(times):
    """Group consecutive failures until inactivity exceeds the rule window."""
    recent = deque()
    count = peak = 0
    for t in sorted(times):
        if recent and t - recent[-1] > WINDOW:
            if peak >= LIMIT:
                yield first, recent[-1], count, peak
            recent.clear()
            count = peak = 0
        if not recent:
            first = t
        recent.append(t)
        count += 1
        while t - recent[0] > WINDOW:
            recent.popleft()
        peak = max(peak, len(recent))
    if peak >= LIMIT:
        yield first, recent[-1], count, peak


def scan(db):
    """Replay stored events. Keep IDs and analyst status stable on identical replay."""
    rows = db.execute("""SELECT hostname,source_ip,timestamp FROM events
        WHERE service IN ('sshd','sshd-session') AND event_type='failed_login'
        ORDER BY hostname,source_ip""")
    created = updated = skipped = 0
    for (host, ip), group in groupby(rows, key=lambda r: r[:2]):
        times = []
        for _, _, stamp in group:
            try:
                instant = datetime.fromisoformat(stamp)
                if not host or not ip or instant.tzinfo is None:
                    raise ValueError
                times.append(instant.astimezone(timezone.utc))
            except (TypeError, ValueError, OverflowError):
                skipped += 1
        for first, last, count, peak in episodes(times):
            start, end = (v.isoformat(timespec="microseconds") for v in (first, last))
            # Provisional triage label, not a probability or proof of compromise.
            severity = "high" if peak >= 2 * LIMIT else "medium"
            matches = db.execute("""SELECT id,first_utc,last_utc,event_count,peak,severity,status
                FROM alerts WHERE alert_type=? AND hostname=? AND source_ip=?
                AND first_utc<=? AND last_utc>=?""", (RULE, host, ip, end, start)).fetchall()
            if len(matches) > 1:
                raise ValueError("Late data connects existing alerts. Review IDs " +
                                 str([r[0] for r in matches]) + " before merging.")
            values = (start, end, count, peak, severity)
            if not matches:
                db.execute("""INSERT INTO alerts
                    (alert_type,hostname,source_ip,first_utc,last_utc,event_count,peak,severity)
                    VALUES(?,?,?,?,?,?,?,?)""", (RULE, host, ip, *values))
                created += 1
            elif matches[0][1:6] != values:
                old = matches[0]
                state = "open" if old[6] == "resolved" and end > old[2] else old[6]
                db.execute("""UPDATE alerts SET first_utc=?,last_utc=?,event_count=?,
                    peak=?,severity=?,status=? WHERE id=?""", (*values, state, old[0]))
                updated += 1
    return created, updated, skipped


def change(db, number, state):
    if not db.execute("UPDATE alerts SET status=? WHERE id=?", (state, number)).rowcount:
        raise ValueError("No alert with that ID.")


def report(db):
    print("New: %d | Updated: %d | Skipped rows: %d" % scan(db))
    print("Stored alerts:", db.execute("SELECT count(*) FROM alerts").fetchone()[0])


def demo():
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "demo.db"
        ingest([f"2026-12-19T10:{m:02}:00+05:30 lab sshd[100]: Failed password "
                "for demo from 192.0.2.10 port 50000 ssh2" for m in (*range(5), *range(20, 25))], path)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(SCHEMA)
            report(db)
            change(db, 1, "investigating")
            report(db)
            print(db.execute("SELECT id,status FROM alerts ORDER BY id").fetchall())


def main():
    parser = argparse.ArgumentParser(description="Manage stored SSH alerts")
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("demo", "scan", "list"):
        commands.add_parser(name)
    status = commands.add_parser("status")
    status.add_argument("id", type=int)
    status.add_argument("state", choices=STATES)
    args = parser.parse_args()
    if args.action == "demo":
        return demo()
    if not DB.is_file():
        parser.error("Import events first.")
    try:
        with closing(sqlite3.connect(DB)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(SCHEMA)
            if args.action == "scan":
                report(db)
            elif args.action == "status":
                change(db, args.id, args.state)
                print("Alert", args.id, args.state)
            else:
                print("ID | Rule | Host | IP | First UTC | Last UTC | Count | Peak | Severity | Status")
                for row in db.execute("SELECT * FROM alerts ORDER BY last_utc DESC"):
                    print(" | ".join(map(str, row)))
    except (sqlite3.Error, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
