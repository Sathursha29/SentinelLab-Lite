"""Run from the project root with python -m database.import_events."""
import argparse
import hashlib
import os
import sqlite3
from collections import Counter, deque
from contextlib import closing
from pathlib import Path

from collectors.log_parser import parse_log
from collectors.session_events import enrich

DB = Path(__file__).with_name("sentinel.db")


def ingest(lines, path=DB):
    counts = Counter()
    skipped = 0
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS events (
            line_hash TEXT PRIMARY KEY, timestamp TEXT NOT NULL, hostname TEXT,
            service TEXT, process_id INTEGER, username TEXT, target_user TEXT,
            source_ip TEXT, source_port INTEGER, event_type TEXT NOT NULL)""")
        for line in lines:
            raw = line.rstrip("\r\n")
            parsed = parse_log(raw)
            if parsed is None:
                skipped += 1
                continue
            event = enrich(parsed)
            counts[event["event_type"]] += 1
            event.setdefault("target_user", None)
            event["line_hash"] = hashlib.sha256(raw.encode()).hexdigest()
            db.execute("""INSERT INTO events
                (line_hash,timestamp,hostname,service,process_id,username,
                 target_user,source_ip,source_port,event_type)
                VALUES (:line_hash,:timestamp,:hostname,:service,:process_id,
                        :username,:target_user,:source_ip,:source_port,:event_type)
                ON CONFLICT(line_hash) DO NOTHING""", event)
        return db.total_changes, skipped, dict(counts)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=10)
    args = parser.parse_args()
    if not 1 <= args.limit <= 10000:
        parser.error("Choose a limit from 1 to 10000")
    with open("/var/log/auth.log", encoding="utf-8", errors="replace") as stream:
        batch = deque(stream, maxlen=args.limit)
    added, skipped, counts = ingest(batch)
    print("Read:", len(batch), "Inserted:", added, "Duplicates:", len(batch)-added-skipped,
          "Unparsed:", skipped)
    print("Batch counts:", counts)
