"""Offline IOC matching. Only aggregate counts are printed."""
import argparse
import csv
import sqlite3
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path

from database.import_events import DB


def normalize(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("Expected an unscoped IP address")
    ip = ip_address(value.strip())
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def load_feed(stream, now):
    reader = csv.DictReader(stream)
    if reader.fieldnames != ["ip", "source", "expires_utc"]:
        raise ValueError("Expected CSV header ip,source,expires_utc")
    active = {}
    expired = 0
    for row in reader:
        try:
            if None in row or not (row["source"] or "").strip():
                raise ValueError
            ip = normalize(row["ip"])
            expiry = datetime.fromisoformat(row["expires_utc"])
            if expiry.tzinfo is None:
                raise ValueError
        except (ValueError, TypeError):
            raise ValueError(f"Invalid CSV entry at line {reader.line_num}") from None
        if expiry <= now:
            expired += 1
        else:
            active.setdefault(ip, set()).add(row["source"].strip())
    return active, expired


def inventory(db):
    counts = Counter()
    missing = invalid = 0
    for raw, count in db.execute("SELECT source_ip, COUNT(*) FROM events GROUP BY source_ip"):
        if raw is None or raw == "":
            missing += count
            continue
        try:
            counts[normalize(raw)] += count
        except ValueError:
            invalid += count
    return counts, missing, invalid


def report(db, feed=None):
    counts, missing, invalid = inventory(db)
    valid = sum(counts.values())
    print("Events:", valid + missing + invalid, "| With valid IP:", valid,
          "| Missing:", missing, "| Invalid:", invalid)
    print("Unique IPs:", len(counts))
    if feed is None:
        print("Inventory only. No indicator list supplied.")
        return
    active, expired = feed
    print("Active indicators:", len(active), "| Expired rows:", expired)
    if not active or not counts:
        print("No comparison possible.")
        return
    hits = counts.keys() & active.keys()
    print("Matched IPs:", len(hits), "| Matching events:", sum(counts[ip] for ip in hits))


def demo():
    from io import StringIO
    example = StringIO("""ip,source,expires_utc
192.0.2.10,synthetic,2030-01-01T00:00:00Z
2001:db8::1,synthetic,2020-01-01T00:00:00Z
""")
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE events(source_ip TEXT)")
        db.executemany("INSERT INTO events VALUES (?)",
                       [(ip,) for ip in ("192.0.2.10", "192.0.2.10", "2001:db8::1", None)])
        report(db, load_feed(example, datetime(2026, 1, 1, tzinfo=timezone.utc)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--demo", action="store_true")
    group.add_argument("--inventory", action="store_true")
    group.add_argument("--feed", type=Path, help="Private CSV with ip,source,expires_utc")
    args = parser.parse_args()
    if args.demo:
        return demo()
    try:
        feed = None
        if args.feed:
            with args.feed.open(encoding="utf-8-sig", newline="") as stream:
                feed = load_feed(stream, datetime.now(timezone.utc))
        with closing(sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True)) as db:
            report(db, feed)
    except (OSError, ValueError, csv.Error, sqlite3.Error) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
