"""Summarize historical SSH failures. No writes or network activity."""
from collections import Counter, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from contextlib import closing
import sqlite3

DB = Path(__file__).resolve().parents[1] / "database" / "sentinel.db"
LIMIT = 5
WINDOW = timedelta(minutes=5)


def detect(db):
    """Return the peak inclusive five-minute window per host and source."""
    stats = Counter()
    alerts = []
    times = deque()
    query = """
        SELECT hostname, source_ip, timestamp
        FROM events
        WHERE service IN ('sshd', 'sshd-session') AND event_type = 'failed_login'
        ORDER BY hostname, source_ip
    """
    # Normalize offsets before ordering each group to retain microsecond precision.
    from itertools import groupby
    for key, rows in groupby(db.execute(query), key=lambda r: r[:2]):
        group = []
        for host, ip, stamp in rows:
            stats["ssh_failure_rows"] += 1
            if not host or not ip:
                stats["missing_host_or_ip"] += 1
                continue
            try:
                t = datetime.fromisoformat(stamp)
                if t.tzinfo is None:
                    raise ValueError
                group.append(t.astimezone(timezone.utc))
            except (TypeError, ValueError, OverflowError):
                stats["invalid_time"] += 1
        times.clear()
        peak = 0
        for t in sorted(group):
            times.append(t)
            while t - times[0] > WINDOW:
                times.popleft()
            if len(times) > peak:
                peak = len(times)
                start, end = times[0], t
        if peak >= LIMIT:
            alerts.append(dict(hostname=key[0], source_ip=key[1], peak=peak,
                               first_utc=start.isoformat(), last_utc=end.isoformat()))
    return stats, alerts


if __name__ == "__main__":
    if not DB.is_file():
        raise SystemExit("Import events first.")
    with closing(sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True)) as db:
        stats, alerts = detect(db)
    print("SSH failure rows:", stats["ssh_failure_rows"])
    print("Skipped missing host/IP:", stats["missing_host_or_ip"])
    print("Skipped invalid timestamps:", stats["invalid_time"])
    print("Flagged host/IP pairs:", len(alerts))
    for alert in alerts:
        print(alert)
