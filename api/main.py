"""Local aggregate API for the SentinelLab Lite SQLite databases."""
from contextlib import contextmanager, closing
from pathlib import Path
import sqlite3

from fastapi import FastAPI, HTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

DATA = Path(__file__).resolve().parents[1] / "database"
app = FastAPI(title="SentinelLab Lite", version="1.0", redoc_url=None,
              description="Read-only summaries. Start the monitor separately.")
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])


@contextmanager
def database(name):
    try:
        with closing(sqlite3.connect((DATA / name).as_uri() + "?mode=ro",
                                     uri=True, timeout=2)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            yield db
    except sqlite3.Error as exc:
        raise HTTPException(503, f"{name} unavailable or schema incomplete") from exc


@app.get("/health")
def health():
    """Check required tables, independently of whether monitoring is running."""
    with database("sentinel.db") as auth, database("network.db") as net:
        auth.execute("SELECT event_type FROM events LIMIT 1")
        auth.execute("SELECT status, severity FROM alerts LIMIT 1")
        net.execute("SELECT id, observed_utc, skipped FROM snapshots LIMIT 1")
        net.execute("SELECT snapshot_id, scope, peer_ip, socket_count FROM network_events LIMIT 1")
    return {"status": "ok", "databases": 2}


@app.get("/api/events")
def events():
    """All stored authentication log entries grouped by event type."""
    with database("sentinel.db") as db:
        counts = dict(db.execute("SELECT event_type, count(*) FROM events GROUP BY event_type"))
    return {"total": sum(counts.values()), "by_type": counts}


@app.get("/api/alerts")
def alerts():
    """Stored SSH alerts only. Active includes open and investigating."""
    with database("sentinel.db") as db:
        statuses = dict(db.execute("SELECT status,count(*) FROM alerts GROUP BY status"))
        severity = dict(db.execute("""SELECT severity,count(*) FROM alerts
              WHERE status IN ('open','investigating') GROUP BY severity"""))
    return {"active": sum(severity.values()), "by_status": statuses,
            "active_by_severity": severity, "total": sum(statuses.values())}


@app.get("/api/network")
def network():
    """Separate cumulative observations from sockets in the latest sample."""
    with database("network.db") as db:
        n = db.execute("SELECT count(*) FROM snapshots").fetchone()[0]
        latest = db.execute("SELECT id, observed_utc, skipped FROM snapshots ORDER BY id DESC LIMIT 1").fetchone()
        peers, obs = db.execute("""SELECT count(DISTINCT peer_ip),coalesce(sum(socket_count),0)
                                 FROM network_events WHERE scope='global'""").fetchone()
        last = None
        if latest:
            sockets = db.execute("SELECT coalesce(sum(socket_count),0) FROM network_events WHERE snapshot_id=?",
                                 (latest[0],)).fetchone()[0]
            last = dict(id=latest[0], observed_utc=latest[1], skipped=latest[2], sockets=sockets)
    return dict(snapshots=n, unique_global_peers=peers, global_observations=obs, latest=last)


@app.get("/api/summary")
def summary():
    """Read stored aggregates. Does not trigger collection or online scans."""
    return {"events": events(), "alerts": alerts(), "network": network()}
