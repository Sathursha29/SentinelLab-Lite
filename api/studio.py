"""Optional V2 shell. Start api.studio:app to keep V1 available at /classic."""
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from api.console import app as original, page as classic
from api.main import database
from database.alerts import SCHEMA, scan

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])


@app.middleware("http")
async def read_only(request, call_next):
    if request.method not in ("GET", "HEAD"):
        return JSONResponse({"detail": "Read-only dashboard"}, status_code=405, headers={"Allow":"GET"})
    return await call_next(request)


@app.get("/")
def home():
    return FileResponse(Path(__file__).resolve().parents[1] / "dashboard" / "studio.html",
        headers={"Cache-Control":"no-store","X-Frame-Options":"DENY",
                 "Content-Security-Policy":"default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"})


@app.get("/classic")
def v1():
    return classic()


@app.get("/api/unclassified")
def unclassified():
    """Avoid returning arbitrary log values in the browser."""
    known = {"sshd","sshd-session","sudo","su","pkexec","usermod","polkitd","gdm-password",
             "systemd-logind","gnome-keyring-daemon","cron","dbus-daemon","polkit-agent-helper-1"}
    result = {}
    with database("sentinel.db") as db:
        for service, count in db.execute("""SELECT lower(service),count(*) FROM events
            WHERE event_type='unknown' GROUP BY lower(service)"""):
            key = service if service in known else "other services"
            result[key] = result.get(key, 0) + count
    return {"total": sum(result.values()), "services": sorted(result.items(), key=lambda x: (-x[1],x[0]))}


@app.get("/api/training")
def training():
    """Run two simulated episodes through the existing detector in memory only."""
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute(SCHEMA)
        db.execute("CREATE TABLE events(hostname,source_ip,timestamp,service,event_type)")
        start = datetime(2026, 1, 1, 9, tzinfo=timezone.utc)
        for minute, count in [(0, 12), (25, 6)]:
            for n in range(count):
                instant = start + timedelta(minutes=minute, seconds=20*n)
                db.execute("INSERT INTO events VALUES('lab','192.0.2.10',?,'sshd','failed_login')",
                           (instant.isoformat(),))
        scan(db)
        rows = db.execute("SELECT id,first_utc,last_utc,peak,event_count,severity,status FROM alerts ORDER BY id").fetchall()
    return {"synthetic":True, "cases":rows}


app.mount("/", original)
