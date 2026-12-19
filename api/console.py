"""Run locally with python -m uvicorn api.console:app --host 127.0.0.1."""
from pathlib import Path
import time
from fastapi.responses import FileResponse
from api.main import app, database, summary
from detectors.risk_score import active, rank
from intelligence.drop_check import observations, CACHE, parse

PAGE = Path(__file__).resolve().parents[1] / "dashboard" / "index.html"


@app.get("/", include_in_schema=False)
def page():
    return FileResponse(PAGE, headers={"Cache-Control":"no-store","X-Frame-Options":"DENY",
        "Content-Security-Policy":"default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"})


def cached(versions):
    feeds, info = {}, []
    for version in sorted(versions):
        state, blocks = "missing", None
        try:
            nets, stamp = parse((CACHE / f"drop_v{version}.json").read_bytes(), version)
            if -300 <= time.time() - stamp <= 26 * 3600:
                state, blocks = "available", nets
            else:
                state = "stale"
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError, OverflowError):
            state = "invalid"
        info.append(dict(version=version, state=state, ranges=len(blocks or [])))
        feeds[version] = blocks
    return feeds, info


@app.get("/api/console")
def overview():
    """Stored counts, recent TCP samples, cached DROP coverage and SSH cases."""
    data = summary()
    with database("network.db") as db:
        peers = observations(db)
        samples = db.execute("""SELECT s.id,s.observed_utc,coalesce(sum(n.socket_count),0),s.skipped
            FROM (SELECT * FROM snapshots ORDER BY id DESC LIMIT 60) s
            LEFT JOIN network_events n ON n.snapshot_id=s.id GROUP BY s.id ORDER BY s.id""").fetchall()
    with database("sentinel.db") as db:
        cases = db.execute("""SELECT id,first_utc,last_utc,peak,event_count,severity,status
            FROM alerts ORDER BY (status='resolved'),last_utc DESC LIMIT 100""").fetchall()
        ssh = active(db)
    versions = {ip.version for ip in set(peers) | {r[1] for r in ssh} if ip.is_global}
    feeds, info = cached(versions)
    findings, coverage = rank(peers, ssh, feeds)
    return dict(**data, samples=samples, cases=cases, feeds=info,
                coverage=dict(coverage), findings=len(findings), top=findings[:10])
