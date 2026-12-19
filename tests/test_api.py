from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
import httpx
from api import main
from database.alerts import SCHEMA
from database.import_events import ingest
from collectors.network_snapshot import save


class APITests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        setting = patch.object(main, "DATA", self.root)
        setting.start()
        self.addCleanup(setting.stop)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://127.0.0.1")
        self.addAsyncCleanup(self.client.aclose)
        auth = self.root / "sentinel.db"
        ingest(["2026-12-19T09:00:00Z lab sshd[1]: Failed password for demo from 192.0.2.10 port 12345 ssh2"],auth)
        with closing(sqlite3.connect(auth)) as db, db:
            db.execute(SCHEMA)
            for i, status in enumerate(("open", "investigating", "resolved")):
                db.execute("""INSERT INTO alerts(alert_type,hostname,source_ip,first_utc,last_utc,event_count,peak,severity,status)
                       VALUES('ssh_repeated_failures','lab','192.0.2.10',?,'end',5,5,'medium',?)""",(str(i),status))
        self.net = self.root / "network.db"
        with closing(sqlite3.connect(self.net)) as db, db:
            save(db, {("1.1.1.1", 443): 2},0)
            save(db, {("1.1.1.1", 443): 1, ("127.0.0.1", 8000): 2},0)

    async def test_health(self):
        self.assertEqual((await self.client.get("/health")).json()["status"], "ok")

    async def test_summary(self):
        response = (await self.client.get("/api/summary"))
        self.assertEqual(response.json()["events"]["by_type"], {"failed_login": 1})
        for value in ("192.0.2.10","demo","1.1.1.1"):
            self.assertNotIn(value,response.text)

    async def test_alert_counts(self):
        data = (await self.client.get("/api/alerts")).json()
        self.assertEqual((data["active"],data["total"]),(2,3))

    async def test_observations(self):
        data = (await self.client.get("/api/network")).json()
        self.assertEqual((data["snapshots"], data["unique_global_peers"],data["global_observations"]),(2,1,3))

    async def test_empty_snapshot(self):
        with closing(sqlite3.connect(self.net)) as db, db:
            save(db,{},0)
        self.assertEqual((await self.client.get("/api/network")).json()["latest"]["sockets"],0)

    async def test_missing(self):
        self.net.unlink()
        self.assertEqual((await self.client.get("/api/summary")).status_code,503)
        self.assertFalse(self.net.exists())

    async def test_read_only(self):
        self.assertEqual((await self.client.post("/api/events")).status_code,405)

    async def test_host(self):
        self.assertEqual((await self.client.get("/health",headers={"host":"example.org"})).status_code,400)
