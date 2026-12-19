from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
import httpx
from api import main, console
from database.alerts import SCHEMA
from database.import_events import ingest
from collectors.network_snapshot import save


class ConsoleTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for module, name in ((main,"DATA"),(console,"CACHE")):
            setting = patch.object(module, name, self.root)
            setting.start()
            self.addCleanup(setting.stop)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=console.app),
                                        base_url="http://127.0.0.1")
        self.addAsyncCleanup(self.client.aclose)
        auth = self.root / "sentinel.db"
        ingest([],auth)
        with closing(sqlite3.connect(auth)) as db, db:
            db.execute(SCHEMA)
            db.execute("""INSERT INTO alerts(alert_type,hostname,source_ip,first_utc,last_utc,event_count,peak,severity)
                VALUES('ssh_repeated_failures','demo-host','1.1.1.1','2026-01-01T00:00:00Z','2026-01-01T00:02:00Z',5,5,'medium')""")
        with closing(sqlite3.connect(self.root/'network.db')) as db, db:
            save(db,{('1.1.1.1',443):3},0)
            save(db,{},0)

    async def test_root(self):
        r=await self.client.get("/")
        self.assertIn("Security overview",r.text)

    async def test_snapshots(self):
        data=(await self.client.get("/api/console")).json()
        self.assertEqual([r[2] for r in data["samples"]],[3,0])

    async def test_privacy(self):
        r=await self.client.get("/api/console")
        self.assertEqual(r.status_code,200)
        for value in ("1.1.1.1","demo-host"):
            self.assertNotIn(value,r.text)

    async def test_missing_feed(self):
        data=(await self.client.get("/api/console")).json()
        self.assertEqual(data["coverage"], {"unavailable":1})
        self.assertEqual(data["top"][0][0],40)

    async def test_invalid_cache(self):
        (self.root/"drop_v4.json").write_text("broken")
        data=(await self.client.get("/api/console")).json()
        self.assertEqual(data["feeds"][0]["state"],"invalid")

    async def test_read_only(self):
        self.assertEqual((await self.client.post("/api/console")).status_code,405)
