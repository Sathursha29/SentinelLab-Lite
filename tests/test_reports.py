import unittest
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
import httpx
from api import main, report_server as server
from database.alerts import SCHEMA, scan
from database.import_events import ingest


class ReportTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"sentinel.db"
        p=patch.object(main,"DATA",self.path.parent)
        p.start()
        self.addCleanup(p.stop)
        self.client=httpx.AsyncClient(transport=httpx.ASGITransport(app=server.app),base_url="http://127.0.0.1")
        self.addAsyncCleanup(self.client.aclose)

    def seed(self):
        lines=[f"2026-01-01T10:{i:02}:00Z privatehost sshd[2]: Failed password for test from 192.0.2.1 port 42000 ssh2" for i in range(5)]
        for minute,ip in [(19,1),(20,1),(18,2)]:
            lines.append(f"2026-01-01T10:{minute}:00Z privatehost sshd[3]: Accepted publickey for test from 192.0.2.{ip} port 42001 ssh2")
        ingest(lines,self.path)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(SCHEMA)
            scan(db)

    async def test_training(self):
        r=await self.client.get("/review/training/1?state=resolved")
        self.assertEqual((r.json()["status"],r.json()["peak"]),("resolved",12))
        self.assertFalse(self.path.exists())

    async def test_export(self):
        r=await self.client.get("/review/training/2?pdf=true")
        self.assertTrue(r.content.startswith(b"%PDF"))
        self.assertIn("training-2.pdf",r.headers["content-disposition"])

    async def test_missing(self):
        self.assertEqual((await self.client.get("/review/training/9")).status_code,404)

    async def test_override(self):
        self.seed()
        self.assertEqual((await self.client.get("/review/stored/1?state=resolved")).status_code,400)
        self.assertEqual((await self.client.get("/review/stored/1")).json()["status"],"open")

    async def test_correlation(self):
        self.seed()
        r=await self.client.get("/review/stored/1")
        self.assertEqual(r.json()["success_records"],1)
        self.assertNotIn("privatehost",r.text)
        self.assertNotIn("192.0.2.1",r.text)

    async def test_real_pdf(self):
        self.seed()
        r=await self.client.get("/review/stored/1?pdf=true")
        self.assertEqual(r.headers["content-type"],"application/pdf")
        self.assertIn("stored-1.pdf",r.headers["content-disposition"])

    async def test_ui(self):
        self.assertIn("Download PDF",(await self.client.get("/")).text)
        self.assertEqual((await self.client.get("/api/training")).status_code,200)
