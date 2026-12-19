import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import httpx
from api import main,studio
from database.import_events import ingest


class StudioTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'sentinel.db'
        patcher = patch.object(main, 'DATA', self.path.parent)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=studio.app),base_url='http://127.0.0.1')
        self.addAsyncCleanup(self.client.aclose)

    async def test_training(self):
        rows=(await self.client.get('/api/training')).json()['cases']
        self.assertEqual([(r[3],r[5]) for r in rows],[(12,'high'),(6,'medium')])
        self.assertFalse(self.path.exists())

    async def test_unknowns(self):
        ingest([f"2026-12-19T10:00:00Z lab {s}: example" for s in ('sshd','sudo','private-service')],self.path)
        r=await self.client.get('/api/unclassified')
        self.assertEqual(r.json()['total'],3)
        self.assertNotIn('private-service',r.text)

    async def test_routes(self):
        for target in ('/', '/classic', '/docs','/openapi.json'):
            self.assertEqual((await self.client.get(target)).status_code,200)

    async def test_no_write(self):
        self.assertEqual((await self.client.post('/api/training')).status_code,405)

    async def test_health_fallback(self):
        self.assertEqual((await self.client.get('/health')).status_code,503)
