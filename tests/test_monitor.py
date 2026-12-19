import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch
import monitor

LINES = [f"2026-12-19T10:0{i}:00+05:30 lab sshd[55]: Failed password for demo from 192.0.2.10 port 50000 ssh2\n" for i in range(6)]


class MonitorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.log, self.auth, self.net = [Path(temp.name)/name for name in ("auth.log","events.db","network.db")]
        self.log.write_text("".join(LINES[:5]))
        mock = patch.object(monitor.network, "capture", return_value=({}, 0))
        self.capture = mock.start()
        self.addCleanup(mock.stop)

    def tick(self):
        with redirect_stdout(StringIO()):
            return monitor.cycle(self.log, self.auth, self.net)

    def count(self, sql):
        with closing(sqlite3.connect(self.auth)) as db:
            return db.execute(sql).fetchone()[0]

    def test_restart_and_replay(self):
        self.assertEqual(self.tick(), [])
        with closing(sqlite3.connect(self.auth)) as db, db:
            db.execute("DELETE FROM monitor_cursor")
        self.assertEqual(self.tick(), [])
        self.assertEqual(self.count("SELECT count(*) FROM events"), 5)
        self.assertEqual(self.count("SELECT count(*) FROM alerts"), 1)

    def test_partial_line(self):
        self.log.write_text(LINES[0].rstrip())
        self.tick()
        self.assertEqual(self.count("SELECT count(*) FROM events"), 0)
        with self.log.open("a") as f:
            f.write("\n")
        self.tick()
        self.assertEqual(self.count("SELECT count(*) FROM events"), 1)

    def test_rotation(self):
        self.tick()
        self.log.rename(self.log.with_suffix(".old"))
        self.log.write_text(LINES[5])
        self.tick()
        self.assertEqual(self.count("SELECT peak FROM alerts"), 6)

    def test_truncation(self):
        self.tick()
        self.log.write_text(LINES[5])
        self.tick()
        self.assertEqual(self.count("SELECT count(*) FROM events"), 6)

    def test_network_failure(self):
        self.capture.side_effect = RuntimeError("unavailable")
        self.assertEqual(self.tick(), ["TCP"])
        self.assertEqual(self.count("SELECT count(*) FROM alerts"), 1)
        self.assertFalse(self.net.exists())

    def test_auth_failure(self):
        self.log.unlink()
        self.assertEqual(self.tick(), ["Auth","SSH"])
        self.assertTrue(self.net.exists())

    def test_no_change(self):
        self.tick()
        self.assertIn("read=0 ",monitor.import_changes(self.log,self.auth))

    def test_three_cycles(self):
        worker = monitor.cycle
        with patch.object(monitor,"cycle",side_effect=lambda: worker(self.log,self.auth,self.net)), patch("monitor.time.sleep") as delay, redirect_stdout(StringIO()):
            self.assertEqual(monitor.run(5,3), 0)
        self.assertEqual(delay.call_count, 2)
        with closing(sqlite3.connect(self.net)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM snapshots").fetchone()[0],3)
