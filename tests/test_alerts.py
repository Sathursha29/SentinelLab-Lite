import sqlite3
import unittest
from database.alerts import SCHEMA, change, scan


class AlertTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE events(hostname,source_ip,timestamp,service,event_type)")
        self.db.execute(SCHEMA)

    def add(self, *minutes, ip="192.0.2.10"):
        for minute in minutes:
            self.db.execute("INSERT INTO events VALUES('lab',?,?,'sshd','failed_login')",
                            (ip, f"2026-12-19T10:{minute:02}:00+05:30"))

    def test_split(self):
        self.add(*range(5), *range(20, 25))
        self.assertEqual(scan(self.db), (2, 0, 0))
        self.assertEqual(scan(self.db), (0, 0, 0))

    def test_distinct_sources(self):
        self.add(*range(4))
        self.add(4, ip="192.0.2.11")
        self.assertEqual(scan(self.db)[0], 0)

    def test_sparse(self):
        self.add(0, 3, 6, 9, 12)
        self.assertEqual(scan(self.db)[0], 0)

    def test_status_and_extension(self):
        self.add(*range(5))
        scan(self.db)
        change(self.db, 1, "resolved")
        scan(self.db)
        self.assertEqual(self.db.execute("SELECT status FROM alerts").fetchone()[0], "resolved")
        self.add(5)
        self.assertEqual(scan(self.db), (0, 1, 0))
        self.assertEqual(self.db.execute("SELECT status,peak FROM alerts").fetchone(), ("open", 6))

    def test_late_row(self):
        self.add(*range(1, 6))
        scan(self.db)
        change(self.db, 1, "investigating")
        self.add(0)
        self.assertEqual(scan(self.db), (0, 1, 0))
        self.assertEqual(self.db.execute("SELECT id,status FROM alerts").fetchall(), [(1,"investigating")])

    def test_bridge(self):
        self.add(*range(5), *range(10,15))
        scan(self.db)
        self.add(7)
        with self.assertRaises(ValueError):
            scan(self.db)

    def test_bad_id(self):
        with self.assertRaises(ValueError):
            change(self.db, 999, "resolved")
