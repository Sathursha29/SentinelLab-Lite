import sqlite3
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from io import StringIO
from intelligence.ip_check import demo, inventory, load_feed, normalize, report


def feed(rows):
    return load_feed(StringIO("ip,source,expires_utc\n" + rows),
                     datetime(2026, 1, 1, tzinfo=timezone.utc))


class IPTests(unittest.TestCase):
    def test_canonical(self):
        self.assertEqual(normalize("2001:db8:0::1"), "2001:db8::1")
        self.assertEqual(normalize("::ffff:192.0.2.1"), "192.0.2.1")

    def test_expiry_boundary(self):
        self.assertEqual(feed("192.0.2.1,x,2026-01-01T00:00:00Z"), ({}, 1))

    def test_duplicate_sources(self):
        active, _ = feed("192.0.2.1,a,2027-01-01T00:00:00Z\n192.0.2.1,b,2027-01-01T00:00:00Z")
        self.assertEqual(active, {"192.0.2.1": {"a", "b"}})

    def test_reject_bad_rows(self):
        for row in ("bad,x,2030-01-01T00:00:00Z", "192.0.2.1,x,2030-01-01", "192.0.2.1,,2030-01-01T00:00:00Z"):
            with self.assertRaises(ValueError):
                feed(row)

    def test_no_coverage(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.execute("CREATE TABLE events(source_ip TEXT)")
        db.execute("INSERT INTO events VALUES(NULL),('bad')")
        self.assertEqual(inventory(db)[1:], (1, 1))
        with redirect_stdout(StringIO()) as out:
            report(db, ({"192.0.2.1": {"test"}}, 0))
        self.assertIn("No comparison possible", out.getvalue())

    def test_demo_counts_only(self):
        with redirect_stdout(StringIO()) as out:
            demo()
        self.assertIn("Matched IPs: 1 | Matching events: 2", out.getvalue())
        self.assertNotIn("192.0.2.10", out.getvalue())
