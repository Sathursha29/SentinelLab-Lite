import sqlite3
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch
from collectors.network_snapshot import capture, match, parse, save, scope, summary


class NetworkTests(unittest.TestCase):
    def test_ipv6(self):
        self.assertEqual(parse("0 0 [::1]:555 [2001:db8::1]:443")[0], {("2001:db8::1", 443): 1})

    def test_scopes(self):
        for ip, label in [("127.0.0.1","loopback"), ("10.0.2.15","private"), ("fc00::1","private"),
                          ("192.0.2.1","special"), ("fe80::1","link_local"), ("1.1.1.1","global")]:
            self.assertEqual(scope(ip), label)

    def test_invalid_rows(self):
        self.assertEqual(parse("broken\n0 0 10.0.0.1:4 bad:443\n0 0 a:b 10.0.0.2:65536")[1], 3)

    def test_empty_and_repeated_snapshot(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        save(db, {}, 0)
        for _ in range(2):
            save(db, {("10.0.0.1",443):2}, 0)
        self.assertEqual(db.execute("SELECT count(*) FROM snapshots").fetchone()[0], 3)
        self.assertEqual(db.execute("SELECT count(*) FROM network_events").fetchone()[0], 2)

    def test_matches(self):
        rows, _ = parse("0 0 a:1 192.0.2.10:443\n0 0 a:2 [::ffff:192.0.2.10]:443")
        self.assertEqual(match(rows, {"192.0.2.10"}), (1, 2))
        with redirect_stdout(StringIO()) as output:
            summary(rows, 0)
        self.assertNotIn("192.0.2.10", output.getvalue())

    @patch("collectors.network_snapshot.subprocess.run")
    def test_empty_warning(self, run):
        run.return_value.stdout = ""
        run.return_value.stderr = "warning"
        with redirect_stdout(StringIO()), self.assertRaises(RuntimeError):
            capture()
