import sqlite3
import unittest
from datetime import datetime, timedelta, timezone
from detectors.ssh_failures import detect


class SSHTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE events(hostname, source_ip, timestamp, service, event_type)")

    def add(self, seconds, host="lab", ip="192.0.2.1", service="sshd", kind="failed_login"):
        stamp = datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds)
        self.db.execute("INSERT INTO events VALUES(?,?,?,?,?)", (host, ip, stamp.isoformat(), service, kind))

    def test_inclusive_boundary(self):
        for t in [300, 10, 20, 0, 150]:
            self.add(t)
        self.assertEqual(detect(self.db)[1][0]["peak"], 5)

    def test_outside_window(self):
        for t in [0, 1, 2, 3, 300.000001]:
            self.add(t)
        self.assertFalse(detect(self.db)[1])

    def test_separate_hosts_and_sources(self):
        for t in range(4):
            self.add(t)
        self.add(10, host="other")
        self.add(11, ip="192.0.2.2")
        self.assertFalse(detect(self.db)[1])

    def test_unrelated(self):
        for t in range(6):
            self.add(t, service="polkit-agent-helper-1", kind="authentication_failure")
            self.add(t, kind="successful_login")
        self.assertEqual(detect(self.db)[0]["ssh_failure_rows"], 0)

    def test_missing_fields(self):
        self.add(0, ip=None)
        self.db.execute("INSERT INTO events VALUES('lab','192.0.2.1','bad','sshd','failed_login')")
        stats, alerts = detect(self.db)
        self.assertEqual((stats["missing_host_or_ip"], stats["invalid_time"], alerts), (1, 1, []))

    def test_peak(self):
        for t in range(9):
            self.add(t, service="sshd-session", ip="2001:db8::1")
        alerts = detect(self.db)[1]
        self.assertEqual([a["peak"] for a in alerts], [9])
