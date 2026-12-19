import sqlite3
import unittest
from unittest.mock import patch
from ipaddress import ip_address, ip_network
from detectors.risk_score import active, intelligence, listed, rank, RULE

A = ip_address("1.1.1.1")
B = ip_address("8.8.8.8")
FEED = {4: {ip_network("1.1.1.1/32")}}


class RiskTests(unittest.TestCase):
    def test_observation_count_does_not_inflate(self):
        self.assertEqual(rank({A: 1}, [], FEED), rank({A: 91}, [], FEED))
        self.assertEqual(rank({A: 1}, [], FEED)[0][0][0], 70)

    def test_no_match(self):
        self.assertEqual(rank({B: 1}, [], FEED)[0], [])

    def test_order_and_bonus(self):
        rows, _ = rank({}, [(1, B, 5), (2, A, 10), (3, B, 10), (4, A, 5)], FEED)
        self.assertEqual([score for score, _ in rows], [90, 70, 60, 40])

    @patch("detectors.risk_score.load", side_effect=OSError)
    def test_unavailable(self, loader):
        feeds = intelligence({A}, 100)
        self.assertEqual(listed(A, feeds), "unavailable")
        self.assertEqual(rank({}, [(1,A,5)], feeds)[0][0][0], 40)

    @patch("detectors.risk_score.load", return_value=(FEED[4], 100))
    def test_stale(self, loader):
        self.assertEqual(intelligence({A}, 100000), {4: None})

    def test_scope(self):
        self.assertEqual(listed(ip_address("10.0.0.1"), FEED), "out_of_scope")

    def test_active_only(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.execute("CREATE TABLE alerts(id, source_ip, peak, alert_type, status)")
        for i, state in enumerate(("resolved", "open", "investigating")):
            db.execute("INSERT INTO alerts VALUES(?,?,?,?,?)", (i, str(A), 5, RULE, state))
        self.assertEqual([x[0] for x in active(db)], [1, 2])
