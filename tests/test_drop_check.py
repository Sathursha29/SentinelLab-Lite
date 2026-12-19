import sqlite3
import tempfile
import unittest
from ipaddress import ip_address, ip_network
from pathlib import Path
from unittest.mock import patch
from intelligence import drop_check as mod

DATA = b'{"cidr":"192.0.2.0/24","sblid":"sample"}\n{"type":"metadata","timestamp":123}'

class DropTests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(mod.parse(DATA, 4), ({ip_network("192.0.2.0/24")},123))

    def test_bad_feed(self):
        for data in [b"",b"{}",b"html",DATA.splitlines()[0]]:
            with self.assertRaises(ValueError):
                mod.parse(data, 4)
        with self.assertRaises(ValueError):
            mod.parse(DATA, 6)

    def test_ipv6_overlap(self):
        blocks = {ip_network("2001:db8::/32"), ip_network("2001:db8::/64")}
        self.assertEqual(mod.compare({ip_address("2001:db8::1"):5},blocks),(1,5))

    def test_read(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.execute("CREATE TABLE network_events(peer_ip, scope, socket_count)")
        db.execute("INSERT INTO network_events VALUES ('192.0.2.1','global',2),('192.0.2.1','global',1),('127.0.0.1','loopback',1)")
        self.assertEqual(mod.observations(db),{ip_address("192.0.2.1"):3})

    def test_cache(self):
        with tempfile.TemporaryDirectory() as d, patch.object(mod,"CACHE",Path(d)), patch.object(mod,"urlopen") as request:
            response = request.return_value.__enter__.return_value
            response.geturl.return_value = "https://www.spamhaus.org/drop/drop_v4.json"
            response.read.return_value = DATA
            self.assertEqual(mod.load(4),mod.load(4))
            request.assert_called_once_with(response.geturl.return_value,timeout=20)

    @patch.object(mod,"load",return_value=({ip_network("192.0.2.0/24")},123))
    @patch("builtins.print")
    def test_stale(self,*_):
        with self.assertRaises(ValueError):
            mod.scan({ip_address("192.0.2.1"):1})
