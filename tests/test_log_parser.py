import unittest
from collectors.log_parser import parse_log


def event(text):
    return parse_log("2026-12-19T12:37:53.080466+05:30 lab " + text)


class ParserTests(unittest.TestCase):
    def test_cron(self):
        for state in ("opened", "closed"):
            row = event(f"CRON[20725]: pam_unix(cron:session): session {state} for user root(uid=0)")
            self.assertEqual((row["event_type"], row["username"], row["process_id"]),
                             ("session_" + state, "root", 20725))
            self.assertIsNone(row["source_ip"])

    def test_keyring(self):
        row = event("gdm-password]: gkr-pam: unlocked login keyring")
        self.assertEqual((row["service"], row["event_type"], row["process_id"]),
                         ("gdm-password", "keyring_unlocked", None))

    def test_timeout(self):
        row = event("dbus-daemon[715]: [system] Failed to activate service 'org.bluez': timed out (service_start_timeout=25000ms)")
        self.assertEqual(row["event_type"], "service_timeout")

    def test_service_failure(self):
        row = event("dbus-daemon[715]: [system] Failed to activate service 'demo': unavailable")
        self.assertEqual(row["event_type"], "service_failure")

    def test_failed_ssh(self):
        row = event("sshd[2]: Failed password for invalid user demo from 192.0.2.1 port 50000 ssh2")
        self.assertEqual((row["username"], row["source_ip"], row["source_port"], row["event_type"]),
                         ("demo", "192.0.2.1", 50000, "failed_login"))

    def test_ipv6(self):
        row = event("sshd[3]: Accepted publickey for dev from 2001:db8::1 port 51000 ssh2")
        self.assertEqual((row["source_ip"], row["event_type"]), ("2001:db8::1", "successful_login"))

    def test_invalid_endpoint(self):
        row = event("sshd[3]: Accepted password for dev from invalid port 99999 ssh2")
        self.assertIsNone(row["source_port"])
        self.assertIsNone(row["source_ip"])

    def test_pam(self):
        row = event("sudo: pam_unix(sudo:auth): authentication failure; ruser=foo user=demo")
        self.assertEqual((row["event_type"], row["username"]), ("authentication_failure", "demo"))

    def test_unrelated(self):
        self.assertEqual(event("demo: Failed password for x from 192.0.2.1 port 22")["event_type"], "unknown")

    def test_bad_header(self):
        self.assertIsNone(parse_log("broken"))
        self.assertIsNone(parse_log("bad host demo: message"))
