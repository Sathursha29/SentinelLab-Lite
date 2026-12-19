import unittest
from detectors.privileged import classify, summarize, SAMPLES


class PrivilegeTests(unittest.TestCase):
    def test_demo(self):
        n, bad, counts = summarize("2026-12-19T10:00:00Z lab " + s for s in SAMPLES)
        self.assertEqual((n, bad, sum(counts.values())), (7, 0, 6))
        self.assertEqual(counts["pkexec_root_command_record"], 1)
        self.assertEqual(counts["sudo_auth_failure"], 1)

    def test_denial_precedes_target(self):
        self.assertEqual(classify("sudo", SAMPLES[1].split(": ", 1)[1]), "sudo_denied_or_failed")

    def test_command_arguments(self):
        label = classify("sudo", "demo : TTY=x ; USER=root ; COMMAND=/bin/echo user NOT in sudoers")
        self.assertEqual(label, "sudo_root_command_record")

    def test_group(self):
        self.assertEqual(classify("usermod", "add 'demo' to group 'vboxsf'"), "other_group_add")
        self.assertEqual(classify("usermod", "add 'demo' to group 'sudo'"), "sudo_group_add")
        self.assertEqual(classify("usermod", "delete 'demo' from group 'sudo'"), "sudo_group_remove")

    def test_session(self):
        text = "pam_unix(sudo:session): session opened for user root(uid=0)"
        self.assertEqual(classify("sudo", text), "sudo_session_record")
        self.assertIsNone(classify("CRON", text))

    def test_summary_privacy(self):
        result = summarize(["broken", "2026-12-19T10:00:00Z lab sudo: private_name : USER=root ; COMMAND=/bin/echo private_arg"])
        self.assertEqual(result[1], 1)
        self.assertNotIn("private", str(result))
