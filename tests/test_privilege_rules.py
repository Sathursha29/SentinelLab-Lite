import unittest
from detectors.privilege_rules import demo, review


class RuleTests(unittest.TestCase):
    def setUp(self):
        self.lines = list(demo())

    def test_boundary_and_group(self):
        self.assertEqual(review(reversed(self.lines))[1], {
            "sudo_group_add_records": 1, "repeated_denial_host_user_pairs": 1})

    def test_outside(self):
        self.lines[2] = self.lines[2].replace("10:05:00", "10:05:01")
        self.assertFalse(review(self.lines[:3])[1])

    def test_no_mixing(self):
        for old, new in (("lab", "lab2"), ("demo", "other")):
            rows = self.lines[:2] + [self.lines[2].replace(old, new)]
            self.assertFalse(review(rows)[1])

    def test_duplicate(self):
        self.assertFalse(review(self.lines[:1] * 3)[1])

    def test_no_false_denial(self):
        row = self.lines[0].split("demo :")[0]
        lines = [row + "demo : TTY=x ; USER=root ; COMMAND=/bin/echo user NOT in sudoers",
                 row + "pam_unix(sudo:auth): authentication failure; user=demo", self.lines[-1]]
        counts, flags, pending = review(lines)
        self.assertFalse(flags)
        self.assertNotIn("policy_denials", counts)
        self.assertEqual(pending, {"sudo_auth_failure": 1})

    def test_manual_only(self):
        _, flags, pending = review([self.lines[3].replace("'sudo'", "'vboxsf'"),
                                    self.lines[3].split("add ")[0] + "unknown"])
        self.assertFalse(flags)
        self.assertEqual(pending, {"other_group_add": 1, "usermod_other": 1})
