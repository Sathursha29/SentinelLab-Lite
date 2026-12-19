import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from database.import_events import ingest

SAMPLES = [
    "gnome-keyring-daemon[1750]: The Secret Service was already initialized",
    "gnome-keyring-daemon[2118]: discover_other_daemon: 1",
    "gnome-keyring-daemon[2119]: discover_other_daemon: 1",
    "polkitd[729]: Registered Authentication Agent for unix-session:2 (test)",
    "systemd-logind[774]: Session c1 logged out. Waiting for processes to exit.",
    "polkitd[729]: Unregistered Authentication Agent for unix-session:c1 (test)",
    "systemd-logind[774]: Removed session c1.",
    "pkexec[3728]: demo: Executing command [USER=root] [TTY=unknown] [COMMAND=/example]",
    "CRON[7]: pam_unix(cron:session): session opened for user root(uid=0)",
    "CRON[7]: pam_unix(cron:session): session closed for user root",
]
LINES = ["2026-12-19T13:18:07.731391+05:30 lab " + text for text in SAMPLES]


class EventImportTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.db = Path(folder.name) / "test.db"

    def test_replay(self):
        added, skipped, counts = ingest(LINES, self.db)
        self.assertEqual((added, skipped), (10, 0))
        self.assertEqual(counts["keyring_discovery"], 2)
        self.assertNotIn("unknown", counts)
        self.assertEqual(ingest(LINES, self.db)[0], 0)

    def test_actor_and_target(self):
        ingest(LINES, self.db)
        with closing(sqlite3.connect(self.db)) as db:
            row = db.execute("SELECT username,target_user FROM events WHERE event_type='pkexec_command'").fetchone()
            self.assertEqual(row, ("demo", "root"))
            self.assertNotIn("message", [r[1] for r in db.execute("PRAGMA table_info(events)")])

    def test_malformed_and_unknown(self):
        other = LINES[0].replace("gnome-keyring-daemon", "something-else")
        self.assertEqual(ingest(["bad", other], self.db), (1, 1, {"unknown": 1}))
