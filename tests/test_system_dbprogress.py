# Copyright (c) 2026 KeelLinux maintainers
"""keel.system.dbprogress: a long step of the database says that it runs
(the Nextcloud seed of 2026-12-09: 19 minutes with no line)"""

import fcntl
import io
import json
import os
import tempfile
import threading
import time
import unittest
from unittest import mock

from keel.system import dbprogress, dbreadonly


class TestAWatchedStep(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.lines: list[str] = []

    def test_it_says_when_it_starts_runs_and_ends(self):
        # Arrange
        written = os.path.join(self.root, "dump.sql")
        seen: list = []

        def call() -> str:
            with open(written, "wb") as fob:
                fob.write(b"x" * 4096)
            seen.append(dbprogress.read(self.root))
            time.sleep(0.25)
            return ""

        # Act
        problem = dbprogress.watched(self.root, "database seed from [h]:1",
                                     "the dump of the primary", call,
                                     written=written, tell=self.lines.append,
                                     beat=0.1)

        # Assert
        self.assertEqual(problem, "")
        self.assertEqual(self.lines[0],
                         "database seed from [h]:1: the dump of the primary"
                         " starts")
        beats = [one for one in self.lines if " runs, " in one]
        self.assertGreaterEqual(len(beats), 1, self.lines)
        self.assertIn("4 KiB written", beats[0])
        self.assertTrue(self.lines[-1].startswith(
            "database seed from [h]:1: the dump of the primary done in"),
            self.lines)
        self.assertTrue(seen[0].startswith(
            "database seed from [h]:1: the dump of the primary, for "),
            seen)

    def test_a_quick_step_says_no_beat(self):
        dbprogress.watched(self.root, "w", "s", lambda: "",
                           tell=self.lines.append, beat=5)
        self.assertEqual(len(self.lines), 2, self.lines)

    def test_a_problem_is_returned_and_said(self):
        problem = dbprogress.watched(self.root, "w", "s", lambda: "refused",
                                     tell=self.lines.append, beat=5)
        self.assertEqual(problem, "refused")
        self.assertTrue(self.lines[-1].startswith("w: s failed in"))

    def test_an_exception_is_raised_again(self):
        def call() -> str:
            raise OSError(28, "No space left on device")

        with self.assertRaises(OSError):
            dbprogress.watched(self.root, "w", "s", call,
                               tell=self.lines.append, beat=5)
        self.assertTrue(self.lines[-1].startswith("w: s failed after"))


class TestTheMark(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()

    def test_nothing_marked_reads_none(self):
        self.assertIsNone(dbprogress.read(self.root))

    def test_a_mark_reads_with_its_age_and_clears(self):
        dbprogress.mark(self.root, "w", "s", 1000.0)
        self.assertEqual(dbprogress.read(self.root, now=1042.4),
                         "w: s, for 42 s")
        dbprogress.clear(self.root)
        self.assertIsNone(dbprogress.read(self.root))

    def test_a_mark_of_a_gone_process_reads_none(self):
        dbprogress.mark(self.root, "w", "s", 1000.0)
        path = os.path.join(self.root, dbprogress.PROGRESS)
        with open(path) as fob:
            found = json.load(fob)
        found["pid"] = 2 ** 22 + 1
        with open(path, "w") as fob:
            json.dump(found, fob)
        self.assertIsNone(dbprogress.read(self.root))

    def test_an_unreadable_mark_reads_none(self):
        path = os.path.join(self.root, dbprogress.PROGRESS)
        os.makedirs(os.path.dirname(path))
        with open(path, "w") as fob:
            fob.write("{")
        self.assertIsNone(dbprogress.read(self.root))

    def test_a_mark_that_cannot_be_written_changes_nothing(self):
        blocker = os.path.join(self.root, "var")
        with open(blocker, "w"):
            pass
        dbprogress.mark(self.root, "w", "s", 1.0)
        self.assertIsNone(dbprogress.read(self.root))
        dbprogress.clear(self.root)

    def test_the_size_of_a_missing_file_is_not_said(self):
        self.assertEqual(dbprogress.size(os.path.join(self.root, "no")), "")
        self.assertEqual(dbprogress.size(None), "")


class TestSay(unittest.TestCase):
    def test_the_journal_always_and_the_terminal_when_there_is_one(self):
        out = io.StringIO()
        out.isatty = lambda: True
        with mock.patch.object(dbprogress.syslog, "syslog") as logged, \
                mock.patch.object(dbprogress.sys, "stderr", out):
            dbprogress.say("a line")
        logged.assert_called_once()
        self.assertEqual(out.getvalue(), "keel: a line\n")

    def test_no_terminal_no_print(self):
        out = io.StringIO()
        with mock.patch.object(dbprogress.syslog, "syslog"), \
                mock.patch.object(dbprogress.sys, "stderr", out):
            dbprogress.say("a line")
        self.assertEqual(out.getvalue(), "")


class TestTheWaitForTheLock(unittest.TestCase):
    def test_a_waiter_says_what_holds_the_lock_and_when_it_is_free(self):
        # Arrange: another descriptor holds the lock, marked as a seed
        root = tempfile.mkdtemp()
        path = os.path.join(root, dbreadonly.REPLICATION_LOCK)
        os.makedirs(os.path.dirname(path))
        holder = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(holder, fcntl.LOCK_EX)
        dbprogress.mark(root, "database seed from [h]:1",
                        "the load of the copy", time.time())
        waiter = os.open(path, os.O_RDWR)
        lines: list[str] = []
        threading.Timer(0.35, lambda: os.close(holder)).start()

        # Act
        with mock.patch.object(dbprogress, "HEARTBEAT_S", 0.1):
            dbreadonly._take(waiter, root, lines.append)
        os.close(waiter)

        # Assert
        self.assertIn("for the lock of the replication: database seed"
                      " from [h]:1: the load of the copy, for", lines[0])
        self.assertTrue(lines[-1].startswith(
            "the lock of the replication is free after"), lines)

    def test_a_free_lock_says_nothing(self):
        root = tempfile.mkdtemp()
        path = os.path.join(root, "lock")
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        lines: list[str] = []
        dbreadonly._take(fd, root, lines.append)
        os.close(fd)
        self.assertEqual(lines, [])


class TestTheSyncLockWaitsForADatabaseStep(unittest.TestCase):
    """keel spec apply in the role hook held the sync lock for 19 minutes
    while it waited for a seed, and the runner's apply gave up after
    LOCK_WAIT with "did not let it go" (2026-12-09)"""

    def hold(self, root: str, seconds: float) -> threading.Event:
        from keel.mesh import sync
        taken = threading.Event()

        def holder():
            with sync.sync_lock(root, 0, "keel spec apply"):
                taken.set()
                time.sleep(seconds)
        threading.Thread(target=holder, daemon=True).start()
        taken.wait(5)
        return taken

    def test_a_marked_step_keeps_the_waiter_waiting_and_is_said(self):
        # Arrange
        from keel.mesh import sync
        root = tempfile.mkdtemp()
        dbprogress.mark(root, "database seed from [h]:1",
                        "the dump of the primary", time.time())
        self.hold(root, 0.6)
        lines: list[str] = []

        # Act: a wait of 0.1 s, longer than that while the step runs
        with mock.patch.object(sync, "LOCK_POLL", 0.05), \
                mock.patch.object(dbprogress, "HEARTBEAT_S", 0.2), \
                sync.sync_lock(root, 0.1, "keel spec apply",
                               say=lines.append) as held:
            pass

        # Assert
        self.assertTrue(held)
        self.assertTrue(lines[0].startswith(
            "keel spec apply waits at most 0.1 s"), lines)
        self.assertIn("on this node meanwhile, database seed from [h]:1:"
                      " the dump of the primary, for", lines[1])

    def test_no_step_and_the_wait_ends_as_before(self):
        from keel.mesh import sync
        root = tempfile.mkdtemp()
        self.hold(root, 1.0)
        with mock.patch.object(sync, "LOCK_POLL", 0.05), \
                sync.sync_lock(root, 0.1, "keel spec apply") as held:
            pass
        self.assertFalse(held)

    def test_the_wait_for_a_step_has_a_bound(self):
        from keel.mesh import sync
        root = tempfile.mkdtemp()
        dbprogress.mark(root, "w", "s", time.time())
        self.hold(root, 1.0)
        with mock.patch.object(sync, "LOCK_POLL", 0.05), \
                mock.patch.object(sync, "SEED_LOCK_WAIT", 0.2), \
                sync.sync_lock(root, 0.1, "keel spec apply") as held:
            pass
        self.assertFalse(held)


if __name__ == "__main__":
    unittest.main()
