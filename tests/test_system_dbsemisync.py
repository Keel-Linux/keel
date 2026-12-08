# Copyright (c) 2026 KeelLinux maintainers
"""keel#413: the MariaDB holder's commits wait for the replica, and the
fallback to asynchronous commits is keel database watch's act

In the integrated gate of keel 0.23.159 a holder frozen for 32 s came
back with no replica connected (the other member had promoted), and with
rpl_semi_sync_master_wait_no_slave OFF it acknowledged 7 writes at once
that the new primary never had.
"""

import json
import os
import subprocess
import tempfile
import unittest
from datetime import timedelta
from unittest import mock

from keel.system import dbpair, dbsemisync, dbwatch
from keel.system import dbmariadb as mariadb

VIP = "fd00::ffff:1"


class Server:
    """subprocess.run as the holder's server answers the hold's read"""

    def __init__(self, held: str = "0", on: str = "ON", clients: int = 1,
                 waiting: int = 0):
        self.held, self.on = held, on
        self.clients, self.waiting = clients, waiting
        self.sent: list[str] = []

    def __call__(self, argv, **kwargs):
        stdin = kwargs.get("input")
        if stdin:
            self.sent.append(stdin)
            if "wait_no_slave = ON" in stdin:
                self.held = "1"
            elif "wait_no_slave = OFF" in stdin:
                self.held = "0"
            return subprocess.CompletedProcess(argv, 0, "", "")
        out = f"{self.held}\t{self.on}\t{self.clients}\t{self.waiting}\n"
        return subprocess.CompletedProcess(argv, 0, out, "")


class TestTheRead(unittest.TestCase):
    def test_the_four_columns(self):
        found = dbsemisync.parse("1\tON\t1\t0\n")
        self.assertEqual(found, dbsemisync.Semi(True, True, 1, 0))
        self.assertTrue(found.caught_up())
        self.assertFalse(found.waits())

    def test_held_with_no_replica_waits(self):
        self.assertTrue(dbsemisync.parse("1\tON\t0\t0").waits())
        self.assertTrue(dbsemisync.parse("ON\tON\t1\t2").waits())

    def test_not_held_never_waits_here(self):
        self.assertFalse(dbsemisync.parse("0\tON\t0\t0").waits())

    def test_an_answer_that_is_not_four_numbers_is_none(self):
        for text in ("", "1\tON\t1", "1\tON\tx\t0", "1\tON\t1\t"):
            with self.subTest(text=text):
                self.assertIsNone(dbsemisync.parse(text))


class TestTheHold(unittest.TestCase):
    def test_a_caught_up_replica_engages_it(self):
        server = Server()
        self.assertEqual(dbsemisync.hold(server), dbsemisync.HELD_SAID)
        self.assertEqual(server.sent, [mariadb.SEMI_SYNC_HOLD])

    def test_no_replica_or_held_already_send_nothing(self):
        for server in (Server(clients=0, on="ON"), Server(on="OFF"),
                       Server(held="1")):
            with self.subTest(held=server.held, clients=server.clients):
                self.assertIsNone(dbsemisync.hold(server))
                self.assertEqual(server.sent, [])

    def test_the_hold_never_times_out(self):
        self.assertIn("rpl_semi_sync_master_wait_no_slave = ON",
                      mariadb.SEMI_SYNC_HOLD)
        self.assertIn("rpl_semi_sync_master_timeout = 4294967295",
                      mariadb.SEMI_SYNC_HOLD)


class TestTheFallback(unittest.TestCase):
    """The watch lets a held holder commit alone after FALLBACK_S, only
    while it carries the VIP with no doubt of its lease"""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.pair = dbpair.PairState(VIP, "a", "b", "fd00::2", "primary",
                                     None)
        self.lines: list[str] = []

    def hold(self, server, state=None, carried=True, doubt=False):
        with mock.patch("keel.mesh.vip.unconfirmed", return_value=doubt), \
                mock.patch("keel.system.dbwatch.vipnet.carried",
                           return_value=carried):
            return dbwatch._hold(self.root, self.pair, state or {},
                                 self.lines.append, server, {})

    def ago(self, seconds: float) -> str:
        return dbwatch._stamp(dbwatch._now() - timedelta(seconds=seconds))

    def test_the_first_sight_of_a_wait_starts_its_count(self):
        server = Server(held="1", clients=0)
        held, since = self.hold(server)
        self.assertTrue(held)
        self.assertIsNotNone(since)
        self.assertEqual(server.sent, [])

    def test_after_the_wait_a_holder_that_carries_the_vip_falls_back(self):
        server = Server(held="1", clients=0)
        held, since = self.hold(server, {"since": self.ago(40),
                                         "at": self.ago(30)})
        self.assertFalse(held)
        self.assertIsNone(since)
        self.assertEqual(server.sent, [mariadb.SEMI_SYNC_FALLBACK])
        self.assertTrue(any("fall back" in one for one in self.lines))

    def test_the_fallback_wakes_the_commits_that_wait(self):
        # a waiting commit keeps the longest timeout it began with, and
        # the binary log orders every later commit behind it (CI: 60 s)
        text = mariadb.SEMI_SYNC_FALLBACK
        self.assertTrue(text.startswith(mariadb.SEMI_SYNC_BACK))
        off = text.index("rpl_semi_sync_master_enabled = OFF")
        self.assertLess(off, text.index("rpl_semi_sync_master_enabled = ON"))

    def test_a_holder_without_the_vip_on_the_overlay_never_falls_back(self):
        # the thaw: the kernel took the VIP off when its lifetime ended
        server = Server(held="1", clients=0)
        held, _ = self.hold(server, {"since": self.ago(40),
                                     "at": self.ago(30)}, carried=False)
        self.assertTrue(held)
        self.assertEqual(server.sent, [])
        self.assertTrue(any("does not carry" in one for one in self.lines))

    def test_a_holder_in_doubt_never_falls_back(self):
        server = Server(held="1", clients=0)
        held, _ = self.hold(server, {"since": self.ago(40),
                                     "at": self.ago(30)}, doubt=True)
        self.assertTrue(held)
        self.assertEqual(server.sent, [])

    def test_a_wait_from_before_a_gap_in_the_runs_starts_again(self):
        # a frozen node: its last run was long ago, so the old start of
        # the wait is not counted
        server = Server(held="1", clients=0)
        held, since = self.hold(server, {"since": self.ago(200),
                                         "at": self.ago(120)})
        self.assertTrue(held)
        self.assertEqual(server.sent, [])
        self.assertLess(dbwatch._waited(since), 5)

    def test_a_replica_that_acknowledges_ends_the_wait(self):
        server = Server(held="1", clients=1)
        held, since = self.hold(server, {"since": self.ago(40),
                                         "at": self.ago(30)})
        self.assertTrue(held)
        self.assertIsNone(since)
        self.assertEqual(server.sent, [])

    def test_a_caught_up_replica_is_held_again_after_a_fallback(self):
        server = Server(held="0", clients=1)
        held, _ = self.hold(server)
        self.assertTrue(held)
        self.assertEqual(server.sent, [mariadb.SEMI_SYNC_HOLD])

    def test_a_held_holder_reports_waits_not_a_fallback(self):
        values = {"master": "ON", "clients": "0"}
        self.assertEqual(dbwatch.commits(values, "primary", False, True),
                         dbwatch.WAITS)
        self.assertEqual(dbwatch.commits(values, "primary", False),
                         dbwatch.NO_REPLICA)

    def test_the_watch_keeps_the_start_of_the_wait(self):
        from keel.inspect.dbreading import Reading, Value
        server = Server(held="1", clients=0)
        reading = Reading(role=Value("primary"), read_only=Value(False),
                          semi_sync=Value({"master": "ON", "clients": "0"}))
        with mock.patch("keel.mesh.vip.unconfirmed", return_value=False), \
                mock.patch("keel.system.dbwatch.vipnet.carried",
                           return_value=True), \
                mock.patch("keel.monitor.alerting.alert", return_value=True):
            dbwatch._semi_sync_mariadb(self.root, self.pair, reading,
                                       self.lines.append, print, server, {})
        with open(os.path.join(self.root, dbwatch.STATE)) as fob:
            state = json.load(fob)
        self.assertEqual(state["semi_sync"], dbwatch.WAITS)
        self.assertIn("since", state)


if __name__ == "__main__":
    unittest.main()
