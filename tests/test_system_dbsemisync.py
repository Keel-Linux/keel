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
                 waiting: int = 0, oldest_ms: int = 0):
        self.held, self.on = held, on
        self.clients, self.waiting = clients, waiting
        self.oldest_ms = oldest_ms
        self.read_only = "0"
        self.dumps: list[str] = []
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
        if argv[-1] == dbsemisync.DUMP_SQL:
            return subprocess.CompletedProcess(
                argv, 0, "".join(f"{one}\n" for one in self.dumps), "")
        out = (f"{self.held}\t{self.on}\t{self.clients}\t{self.waiting}"
               f"\t{self.oldest_ms}\t{self.read_only}\n")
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

    def test_the_fifth_column_is_the_oldest_wait_in_ms(self):
        found = dbsemisync.parse("1\tON\t0\t2\t12345\n")
        self.assertEqual(found.oldest_s, 12.345)
        self.assertEqual(dbsemisync.parse("1\tON\t1\t0").oldest_s, 0.0)

    def test_the_sixth_column_is_read_only(self):
        self.assertFalse(dbsemisync.parse("1\tON\t1\t0\t0\t0").read_only)
        self.assertTrue(dbsemisync.parse("1\tON\t1\t0\t0\t1").read_only)
        self.assertIsNone(dbsemisync.parse("1\tON\t1\t0\t0").read_only)
        self.assertIsNone(dbsemisync.parse("1\tON\t1\t0\t0\tx"))

    def test_a_quiet_holder_costs_one_client(self):
        calls = []
        server = Server(held="1", clients=1)

        def counted(argv, **kwargs):
            calls.append(argv)
            return server(argv, **kwargs)
        with mock.patch("keel.mesh.vip.unconfirmed", return_value=False):
            dbwatch._hold(tempfile.mkdtemp(), dbpair.PairState(
                VIP, "a", "b", "fd00::2", "primary", None), {}, print,
                counted, {})
        self.assertEqual(len(calls), 1)

    def _said(self, server):
        lines = []
        with mock.patch("keel.mesh.vip.unconfirmed", return_value=False):
            dbwatch._hold(tempfile.mkdtemp(), dbpair.PairState(
                VIP, "a", "b", "fd00::2", "primary", None), {},
                lines.append, server, {})
        return lines

    def test_a_round_trip_wait_with_a_replica_says_nothing(self):
        """keel#409, seen on a real pair: each 5 s some commit waits one
        round trip, and "0 s of 10 s" filled the journal 131 times in
        25 min"""
        self.assertEqual(self._said(Server(held="1", waiting=1,
                                           oldest_ms=3000)), [])

    def test_a_wait_of_half_the_fallback_is_said(self):
        lines = self._said(Server(held="1", waiting=1, oldest_ms=6000))
        self.assertEqual(len(lines), 1)
        self.assertIn("6 s of 10 s", lines[0])

    def test_a_wait_with_no_replica_is_said_at_once(self):
        lines = self._said(Server(held="1", clients=0, waiting=1))
        self.assertEqual(len(lines), 1)

    def test_the_question_asks_the_state_of_a_waiting_commit(self):
        self.assertIn(dbsemisync.WAIT_STATE, dbsemisync.SQL)
        self.assertIn("information_schema.PROCESSLIST", dbsemisync.SQL)

    def test_an_answer_that_is_not_four_numbers_is_none(self):
        for text in ("", "1\tON\t1", "1\tON\tx\t0", "1\tON\t1\t",
                     "1\tON\t1\t0\tx", "1\tON\t1\t0\t1\t2"):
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

    def test_the_oldest_held_commit_counts_from_its_own_start(self):
        """keel#409: the first run that sees the wait falls back when the
        server's oldest held commit already waited FALLBACK_S; the run's
        first sight is not the start of the wait"""
        server = Server(held="1", clients=1, waiting=1,
                        oldest_ms=dbsemisync.FALLBACK_S * 1000 + 500)
        held, since = self.hold(server)
        self.assertFalse(held)
        self.assertIsNone(since)
        self.assertEqual(server.sent, [mariadb.SEMI_SYNC_FALLBACK])

    def test_a_steady_load_on_a_healthy_replica_never_falls_back(self):
        """keel#409, seen on a real pair: under a steady load a commit
        waits for one round trip at almost every run, so the start of the
        wait that the runs kept grew to 34 s, and the watch fell back with
        the replica healthy. With a replica connected, only the server's
        oldest waiting commit counts"""
        server = Server(held="1", clients=1, waiting=1, oldest_ms=600)
        held, since = self.hold(server, {"since": self.ago(40),
                                         "at": self.ago(5)})
        self.assertTrue(held)
        self.assertIsNone(since)
        self.assertEqual(server.sent, [])

    def test_the_fallback_makes_a_connected_replica_connect_again(self):
        """keel#409, seen on a real pair: the turn off of the master side
        stops MariaDB's ACK receiver, and a replica that stays connected
        is not read again: the next commits waited 14 s and 7 s and four
        went on with no copy. The fallback ends the replicas' dump
        threads, so each replica connects again and acknowledges"""
        server = Server(held="1", clients=1, waiting=1,
                        oldest_ms=dbsemisync.FALLBACK_S * 1000 + 100)
        server.dumps = ["17", "23"]
        held, _ = self.hold(server)
        self.assertFalse(held)
        self.assertEqual(server.sent[0], mariadb.SEMI_SYNC_FALLBACK)
        self.assertEqual(server.sent[1:], ["KILL CONNECTION 17;\nKILL"
                                           " CONNECTION 23;\n"])

    def test_a_short_wait_of_a_healthy_replica_does_not_fall_back(self):
        server = Server(held="1", clients=1, waiting=1, oldest_ms=3000)
        held, _ = self.hold(server)
        self.assertTrue(held)
        self.assertEqual(server.sent, [])

    def test_the_fallback_wait_is_inside_the_lease(self):
        """The safety is the lease (keel#195): a cut replica stops the
        writes for at most FALLBACK_S + FALLBACK_POLL_S, less than the
        VIP lease's TTL"""
        from keel.mesh import vip
        self.assertLess(dbsemisync.FALLBACK_S + dbsemisync.FALLBACK_POLL_S,
                        vip.TTL)

    def test_a_follow_that_holds_the_lock_stops_the_fallback(self):
        import fcntl
        from keel.system import dbreadonly
        path = os.path.join(self.root, dbreadonly.REPLICATION_LOCK)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            server = Server(held="1", clients=0, oldest_ms=60000)
            # another open file description: flock locks per description
            pid = os.fork()
            if pid == 0:
                held, _ = self.hold(server)
                os._exit(0 if held and server.sent == [] else 1)
            _, status = os.waitpid(pid, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)
        finally:
            os.close(fd)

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


class TestTheFallbackCommand(unittest.TestCase):
    """keel database fallback, what keel-database-fallback.service runs
    every FALLBACK_POLL_S (keel#409): only a writable MariaDB holder"""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.lines: list[str] = []
        os.makedirs(os.path.join(self.root, "var/lib/keel"), exist_ok=True)
        with open(os.path.join(self.root, dbpair.ROLE_FILE), "w") as fob:
            fob.write("role=primary\nreplicates=database\nvip=\n")

    def run_it(self, role="primary", read_only=False, engine="mariadb",
               held=(True, None)):
        pair = dbpair.PairState(VIP, "a", "b", "fd00::2", role, None)
        server = Server(held="1")
        server.read_only = "1" if read_only else "0"
        doc = {"database": {"server": {"engine": engine}}}
        with mock.patch("keel.system.dbwatch.Node") as node, \
                mock.patch("keel.system.dbwatch.dbpair.observe_pair",
                           return_value=pair), \
                mock.patch("keel.system.dbwatch._hold",
                           return_value=held) as hold:
            node.return_value.document.return_value = doc
            code = dbwatch.fallback(self.root, "/spec", self.lines.append,
                                    self.lines.append, server)
        if hold.called:
            # the caller's read goes to the hold: one client a quiet run
            self.assertEqual(hold.call_args.args[-1].read_only, False)
        return code, hold

    def test_a_writable_holder_is_held_and_falls_back(self):
        code, hold = self.run_it()
        self.assertEqual(code, 0)
        hold.assert_called_once()

    def test_a_replica_a_read_only_holder_and_postgresql_do_nothing(self):
        for kwargs in ({"role": "replica"}, {"read_only": True},
                       {"engine": "postgresql"}):
            with self.subTest(**kwargs):
                code, hold = self.run_it(**kwargs)
                self.assertEqual(code, 0)
                hold.assert_not_called()

    def test_a_node_whose_role_file_is_not_primary_reads_nothing_more(self):
        """The service runs on every node of a pair each 5 s: a replica
        or a witness stops at its role file, before the spec is read"""
        os.makedirs(os.path.join(self.root, "var/lib/keel"), exist_ok=True)
        with open(os.path.join(self.root, dbpair.ROLE_FILE), "w") as fob:
            fob.write("role=replica\nreplicates=database\nvip=\n")
        with mock.patch("keel.system.dbwatch.Node") as node:
            code = dbwatch.fallback(self.root, "/spec", self.lines.append,
                                    self.lines.append)
        self.assertEqual(code, 0)
        node.assert_not_called()

    def test_the_loop_runs_each_period_and_lives_through_a_failure(self):
        calls = []

        def once(*args, **kwargs):
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("the server went away")
            return 0
        sleeps = []

        def sleep(seconds):
            sleeps.append(seconds)
            if len(sleeps) == 3:
                raise KeyboardInterrupt
        with mock.patch("keel.system.dbwatch.fallback", side_effect=once):
            with self.assertRaises(KeyboardInterrupt):
                dbwatch.fallback_loop(self.root, "/spec", 5,
                                      self.lines.append, self.lines.append,
                                      sleep=sleep)
        self.assertEqual(len(calls), 3)
        self.assertEqual(sleeps, [5, 5, 5])
        self.assertTrue(any("the server went away" in one
                            for one in self.lines))

    def test_the_start_of_the_wait_is_kept_for_the_watch(self):
        since = dbwatch._stamp(dbwatch._now())
        self.run_it(held=(True, since))
        with open(os.path.join(self.root, dbwatch.STATE)) as fob:
            self.assertEqual(json.load(fob)["since"], since)
        # the end of the wait removes it; a quiet holder writes nothing
        self.run_it(held=(False, None))
        with open(os.path.join(self.root, dbwatch.STATE)) as fob:
            self.assertNotIn("since", json.load(fob))
        os.remove(os.path.join(self.root, dbwatch.STATE))
        self.run_it(held=(True, None))
        self.assertFalse(os.path.exists(os.path.join(self.root,
                                                     dbwatch.STATE)))


if __name__ == "__main__":
    unittest.main()
