# Copyright (c) 2026 KeelLinux maintainers
"""The holder's statement that it commits alone, on the database side
(keel#366): written before the holder empties its synchronous line, and
removed once the standby flushed what the holder acknowledged alone; on
a fake etcd (tests/vip_helpers.py) and a psql that answers positions"""

import os
import subprocess
import tempfile
import unittest
from unittest import mock

from vip_helpers import VIP, FakeKv

from keel.mesh import vipalone
from keel.mesh.etcdclient import EtcdError
from keel.system import dbpgalone

MESH = bytes(range(16)).hex()
OWN = b"own claim"
COUNTER = f"/keel/{MESH}/vip/{VIP}/epoch"


class Positions:
    """psql as the holder answers POSITIONS_SQL: what it wrote, what its
    standby flushed, and the standby's sync_state; `after` answers that
    take effect once the run asked that many times"""

    def __init__(self, written: str = "0/5000000", flushed: str = "",
                 state: str = "sync"):
        self.written = written
        self.flushed = flushed
        self.state = state
        self.fails = False
        self.asked = 0
        self.after: dict[int, dict] = {}

    def __call__(self, argv, **kwargs):
        self.asked += 1
        for key, value in self.after.pop(self.asked, {}).items():
            setattr(self, key, value)
        if self.fails:
            return subprocess.CompletedProcess(argv, 2, b"", b"down")
        out = f"{self.written}\t{self.flushed}\t{self.state}\n".encode()
        return subprocess.CompletedProcess(argv, 0, out, b"")


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


class TestTheStatement(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.root)
        self.kv = FakeKv()
        self.kv.put(COUNTER, OWN)
        self.own = OWN
        for target, value in (
                ("with_etcd", lambda root: True),
                ("_client", lambda root: (self.kv, MESH)),
                ("_own", lambda root, vip: self.own)):
            patcher = mock.patch.object(dbpgalone, target, side_effect=value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def statement(self):
        return vipalone.stated(self.kv, MESH, VIP)[0]

    def marked(self) -> bool:
        return os.path.exists(os.path.join(self.root, dbpgalone.MARK))

    def test_it_is_written_for_the_counter_s_claim(self):
        self.assertEqual(dbpgalone.state(self.root, VIP), "")
        self.assertEqual(self.statement(), OWN)

    def test_a_holder_whose_claim_is_not_the_counter_s_writes_none(self):
        self.own = b"an older claim"
        self.assertIn("another claim", dbpgalone.state(self.root, VIP))
        self.own = None
        self.assertIn("no claim", dbpgalone.state(self.root, VIP))
        self.assertIsNone(self.statement())

    def test_a_cut_holder_writes_none(self):
        self.kv.refuse = "all"
        self.assertIn("etcd did not take it", dbpgalone.state(self.root, VIP))

    def test_settle_writes_a_missing_statement_while_alone(self):
        self.assertEqual(dbpgalone.settle(self.root, VIP, True, Positions()),
                         dbpgalone.STATED_SAID)
        self.assertEqual(self.statement(), OWN)
        self.assertIsNone(dbpgalone.settle(self.root, VIP, True,
                                           Positions()))

    def test_a_new_claim_while_alone_is_stated_again(self):
        """the take-back after a fallback, or the claim after a revoked
        lease: the line is still empty, and the old statement stops
        nothing; the new claim's statement is written"""
        self.kv.put(vipalone.key(MESH, VIP), b"an older claim")
        self.assertEqual(dbpgalone.settle(self.root, VIP, True, Positions()),
                         dbpgalone.STATED_SAID)
        self.assertEqual(self.statement(), OWN)

    def test_a_statement_that_cannot_be_written_brings_the_line_back(self):
        self.kv.put(vipalone.key(MESH, VIP), b"an older claim")
        self.kv.put(COUNTER, b"another claim")
        with mock.patch("keel.system.dbpgfollow.synchronous_again",
                        return_value=("", True)) as again:
            said = dbpgalone.settle(self.root, VIP, True, Positions())
        again.assert_called_once()
        self.assertIn("synchronous line is back", said)
        with mock.patch("keel.system.dbpgfollow.synchronous_again",
                        return_value=("no reload", False)):
            said = dbpgalone.settle(self.root, VIP, True, Positions())
        self.assertIn("no reload", said)
        self.own = None
        with mock.patch("keel.system.dbpgfollow.synchronous_again",
                        return_value=("", True)):
            self.assertIn("no claim", dbpgalone.settle(
                self.root, VIP, True, Positions()))

    def settle(self, run):
        clock = Clock()
        return dbpgalone.settle(self.root, VIP, False, run, clock.sleep,
                                clock)

    def test_the_statement_goes_in_the_run_the_standby_flushed_the_mark(self):
        """the line came back in this run: once the standby is
        synchronous, what is written then is the mark, and the statement
        goes as soon as the standby flushed it (keel pull request 367: a
        failover a few seconds after the line came back waited for
        nothing)"""
        dbpgalone.state(self.root, VIP)
        run = Positions(written="0/5000000", flushed="0/4000000",
                        state="async")
        run.after = {2: {"state": "sync", "written": "0/5000100"},
                     4: {"flushed": "0/5000100", "written": "0/6000000"}}
        self.assertEqual(self.settle(run), dbpgalone.CLEARED_SAID)
        self.assertIsNone(self.statement())
        self.assertFalse(self.marked())

    def test_a_standby_behind_the_mark_keeps_it_for_the_next_run(self):
        dbpgalone.state(self.root, VIP)
        run = Positions(written="0/5000000", flushed="0/4000000")
        self.assertIsNone(self.settle(run))
        self.assertTrue(self.marked())
        self.assertEqual(self.statement(), OWN)
        # the next run: the mark stays the first one
        run.written, run.flushed = "0/7000000", "0/5000000"
        self.assertEqual(self.settle(run), dbpgalone.CLEARED_SAID)

    def test_a_standby_that_is_not_synchronous_sets_no_mark(self):
        dbpgalone.state(self.root, VIP)
        run = Positions(flushed="0/5000000", state="async")
        self.assertIsNone(self.settle(run))
        self.assertFalse(self.marked())
        self.assertEqual(self.statement(), OWN)

    def test_no_standby_streams_keeps_it(self):
        dbpgalone.state(self.root, VIP)
        run = Positions(flushed="", state="")
        self.assertIsNone(self.settle(run))
        self.assertEqual(self.statement(), OWN)

    def test_a_server_that_does_not_answer_keeps_it(self):
        dbpgalone.state(self.root, VIP)
        run = Positions()
        run.fails = True
        self.assertIsNone(self.settle(run))
        self.assertFalse(self.marked())
        self.assertEqual(self.statement(), OWN)

    def test_a_new_statement_starts_its_mark_again(self):
        dbpgalone.state(self.root, VIP)
        self.settle(Positions(flushed="0/1"))
        self.assertTrue(self.marked())
        dbpgalone.state(self.root, VIP)
        self.assertFalse(self.marked())

    def test_an_older_claim_s_statement_is_removed(self):
        self.kv.put(vipalone.key(MESH, VIP), b"an older claim")
        dbpgalone._write(self.root, "0/1")
        self.assertEqual(self.settle(Positions()), dbpgalone.OLD_SAID)
        self.assertIsNone(self.statement())
        self.assertFalse(self.marked())

    def test_no_statement_leaves_no_mark(self):
        dbpgalone._write(self.root, "0/1")
        self.assertIsNone(self.settle(Positions()))
        self.assertFalse(self.marked())

    def test_etcd_away_says_nothing(self):
        self.kv.refuse = "all"
        self.assertIsNone(self.settle(Positions()))

    def test_a_removal_that_lost_the_race_keeps_the_mark(self):
        dbpgalone.state(self.root, VIP)
        run = Positions(written="0/5000000", flushed="0/5000000")
        with mock.patch.object(vipalone, "clear", return_value=False):
            self.assertIsNone(self.settle(run))
        self.assertTrue(self.marked())

    def test_the_question_names_the_pair_s_standby(self):
        self.assertIn("application_name = 'keel'", dbpgalone.POSITIONS_SQL)
        self.assertIn("sync_state", dbpgalone.POSITIONS_SQL)


class TestWithoutEtcd(unittest.TestCase):
    def test_nothing_to_state_or_settle(self):
        root = tempfile.mkdtemp()
        self.assertFalse(dbpgalone.with_etcd(root))
        self.assertEqual(dbpgalone.state(root, VIP), "")
        self.assertIsNone(dbpgalone.settle(root, VIP, True, Positions()))

    def test_the_helpers_read_this_node(self):
        root = tempfile.mkdtemp()
        self.assertIsNone(dbpgalone._own(root, VIP))
        with mock.patch("keel.mesh.vip.read",
                        side_effect=ValueError("damaged")):
            self.assertIsNone(dbpgalone._own(root, VIP))
        with self.assertRaises((EtcdError, ValueError)):
            dbpgalone._client(root)
        with mock.patch("keel.mesh.etcdclient.local"), \
                mock.patch("keel.mesh.identity.read", return_value=None):
            with self.assertRaises(ValueError):
                dbpgalone._client(root)
        with mock.patch("keel.mesh.etcdclient.local"), \
                mock.patch("keel.mesh.identity.read",
                           return_value=bytes(16)):
            self.assertEqual(dbpgalone._client(root)[1], "00" * 16)
        with mock.patch("keel.mesh.etcdstate.cluster",
                        side_effect=ValueError("damaged")):
            self.assertFalse(dbpgalone.with_etcd(root))
        self.assertFalse(dbpgalone.asynchronous(root))
        self.assertIsNone(dbpgalone._positions(
            lambda argv, **kw: subprocess.CompletedProcess(
                argv, 0, b"nothing\n", b"")))
        self.assertEqual(dbpgalone._positions(
            lambda argv, **kw: subprocess.CompletedProcess(
                argv, 0, b"0/1\n", b"")), ("0/1", None, ""))


if __name__ == "__main__":
    unittest.main()
