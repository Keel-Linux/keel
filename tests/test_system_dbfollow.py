# Copyright (c) 2026 KeelLinux maintainers
"""keel database follow and keel database watch (decisions 0020, 0031,
0049), against a server replaced at the subprocess boundary

The pair, the VIP's state and the spec are real (tests/vip_helpers.py);
MariaDB is a runner that answers as 11.8 did on the bench, so every
branch of the follow table runs without a server; the real run is
tests/test_mariadb_netns.py.
"""

import json
import os
import subprocess
import unittest
from unittest import mock

from test_inspect_database import MARIADB_REPLICA_STATUS
from vip_helpers import KEYS, VIP, Pair, address

from keel import exits
from keel.mesh import vippromote
from keel.system import dbfollow, dbpair, dbposition, dbreadonly, dbsecret
from keel.system import dbtls, dbwatch
from keel.system import dbmariadb as mariadb

PRIMARY_SPEC = {"engine": "mariadb", "role": "primary",
                "listen": [address(0), "::1"]}
REPLICA_SPEC = {"engine": "mariadb", "role": "replica",
                "listen": [address(1), "::1"]}


REAL_RUN = subprocess.run


REPLICA_WITH_IO_POS = (
    MARIADB_REPLICA_STATUS.replace("2001:db8:1::10", "{host}")
    + "        Seconds_Behind_Master: 1\n"
    + "         Master_Log_File: b.000002\n"
    + "     Read_Master_Log_Pos: 10\n"
    + "   Relay_Master_Log_File: b.000002\n"
    + "     Exec_Master_Log_Pos: 10\n"
    + "              Gtid_IO_Pos: 0-1-10\n"
    + "          Last_SQL_Error: \n")


class Server:
    """subprocess.run as one MariaDB server answers it: a status, GTID
    positions, what it holds, and what it was sent"""

    def __init__(self, replicating_from: str | None = None,
                 read_only: str = "OFF", schemas: str = "shop\n",
                 binlog_state: str = "0-1-10", binlog_pos: str = "0-1-10",
                 holder_state: str = "0-1-10,0-2-20", holder_pos: str = "",
                 sql_running: str = "Yes", holder_down: bool = False,
                 bypass: str = "'root'@'localhost'\n'admin'@'localhost'\n",
                 dump_fails: bool = False, slave_pos: str = "",
                 log_bin: str = "1", clients: tuple = (),
                 server_id: str | None = None, sql_errno: str = "0",
                 sql_error: str = "", semi_clients: int = 1):
        self.sql_errno, self.sql_error = sql_errno, sql_error
        # keel#413: rpl_semi_sync_master_wait_no_slave, set by what keel
        # sends, and the replicas the hold's read finds
        self.held = "0"
        self.semi_clients = semi_clients
        self.log_bin = log_bin
        # an old primary by default: its binary log is its own writes, so
        # its server id is the one of its newest GTID
        newest = [one for one in binlog_state.split(",") if one]
        self.server_id = server_id or (
            newest[-1].split("-")[1] if newest else "1")
        # the semi-synchronous replicas each status read finds, in turn;
        # one when the turns are used up
        self.clients = list(clients)
        self.replicating_from = replicating_from
        self.read_only = read_only
        self.schemas = schemas
        self.binlog_state, self.binlog_pos = binlog_state, binlog_pos
        self.holder_state, self.holder_pos = holder_state, holder_pos
        self.sql_running = sql_running
        self.holder_down = holder_down
        # keel#417: the I/O thread, and the error that stopped it
        self.io_errno, self.io_error = "0", ""
        # keel#415: the holder's read_only, which a claim whose promotion
        # was refused keeps on while it replicates from this node
        self.holder_read_only = "0"
        self.bypass = bypass
        self.dump_fails = dump_fails
        self.slave_pos = slave_pos
        self.sent: list[str] = []
        self.argv: list[list[str]] = []
        # what was asked or sent, in order
        self.events: list[str] = []

    def status(self) -> str:
        if not self.replicating_from:
            return ""
        return (MARIADB_REPLICA_STATUS.replace("2001:db8:1::10",
                                               self.replicating_from)
                .replace("Slave_SQL_Running: Yes",
                         f"Slave_SQL_Running: {self.sql_running}")
                .replace("Slave_IO_Running: Yes",
                         "Slave_IO_Running: "
                         + ("No" if self.io_errno != "0" else "Yes"))
                + "        Seconds_Behind_Master: 1\n"
                + "         Master_Log_File: b.000002\n"
                + "     Read_Master_Log_Pos: 10\n"
                + "   Relay_Master_Log_File: b.000002\n"
                + "     Exec_Master_Log_Pos: 10\n"
                + f"          Last_SQL_Errno: {self.sql_errno}\n"
                + f"          Last_SQL_Error: {self.sql_error}\n"
                + f"           Last_IO_Errno: {self.io_errno}\n"
                + f"           Last_IO_Error: {self.io_error}\n")

    def __call__(self, argv, **kwargs):
        argv = list(argv)
        if argv[:1] == ["openssl"]:
            # the members' channel signs with openssl: follow asks the
            # other members (keel#154), and this fake is subprocess.run
            # for the whole process
            return REAL_RUN(argv, **kwargs)
        self.argv.append(argv)
        stdin = kwargs.get("input")
        if isinstance(stdin, bytes):
            stdin = stdin.decode()
        if stdin:
            self.sent.append(stdin)
            if "rpl_semi_sync_master_wait_no_slave = ON" in stdin:
                self.held = "1"
            elif "rpl_semi_sync_master_wait_no_slave = OFF" in stdin:
                self.held = "0"
        self.events.append(stdin or argv[-1])
        if argv[0] == "mariadb-dump":
            if self.dump_fails:
                return subprocess.CompletedProcess(argv, 2, b"", b"no room")
            kwargs["stdout"].write(b"-- dump\n-- SET GLOBAL gtid_slave_pos="
                                   b"'0-1-10';\n")
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        if argv[0] == "zstd":
            os.replace(argv[-1], argv[-1] + ".zst")
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        remote = any(one.startswith("--defaults-extra-file") for one in argv)
        asked = argv[-1] if "--execute" in argv else ""
        out = ""
        if remote:
            if self.holder_down:
                return subprocess.CompletedProcess(
                    argv, 1, "" if kwargs.get("text") else b"",
                    "ERROR 2002 cannot connect" if kwargs.get("text")
                    else b"ERROR 2002 cannot connect")
            if "gtid_binlog_state, @@gtid_slave_pos" in asked:
                out = f"{self.holder_state}\t{self.holder_pos}\n"
            elif asked == dbfollow.HOLDER_WRITABLE_SQL:
                out = f"{self.holder_read_only}\n"
            elif "USER_PRIVILEGES" in asked:
                out = "SELECT\nREPLICATION SLAVE\nSHOW VIEW\nEVENT\nTRIGGER\n"
            elif "mysql.user" in asked:
                out = "root\tlocalhost\tN\n"
            else:
                out = "keel:account\n"
        elif "SHOW REPLICA STATUS" in asked:
            out = self.status()
        elif asked == "SELECT @@read_only":
            out = "1\n" if self.read_only == "ON" else "0\n"
        elif asked == "SELECT @@log_bin":
            out = f"{self.log_bin}\n"
        elif asked == dbfollow.OWN_QUESTION[-1]:
            current = ",".join(one for one in (self.binlog_pos,
                                               self.slave_pos) if one)
            out = f"{self.server_id}\t{current}\t{self.slave_pos}\n"
        elif "gtid_binlog_state, @@gtid_slave_pos" in asked:
            out = f"{self.binlog_state}\t{self.slave_pos}\n"
        elif "gtid_binlog_state, @@gtid_binlog_pos" in asked:
            out = f"{self.binlog_state}\t{self.binlog_pos}\n"
        elif "SCHEMATA" in asked:
            out = "information_schema\nmysql\n" + self.schemas
        elif "READ_ONLY ADMIN" in asked:
            out = self.bypass
        elif "mysql.user" in asked:
            out = "root\tlocalhost\nadmin\tlocalhost\n"
        elif "RPL_SEMI_SYNC_MASTER_WAIT_SESSIONS" in asked:
            on = "ON" if self.semi_clients else "OFF"
            out = f"{self.held}\t{on}\t{self.semi_clients}\t0\n"
        elif "Rpl_semi_sync" in asked:
            # the turns are follow's wait (keel#242), not inspect's read
            waits = "yes_tx" not in asked
            clients = self.clients.pop(0) if waits and self.clients else 1
            out = (f"Rpl_semi_sync_master_status\t"
                   f"{'ON' if clients else 'OFF'}\n"
                   f"Rpl_semi_sync_master_clients\t{clients}\n")
        elif "Variable_name IN" in asked:
            out = (f"log_bin\tON\nport\t3306\nserver_id\t1\nwsrep_on\tOFF\n"
                   f"read_only\t{self.read_only}\n")
        elif "SHOW REPLICA HOSTS" in asked:
            out = ""
        elif "Repl_slave_priv" in asked:
            out = f"localhost\n{address(1)}\n"
        elif "@@gtid_binlog_pos, @@gtid_slave_pos" in asked:
            out = f"{self.binlog_pos}\t\t{self.binlog_pos}\t{self.binlog_state}\n"
        elif argv[:2] == ["ss", "-lntH"]:
            out = f"LISTEN 0 80 [{address(1)}]:3306 [::]:*\n"
        if kwargs.get("text"):
            return subprocess.CompletedProcess(argv, 0, out, "")
        return subprocess.CompletedProcess(argv, 0, out.encode(), b"")


class FollowTestCase(Pair):
    def setUp(self):
        super().setUp()
        patcher = mock.patch("keel.system.dbpair.wgkeys.public",
                             side_effect=self.keyed)
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch("keel.inspect.collect.wgkeys.public",
                             side_effect=self.keyed)
        patcher.start()
        self.addCleanup(patcher.stop)

    @staticmethod
    def keyed(path: str):
        for index in range(len(KEYS)):
            if f"/n{index}/" in path:
                return KEYS[index], None
        return None, "no key"

    def pair_nodes(self, claim: int | None = 0,
                   mode: str = "cloud_advanced", etcd: str = "disabled"):
        """A and B paired, their specs declaring the database; A claims
        the VIP, and B's follow sees A as the holder"""
        self.nodes(mode=mode, etcd=etcd)
        for index, server in ((0, PRIMARY_SPEC), (1, REPLICA_SPEC)):
            here = self.all[index]
            doc = here.node.document()
            doc["database"] = {"server": dict(server)}
            here.node.write(doc)
            dbsecret.keep(here.root, "pw")
            binary = os.path.join(here.root, "usr/sbin/mariadbd")
            os.makedirs(os.path.dirname(binary), exist_ok=True)
            with open(binary, "w"):
                pass
            for relative in ("var/tmp", "var/lib/mysql"):
                os.makedirs(os.path.join(here.root, relative), exist_ok=True)
            for name in (dbtls.CA, dbtls.CERT, dbtls.KEY, dbtls.CRL):
                target = os.path.join(here.root, name)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with open(target, "w") as fob:
                    fob.write("x")
        if claim is not None:
            vippromote.promote(self.all[claim], False,
                               self.said[claim].append)

    def follow(self, index: int, server: Server, confirmed: bool = False,
               live: bool = True, wait: float = 0.0,
               nothing_without_vip: bool = False) -> dbfollow.Followed:
        here = self.all[index]
        found = dbfollow.Followed()
        found.nothing_without_vip = nothing_without_vip
        with mock.patch("keel.inspect.constants.ROOT_DEFAULT", here.root), \
                mock.patch("keel.inspect.collect.paths.ROOT_DEFAULT",
                           here.root), \
                mock.patch("keel.system.dbstate.paths.ROOT_DEFAULT",
                           here.root), \
                mock.patch("keel.inspect.collect.subprocess.run", server), \
                mock.patch("keel.system.dbready.ready", return_value=""), \
                mock.patch("keel.system.dbready.enabled",
                           return_value="enabled"), \
                mock.patch("keel.system.dbseed.subprocess.run", server), \
                mock.patch("keel.system.dbreadonly.subprocess.run", server), \
                mock.patch.object(self.all[index].node, "overlay",
                                  wraps=self.all[index].node.overlay), \
                mock.patch.object(dbfollow, "_here", return_value=here):
            # _here: this node on the fixture's members' channel, never
            # the real network (keel#154: follow asks the other members)
            dbfollow.follow(here.root, here.node.path, confirmed, found,
                            runner=server, output=self.nets[index].output,
                            wait=wait, sleep=self.sleep)
        return found

    def role_file(self, index: int) -> str:
        try:
            with open(os.path.join(self.all[index].root,
                                   dbpair.ROLE_FILE)) as fob:
                return fob.read()
        except FileNotFoundError:
            return ""


class TestThePrimary(FollowTestCase):
    def test_a_writable_server_that_holds_the_vip_is_left_alone(self):
        self.pair_nodes()
        found = self.follow(0, Server())
        self.assertIsNone(found.problem, found.lines)
        self.assertIn("unchanged (the primary, writable)", found.lines)
        self.assertIn("primary", self.role_file(0))
        # the drop-in keeps the server read only at its next boot too:
        # a crashed old primary takes no write before follow runs
        with open(os.path.join(self.all[0].root, mariadb.ROLE_DROPIN)) as f:
            self.assertIn("read_only = ON", f.read())

    def test_a_read_only_holder_is_made_writable(self):
        self.pair_nodes()
        server = Server(read_only="ON")
        found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn("SET GLOBAL read_only = OFF;\n", server.sent)
        self.assertEqual(server.argv[-1][:4], ["runuser", "-u", "mysql", "--"])

    def test_a_restarted_holder_takes_no_write_before_its_replica_is_back(
            self):
        # keel#242: the primary's server killed and started again while it
        # holds the VIP. Writable before the replica reconnects, it
        # acknowledged a commit with no copy (wait_no_slave OFF)
        self.pair_nodes()
        server = Server(read_only="ON", clients=(0, 0, 0, 1))
        found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        semi = [i for i, one in enumerate(server.events)
                if one == dbfollow.SEMI_SYNC_QUESTION[-1]]
        off = server.events.index("SET GLOBAL read_only = OFF;\n")
        # four reads, the last one found the replica back, and only then
        # read_only went off
        self.assertEqual(len(semi), 4, server.events)
        self.assertGreater(off, semi[-1])
        self.assertNotIn(dbfollow.NO_REPLICA.format(
            wait=dbfollow.REPLICA_WAIT), found.lines)

    def test_a_holder_whose_replica_stays_away_takes_writes_after_the_wait(
            self):
        self.pair_nodes()
        turns = int(dbfollow.REPLICA_WAIT / dbfollow.REPLICA_POLL) + 1
        server = Server(read_only="ON", clients=(0,) * turns)
        started = self.monotonic()
        found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn("SET GLOBAL read_only = OFF;\n", server.sent)
        self.assertIn(dbfollow.NO_REPLICA.format(wait=dbfollow.REPLICA_WAIT),
                      found.lines)
        self.assertGreaterEqual(self.monotonic() - started,
                                dbfollow.REPLICA_WAIT)

    def test_a_holder_that_takes_writes_alone_ends_the_hold_first(self):
        """keel#426: after the wait for the replica, the holder takes
        writes alone, as it says. The hold of keel#413 (wait_no_slave ON,
        the longest timeout) is ended before read_only goes off; kept, a
        commit waited until the watch's fallback, 60 s or more"""
        self.pair_nodes()
        turns = int(dbfollow.REPLICA_WAIT / dbfollow.REPLICA_POLL) + 1
        server = Server(read_only="ON", clients=(0,) * turns)
        found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn(mariadb.SEMI_SYNC_FALLBACK, server.sent)
        self.assertLess(server.sent.index(mariadb.SEMI_SYNC_FALLBACK),
                        server.sent.index("SET GLOBAL read_only = OFF;\n"))

    def test_a_holder_whose_replica_is_back_keeps_the_hold(self):
        self.pair_nodes()
        server = Server(read_only="ON", clients=(0, 1))
        found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn("SET GLOBAL read_only = OFF;\n", server.sent)
        self.assertNotIn(mariadb.SEMI_SYNC_FALLBACK, server.sent)

    def test_a_holder_that_took_its_claim_back_takes_writes(self):
        """keel#360 on MariaDB: the old holder, fenced on its own claim,
        found the other member behind it (its writes are errant there)
        and stayed read only and unconnected. The VIP controller took the
        claim back: this node holds every write, so it is made writable
        after the wait for a replica, which has no full copy to give"""
        self.pair_nodes()
        dbfollow._write(self.all[0].root, dbfollow.DIVERGED, json.dumps(
            {"errant": ["0-1-25"], "holder": address(1)}) + "\n", 0o644)
        dbfollow._write(self.all[0].root, dbpair.ROLE_FILE,
                        dbpair.role_text("replica", VIP), 0o644)
        turns = int(dbfollow.REPLICA_WAIT / dbfollow.REPLICA_POLL) + 1
        server = Server(read_only="ON", clients=(0,) * turns,
                        binlog_state="0-1-25", binlog_pos="0-1-25")
        found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn("SET GLOBAL read_only = OFF;\n", server.sent)
        self.assertFalse(any("CHANGE MASTER" in one for one in server.sent))
        self.assertIsNone(dbfollow.diverged(self.all[0].root))
        self.assertIn("primary", self.role_file(0))

    def test_a_holder_that_lost_the_vip_while_it_waited_stays_read_only(self):
        self.pair_nodes()
        turns = int(dbfollow.REPLICA_WAIT / dbfollow.REPLICA_POLL) + 1
        server = Server(read_only="ON", clients=(0,) * turns)
        with mock.patch.object(dbfollow, "_proven",
                               side_effect=[True, False, False]):
            found = self.follow(0, server)
        self.assertNotIn("SET GLOBAL read_only = OFF;\n", server.sent)
        self.assertTrue(any("not proven" in one for one in found.lines),
                        found.lines)

    def test_a_lagging_replica_that_takes_the_vip_stays_read_only(self):
        """keel#271, the case K1: the holder left 27978, this node has
        10, and it stays a replica: it goes on receiving, and no write
        is taken. The next watch's follow gives the same answer"""
        self.pair_nodes()
        server = Server(replicating_from=address(1), read_only="ON",
                        holder_down=True, binlog_state="0-1-10",
                        slave_pos="0-1-10")
        record = dbposition.Record("0-1-27978", False, "other")
        with mock.patch.object(dbposition, "with_etcd", return_value=True), \
                mock.patch.object(dbposition, "read_record",
                                  return_value=record), \
                mock.patch("keel.monitor.alerting.alert",
                           return_value=True) as alerted:
            for _ in range(2):
                found = self.follow(0, server)
                self.assertIn("27968", found.problem)
                self.assertFalse(any("drained and promoted" in one
                                     for one in found.lines))
        self.assertEqual(alerted.call_count, 1)
        self.assertNotIn("SET GLOBAL read_only = OFF;\n", server.sent)
        self.assertFalse(any("STOP SLAVE" in one for one in server.events))
        self.assertFalse(os.path.exists(os.path.join(
            self.all[0].root, dbpair.ROLE_FILE)))

    def test_the_record_and_the_own_position_are_asked_together(self):
        """keel#271's check is on the path of every promote: the read of
        the record in etcd (a round trip to the leader over the overlay)
        and the read of this server's position run at the same time, not
        one after the other (test_mariadb_netns: 0.5 to 1.9 s on CI)"""
        import threading
        self.pair_nodes()
        server = Server(replicating_from=address(1), read_only="ON",
                        binlog_state="0-1-10", slave_pos="0-1-10")
        record = dbposition.Record("0-1-10", False, "other")
        asked = threading.Event()
        overlapped = []
        original = server.__call__

        def answering(argv, **kwargs):
            if argv[-1] == dbfollow.APPLIED_QUESTION[-1]:
                overlapped.append(asked.wait(2))
            return original(argv, **kwargs)

        def reading(here, vip):
            asked.set()
            return record
        with mock.patch.object(dbposition, "with_etcd", return_value=True), \
                mock.patch.object(dbposition, "read_record",
                                  side_effect=reading):
            found = self.follow(0, answering)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn("drained and promoted", " ".join(found.lines))
        self.assertEqual(overlapped, [True])

    def test_the_record_is_read_while_the_server_is_observed(self):
        """The read of the record in etcd starts before the server is
        observed, not after: on the 250 ms link it took 0.4 to 1.6 s,
        and the observation 0.5 s, both between the VIP landing on this
        node and its first write (test_mariadb_netns, the unplanned
        write downtime: 5.09 s against the budget of 5 s, keel#148). The
        record is final by then: the old primary turned read only at its
        doubt, before its lease expired and this node could claim"""
        import threading
        self.pair_nodes()
        server = Server(replicating_from=address(1), read_only="ON",
                        binlog_state="0-1-10", slave_pos="0-1-10")
        record = dbposition.Record("0-1-10", False, "other")
        reading_started = threading.Event()
        before_observe = []
        observe = dbfollow.observe_database

        def observing(*args, **kwargs):
            before_observe.append(reading_started.wait(2))
            return observe(*args, **kwargs)

        def reading(here, vip):
            reading_started.set()
            return record
        with mock.patch.object(dbposition, "with_etcd", return_value=True), \
                mock.patch.object(dbposition, "read_record",
                                  side_effect=reading) as read, \
                mock.patch.object(dbfollow, "observe_database",
                                  side_effect=observing):
            found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn("drained and promoted", " ".join(found.lines))
        self.assertEqual(before_observe, [True])
        self.assertEqual(read.call_count, 1)

    def test_a_replica_reads_no_record(self):
        """The record is read ahead only for a node whose newest claim
        is its own: a replica's follow asks etcd nothing for it"""
        self.pair_nodes()
        server = Server(replicating_from=address(0), read_only="ON")
        with mock.patch.object(dbposition, "with_etcd", return_value=True), \
                mock.patch.object(dbposition, "read_record") as read:
            self.follow(1, server)
        read.assert_not_called()

    def test_the_primary_already_reads_no_record_ahead(self):
        """A holder whose last follow recorded it the primary is not
        promoted again: its follow does not start the read"""
        self.pair_nodes()
        root = self.all[0].root
        path = os.path.join(root, dbpair.ROLE_FILE)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fob:
            fob.write(dbpair.role_text("primary", VIP))
        server = Server(read_only="OFF")
        with mock.patch.object(dbposition, "with_etcd", return_value=True), \
                mock.patch.object(dbposition, "read_record") as read:
            found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        read.assert_not_called()

    def test_a_read_only_holder_that_lacks_the_other_s_writes_stays_so(self):
        """keel#287: the other member held the VIP and took writes; this
        node, an old primary that replicates from nobody and has not
        rejoined, took the VIP back. It lacks what the other member
        logged, so it stays read only: it is not made writable after
        the wait for a replica"""
        self.pair_nodes()
        turns = int(dbfollow.REPLICA_WAIT / dbfollow.REPLICA_POLL) + 1
        server = Server(read_only="ON", clients=(0,) * turns,
                        binlog_state="0-1-10", binlog_pos="0-1-10",
                        holder_state="0-1-10,0-2-40")
        record = dbposition.Record("0-1-10,0-2-38", False,
                                   self.all[1].own_key())
        with mock.patch.object(dbposition, "with_etcd", return_value=True), \
                mock.patch.object(dbposition, "read_record",
                                  return_value=record), \
                mock.patch("keel.monitor.alerting.alert",
                           return_value=True):
            found = self.follow(0, server)
        self.assertNotIn("SET GLOBAL read_only = OFF;\n", server.sent)
        self.assertIsNotNone(found.problem, found.lines)
        self.assertIn("30", found.problem)

    def test_a_read_only_holder_whose_own_record_is_alone_takes_writes(self):
        """keel#360 after a fallback: the record is this node's own (it
        committed alone, then took its claim back) and the other member
        does not answer. Its own record proves nothing is missing here,
        so the take-back is not stopped"""
        self.pair_nodes()
        turns = int(dbfollow.REPLICA_WAIT / dbfollow.REPLICA_POLL) + 1
        server = Server(read_only="ON", clients=(0,) * turns,
                        binlog_state="0-1-25", binlog_pos="0-1-25",
                        holder_down=True)
        record = dbposition.Record("0-1-24", True, self.all[0].own_key())
        with mock.patch.object(dbposition, "with_etcd", return_value=True), \
                mock.patch.object(dbposition, "read_record",
                                  return_value=record):
            found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn("SET GLOBAL read_only = OFF;\n", server.sent)

    def test_a_read_only_holder_that_lacks_nothing_takes_writes(self):
        """The record of the other member, and this node holds all of
        it: writable after the wait, as before keel#287"""
        self.pair_nodes()
        turns = int(dbfollow.REPLICA_WAIT / dbfollow.REPLICA_POLL) + 1
        server = Server(read_only="ON", clients=(0,) * turns,
                        binlog_state="0-1-10,0-2-40", binlog_pos="0-2-40")
        record = dbposition.Record("0-1-10,0-2-38", False,
                                   self.all[1].own_key())
        with mock.patch.object(dbposition, "with_etcd", return_value=True), \
                mock.patch.object(dbposition, "read_record",
                                  return_value=record):
            found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn("SET GLOBAL read_only = OFF;\n", server.sent)

    def test_the_operator_s_act_takes_the_lagging_replica_to_writes(self):
        self.pair_nodes()
        server = Server(replicating_from=address(1), read_only="ON",
                        holder_down=True, binlog_state="0-1-10")
        record = dbposition.Record("0-1-27978", False, "other")
        with mock.patch.object(dbposition, "with_etcd", return_value=True), \
                mock.patch.object(dbposition, "read_record",
                                  return_value=record), \
                dbposition.accepting(self.all[0].root):
            found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn("accepted", " ".join(found.lines))
        self.assertIn("drained and promoted", " ".join(found.lines))

    def test_a_replica_that_received_all_of_it_is_promoted(self):
        """What was received counts: the drain applies it next"""
        self.pair_nodes()
        server = Server(replicating_from=address(1), read_only="ON",
                        binlog_state="0-1-5", slave_pos="0-1-5")
        record = dbposition.Record("0-1-10", False, "other")
        with mock.patch.object(dbposition, "with_etcd", return_value=True), \
                mock.patch.object(dbposition, "read_record",
                                  return_value=record), \
                mock.patch.object(Server, "status",
                                  lambda this: REPLICA_WITH_IO_POS.format(
                                      host=address(1))):
            found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn("drained and promoted", " ".join(found.lines))

    def test_a_replica_that_takes_the_vip_is_drained_and_promoted(self):
        self.pair_nodes()
        server = Server(replicating_from=address(1), read_only="ON")
        with open(os.path.join(self.all[0].root, "x"), "w"):
            pass
        found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn("drained and promoted", " ".join(found.lines))
        self.assertIn("STOP SLAVE IO_THREAD", [one[-1] for one in
                                               server.argv])
        # writable once drained, the primary forgotten after
        sent = "".join(server.sent)
        self.assertLess(sent.index("read_only = OFF"),
                        sent.index("RESET SLAVE ALL"))

    def test_the_privilege_goes_back_to_what_the_replica_took_it_from(self):
        self.pair_nodes()
        record = os.path.join(self.all[0].root, dbfollow.dbreadonly.RECORD)
        os.makedirs(os.path.dirname(record), exist_ok=True)
        with open(record, "w") as fob:
            fob.write("root\tlocalhost\nadmin\tlocalhost\n")
        server = Server()
        found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertTrue(any("GRANT READ_ONLY ADMIN ON *.* TO"
                            " 'root'@'localhost'" in one
                            for one in server.sent))
        self.assertFalse(os.path.exists(record))


class TestThePromoteOfAnOldPrimary(FollowTestCase):
    """keel#287: `keel vip promote` on an old primary that has not
    rejoined the holder refuses while it lacks the holder's writes"""

    def refusal(self, index: int, server: Server, gone: bool = False):
        here = self.all[index]
        with mock.patch("keel.inspect.constants.ROOT_DEFAULT", here.root), \
                mock.patch("keel.inspect.collect.paths.ROOT_DEFAULT",
                           here.root), \
                mock.patch("keel.system.dbstate.paths.ROOT_DEFAULT",
                           here.root), \
                mock.patch("keel.inspect.collect.subprocess.run", server), \
                mock.patch("keel.system.dbready.ready", return_value=""), \
                mock.patch("keel.system.dbready.enabled",
                           return_value="enabled"), \
                mock.patch("keel.system.dbseed.subprocess.run", server):
            return dbfollow.promote_refusal(here, here.node.document(), gone,
                                            runner=server)

    def test_an_old_primary_that_lacks_the_holder_s_writes_is_refused(self):
        self.pair_nodes(claim=1)
        server = Server(read_only="ON", binlog_state="0-1-10",
                        binlog_pos="0-1-10", holder_state="0-1-10,0-2-40")
        refusal = self.refusal(0, server)
        self.assertIsNotNone(refusal)
        self.assertIn("lacks 30 transaction(s)", refusal)
        self.assertIn("keel#287", refusal)

    def test_the_refusal_stops_keel_vip_promote(self):
        self.pair_nodes(claim=1)
        said: list[str] = []
        with mock.patch.object(dbfollow, "promote_refusal",
                               return_value="lacks writes (keel#287)"):
            code = vippromote.promote(self.all[0], False, said.append)
        self.assertEqual(code, exits.MESH_REFUSED)
        self.assertIn("lacks writes (keel#287)", said)

    def test_an_old_primary_that_holds_everything_is_not_refused(self):
        self.pair_nodes(claim=1)
        server = Server(read_only="ON", binlog_state="0-1-10,0-2-40",
                        binlog_pos="0-2-40", holder_state="0-1-10,0-2-40")
        self.assertIsNone(self.refusal(0, server))

    def test_a_replica_that_streams_is_not_refused(self):
        """A planned promote of a healthy replica: the release and the
        drain give it what is in flight"""
        self.pair_nodes(claim=1)
        server = Server(replicating_from=address(1), read_only="ON",
                        binlog_state="0-1-10", slave_pos="0-2-39",
                        holder_state="0-1-10,0-2-40")
        self.assertIsNone(self.refusal(0, server))

    def test_old_primary_gone_and_the_accepted_loss_are_not_refused(self):
        self.pair_nodes(claim=1)
        server = Server(read_only="ON", binlog_state="0-1-10",
                        holder_state="0-1-10,0-2-40")
        self.assertIsNone(self.refusal(0, server, gone=True))
        with dbposition.accepting(self.all[0].root):
            self.assertIsNone(self.refusal(0, server))

    def test_with_the_holder_down_the_record_of_the_other_decides(self):
        self.pair_nodes(claim=1)
        server = Server(read_only="ON", binlog_state="0-1-10",
                        holder_down=True)
        record = dbposition.Record("0-1-10,0-2-38", False,
                                   self.all[1].own_key())
        with mock.patch.object(dbposition, "with_etcd", return_value=True), \
                mock.patch.object(dbposition, "read_record",
                                  return_value=record):
            refusal = self.refusal(0, server)
        self.assertIn("lacks 28 transaction(s)", refusal or "")
        own = dbposition.Record("0-1-10,0-2-38", False,
                                self.all[0].own_key())
        with mock.patch.object(dbposition, "with_etcd", return_value=True), \
                mock.patch.object(dbposition, "read_record",
                                  return_value=own):
            self.assertIsNone(self.refusal(0, server))

    def test_a_writable_holder_is_not_refused(self):
        self.pair_nodes(claim=0)
        server = Server(read_only="OFF", holder_state="0-1-10,0-2-40")
        self.assertIsNone(self.refusal(0, server))


class TestTheReplica(FollowTestCase):
    def test_a_server_with_no_binary_log_is_not_seeded_yet(self):
        # keel#202: the follow that the VIP's promotion starts on the
        # replica runs before keel spec apply writes the pair's
        # configuration. A copy loaded then cannot carry the binary log
        # history of the primary, which the old primary needs to rejoin.
        # The apply seeds it after the restart that turns the log on.
        self.pair_nodes()
        server = Server(schemas="", log_bin="0")
        found = self.follow(1, server)
        self.assertIsNone(found.problem, found.lines)
        joined = "\n".join(found.lines)
        self.assertIn("binary log", joined)
        self.assertNotIn("seeded from", joined)
        self.assertFalse(any(one[0] == "mariadb-dump" for one in server.argv))
        self.assertFalse(any("CHANGE MASTER" in one for one in server.sent))

    def test_a_fresh_server_is_made_read_only_locked_and_seeded(self):
        self.pair_nodes()
        server = Server(schemas="")
        found = self.follow(1, server)
        self.assertIsNone(found.problem, found.lines)
        joined = "\n".join(found.lines)
        self.assertIn("set read_only ON", joined)
        self.assertIn(f"seeded from [{address(0)}]:3306", joined)
        self.assertTrue(any("REVOKE READ_ONLY ADMIN ON *.* FROM"
                            " 'root'@'localhost'" in one
                            for one in server.sent))
        change = next(one for one in server.sent if "CHANGE MASTER" in one)
        self.assertIn(f"MASTER_HOST='{address(0)}'", change)
        self.assertIn("MASTER_SSL=1", change)
        self.assertIn("MASTER_SSL_VERIFY_SERVER_CERT=1", change)
        self.assertIn("role=replica", self.role_file(1))
        with open(os.path.join(self.all[1].root, mariadb.ROLE_DROPIN)) as f:
            self.assertIn("read_only = ON", f.read())
        dump = next(one for one in server.argv if one[0] == "mariadb-dump")
        self.assertTrue(any(one.startswith("--defaults-extra-file")
                            for one in dump))

    def test_a_replica_of_the_holder_is_left_alone(self):
        self.pair_nodes()
        found = self.follow(1, Server(replicating_from=address(0),
                                      read_only="ON"))
        self.assertIsNone(found.problem, found.lines)
        self.assertIn(f"unchanged (a replica of [{address(0)}]:3306)",
                      found.lines)

    def test_an_old_primary_with_nothing_errant_rejoins_by_gtid(self):
        self.pair_nodes()
        server = Server(read_only="OFF", binlog_state="0-2-20",
                        binlog_pos="0-2-20", holder_state="0-1-5,0-2-20")
        found = self.follow(1, server)
        self.assertIsNone(found.problem, found.lines)
        joined = "\n".join(found.lines)
        self.assertIn("a dump of what this node holds is kept at", joined)
        self.assertIn("rejoined: no errant GTID", joined)
        change = next(one for one in server.sent if "CHANGE MASTER" in one)
        self.assertIn("SET GLOBAL gtid_slave_pos = '0-2-20';", change)
        self.assertIn(f"MASTER_HOST='{address(0)}'", change)
        kept = os.listdir(os.path.join(self.all[1].root, dbfollow.BACKUPS))
        self.assertTrue(kept[0].startswith("rejoin-"), kept)
        self.assertIsNone(dbfollow.diverged(self.all[1].root))

    def errant_after_power_off(self, alone: bool = False,
                               sample_age: float = 1.0,
                               errant_server: str = "2",
                               sample: bool = True,
                               timeout_ms: int | None = 30000,
                               holder_read_only: str = "0"):
        """The old primary B (server id 2) logged 0-2-25 that the holder
        lacks (D10 of the real test of keel#387: a power-off under
        writes). Its last local position sample is `sample_age` s older
        than its newest binary log write"""
        import time as clock
        self.pair_nodes()
        root = self.all[1].root
        binlog = os.path.join(root, "var/lib/mysql",
                              f"{mariadb.BINLOG}.000002")
        os.makedirs(os.path.dirname(binlog), exist_ok=True)
        with open(binlog, "w") as fob:
            fob.write("x")
        written = clock.time() - 100
        os.utime(binlog, (written, written))
        if sample:
            path = os.path.join(root, dbposition.LOCAL_SAMPLE)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fob:
                json.dump({"at": written - sample_age, "alone": alone,
                           "position": "0-2-24", "timeout_ms": timeout_ms},
                          fob)
        server = Server(binlog_state=f"0-{errant_server}-25",
                        binlog_pos=f"0-{errant_server}-25",
                        holder_state="0-1-5,0-2-20", server_id="2")
        server.holder_read_only = holder_read_only
        with mock.patch.object(dbfollow, "_seed") as seeded, \
                mock.patch("keel.monitor.alerting.alert",
                           return_value=True) as alerted:
            found = self.follow(1, server)
        return found, seeded, alerted

    def test_an_errant_tail_never_acknowledged_is_reseeded(self):
        """D10: the last sample before the power-off had a replica and
        semi-synchronous commits, so every write the node acknowledged
        had the replica's ACK, and the errant tail was never
        acknowledged: the node reseeds itself, its dump kept"""
        found, seeded, alerted = self.errant_after_power_off()
        self.assertIsNone(found.problem, found.lines)
        self.assertEqual(seeded.call_count, 1)
        self.assertIsNone(dbfollow.diverged(self.all[1].root))
        self.assertEqual(alerted.call_count, 1)
        self.assertIn("rejoin-", alerted.call_args.args[3])
        self.assertIn("never acknowledged", alerted.call_args.args[3])

    def test_a_holder_that_is_not_writable_yet_is_not_copied(self):
        """keel#415: the peer claimed, its promotion was refused, and it
        replicated from this node again. A reseed then dropped this
        node's databases and loaded a dump of its own replica: no copy
        is taken until the holder is writable, and nothing is changed"""
        found, seeded, _ = self.errant_after_power_off(holder_read_only="1")
        seeded.assert_not_called()
        self.assertIn("not writable", found.problem)
        self.assertIn("keel#415", found.problem)
        self.assertIsNone(dbfollow.diverged(self.all[1].root))

    def test_a_holder_whose_read_only_cannot_be_read_is_not_copied(self):
        found, seeded, _ = self.errant_after_power_off(holder_read_only="")
        seeded.assert_not_called()
        self.assertIn("not writable", found.problem)

    def test_an_errant_tail_of_a_node_that_committed_alone_is_refused(self):
        found, seeded, alerted = self.errant_after_power_off(alone=True)
        seeded.assert_not_called()
        self.assertIn("diverged", found.problem)
        self.assertIn("rejoin-", alerted.call_args.args[3])

    def test_an_old_sample_does_not_prove_the_tail(self):
        found, seeded, _ = self.errant_after_power_off(sample_age=60.0)
        seeded.assert_not_called()
        self.assertIn("diverged", found.problem)

    def test_a_timeout_shorter_than_the_window_does_not_prove_it(self):
        """a fallback, and a write acknowledged alone, can come after the
        timeout: with one shorter than the window it can fit in it"""
        found, seeded, _ = self.errant_after_power_off(timeout_ms=5000)
        seeded.assert_not_called()
        self.assertIn("diverged", found.problem)

    def test_a_sample_with_no_timeout_does_not_prove_it(self):
        found, seeded, _ = self.errant_after_power_off(timeout_ms=None)
        seeded.assert_not_called()
        self.assertIn("diverged", found.problem)

    def test_no_sample_does_not_prove_the_tail(self):
        found, seeded, _ = self.errant_after_power_off(sample=False)
        seeded.assert_not_called()
        self.assertIn("diverged", found.problem)

    def test_errant_writes_of_another_server_are_refused(self):
        found, seeded, _ = self.errant_after_power_off(errant_server="7")
        seeded.assert_not_called()
        self.assertIn("diverged", found.problem)

    def test_an_old_primary_with_errant_gtids_stays_read_only_and_alerts(
            self):
        self.pair_nodes()
        server = Server(binlog_state="0-2-25", binlog_pos="0-2-25",
                        holder_state="0-1-5,0-2-20")
        with mock.patch("keel.monitor.alerting.alert",
                        return_value=True) as alerted:
            found = self.follow(1, server)
        self.assertIn("diverged", found.problem)
        self.assertIn("domain 0, server id 2, up to sequence 25",
                      found.problem)
        self.assertFalse(any("CHANGE MASTER" in one for one in server.sent))
        self.assertTrue(any("read_only = ON" in one for one in server.sent))
        recorded = dbfollow.diverged(self.all[1].root)
        self.assertEqual(recorded["errant"], ["0-2-25"])
        self.assertEqual(recorded["holder"], address(0))
        self.assertEqual(alerted.call_count, 1)
        self.assertIn("stays read only", alerted.call_args.args[2])
        # a second run alerts no more, and the status and inspect see it
        with mock.patch("keel.monitor.alerting.alert") as alerted:
            self.follow(1, server)
        alerted.assert_not_called()
        from keel.inspect import collect
        # the second run refreshed the record's "at" (it is when the
        # divergence was last seen, keel#129): what stays stable is what
        # the record says, not when it last said it
        seen = collect.divergence(collect.Tree(self.all[1].root))
        self.assertEqual({key: seen[key] for key in ("errant", "holder")},
                         {key: recorded[key] for key in ("errant", "holder")})

    def test_confirmed_the_errant_node_is_reseeded_after_a_dump(self):
        self.pair_nodes()
        server = Server(binlog_state="0-2-25", holder_state="0-2-20")
        found = self.follow(1, server, confirmed=True)
        self.assertIsNone(found.problem, found.lines)
        joined = "\n".join(found.lines)
        self.assertIn("errant GTID(s) discarded", joined)
        self.assertIn("seeded from", joined)
        self.assertTrue(any("DROP DATABASE IF EXISTS `shop`" in one
                            for one in server.sent))

    def test_a_diverged_node_dumps_once_and_not_at_each_run(self):
        # 223 files, 246 MB in 2.5 hours on a real node (keel 0.23.68):
        # the watch runs follow every 30 s, and a read-only node's GTID
        # state does not change, so the dump it has still holds all of it
        self.pair_nodes()
        server = Server(binlog_state="0-2-25", binlog_pos="0-2-25",
                        holder_state="0-1-5,0-2-20")
        with mock.patch("keel.monitor.alerting.alert", return_value=True):
            for _ in range(3):
                found = self.follow(1, server)
        self.assertIn("diverged", found.problem)
        self.assertEqual(sum(one[0] == "mariadb-dump"
                             for one in server.argv), 1)
        kept = os.listdir(os.path.join(self.all[1].root, dbfollow.BACKUPS))
        self.assertEqual(len(kept), 1, kept)
        self.assertIn("is kept at", "\n".join(found.lines))

    def test_a_node_with_a_new_gtid_state_is_dumped_again(self):
        self.pair_nodes()
        with mock.patch("keel.monitor.alerting.alert", return_value=True):
            first = Server(binlog_state="0-2-25", binlog_pos="0-2-25",
                           holder_state="0-1-5,0-2-20")
            self.follow(1, first)
            later = Server(binlog_state="0-2-26", binlog_pos="0-2-26",
                           holder_state="0-1-5,0-2-20")
            self.follow(1, later)
        self.assertEqual(sum(one[0] == "mariadb-dump"
                             for one in later.argv), 1)

    def test_a_kept_dump_that_was_deleted_is_made_again(self):
        self.pair_nodes()
        server = Server(binlog_state="0-2-25", binlog_pos="0-2-25",
                        holder_state="0-1-5,0-2-20")
        with mock.patch("keel.monitor.alerting.alert", return_value=True):
            self.follow(1, server)
            where = os.path.join(self.all[1].root, dbfollow.BACKUPS)
            for name in os.listdir(where):
                os.remove(os.path.join(where, name))
            self.follow(1, server)
        self.assertEqual(sum(one[0] == "mariadb-dump"
                             for one in server.argv), 2)

    def test_an_unreadable_record_of_the_kept_dump_reads_as_none(self):
        self.pair_nodes()
        root = self.all[1].root
        path = os.path.join(root, dbfollow.REJOIN_DUMP)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fob:
            fob.write("not json")
        self.assertIsNone(dbfollow._kept_dump(root, "0-2-25"))
        with open(path, "w") as fob:
            fob.write("[1]")
        self.assertIsNone(dbfollow._kept_dump(root, "0-2-25"))

    def test_a_disk_with_no_room_keeps_no_dump_and_stops_the_rejoin(self):
        self.pair_nodes()
        server = Server(read_only="OFF", binlog_state="0-2-20",
                        binlog_pos="0-2-20", holder_state="0-1-5,0-2-20")
        with mock.patch("keel.system.dbdump.rejoin_guard",
                        return_value=("no room here", None)):
            found = self.follow(1, server)
        self.assertIn("no room here", found.problem)
        self.assertFalse(any(one[0] == "mariadb-dump" for one in server.argv))
        self.assertFalse(any("CHANGE MASTER" in one for one in server.sent))

    def test_a_dump_that_cannot_be_kept_stops_the_rejoin(self):
        self.pair_nodes()
        server = Server(dump_fails=True)
        found = self.follow(1, server)
        self.assertIn("not kept", found.problem)
        self.assertFalse(any("CHANGE MASTER" in one for one in server.sent))

    def test_a_holder_that_does_not_answer_changes_nothing(self):
        self.pair_nodes()
        found = self.follow(1, Server(holder_down=True))
        self.assertIn("did not answer its GTID state", found.problem)

    def test_a_stopped_sql_thread_waits_for_the_operator(self):
        self.pair_nodes()
        found = self.follow(1, Server(replicating_from=address(0),
                                      sql_running="No"))
        self.assertIn("SQL thread stopped", found.problem)

    def test_the_holder_syncs_its_binary_log_before_it_takes_writes(self):
        """keel#387: sync_binlog 1 before read_only goes off"""
        self.pair_nodes()
        server = Server(read_only="ON")
        found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        durable = server.sent.index(mariadb.HOLDER_DURABLE)
        self.assertLess(durable,
                        server.sent.index("SET GLOBAL read_only = OFF;\n"))

    def test_a_replica_s_drain_does_not_sync_each_event_it_applies(self):
        """keel#387: sync_binlog 1 goes in the client of read_only OFF,
        after the drain (dbreadonly.promote's before_writes)"""
        self.pair_nodes()
        with mock.patch.object(dbfollow.dbreadonly, "promote",
                               return_value=None) as promote:
            found = self.follow(0, Server(replicating_from=address(1),
                                          read_only="ON"))
        self.assertIsNone(found.problem, found.lines)
        self.assertEqual(promote.call_args.kwargs["before_writes"],
                         mariadb.HOLDER_DURABLE)

    def test_an_old_holder_s_held_commits_are_woken_as_a_replica(self):
        """keel#413, the real F8 run on 0.23.161: the old holder's held
        INSERT waited for an ACK 498 s after it became a replica, its
        client gone, and the reseed's DROP DATABASE waited 458 s for its
        metadata lock. A timeout set again does not wake a commit that
        already waits: semi-synchronous replication is turned off and on,
        after read_only and the kill of the clients"""
        self.pair_nodes()
        server = Server(replicating_from=address(0), read_only="ON")
        server.held = "1"
        found = self.follow(1, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertTrue(any(mariadb.SEMI_SYNC_FALLBACK in one
                            for one in server.sent), server.sent)
        self.assertEqual(server.held, "0")
        self.assertIn("keel#413", "\n".join(found.lines))

    def test_a_replica_that_holds_nothing_is_not_toggled(self):
        self.pair_nodes()
        server = Server(replicating_from=address(0), read_only="ON")
        found = self.follow(1, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertFalse(any("rpl_semi_sync_master_enabled = OFF" in one
                             for one in server.sent), server.sent)

    def test_the_replica_does_not_sync_its_binary_log_each_apply(self):
        """keel#387: the replica's apply with sync_binlog 1 lagged 401 s"""
        self.pair_nodes()
        server = Server(replicating_from=address(0), read_only="ON")
        found = self.follow(1, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn(mariadb.REPLICA_DURABLE, server.sent)
        self.assertNotIn(mariadb.HOLDER_DURABLE, server.sent)

    def rejoined_then_stopped(self, errno: str, holder: str | None = None
                              ) -> tuple[Server, dbfollow.Followed, mock.Mock,
                                         mock.Mock]:
        """An old primary rejoined by GTID, then its SQL thread stopped
        on `errno` (keel#387)"""
        self.pair_nodes()
        first = Server(read_only="OFF", binlog_state="0-2-20",
                       binlog_pos="0-2-20", holder_state="0-1-5,0-2-20")
        found = self.follow(1, first)
        self.assertIn("rejoined: no errant GTID", "\n".join(found.lines))
        if holder is not None:
            record = os.path.join(self.all[1].root, dbfollow.REJOINED)
            with open(record) as fob:
                data = json.load(fob)
            data["holder"] = holder
            with open(record, "w") as fob:
                json.dump(data, fob)
        server = Server(replicating_from=address(0), read_only="ON",
                        sql_running="No", sql_errno=errno,
                        sql_error=f"Could not execute Write_rows_v1 event;"
                        f" error {errno}", binlog_state="0-2-20,0-1-21",
                        binlog_pos="0-1-21", holder_state="0-1-5,0-2-20")
        with mock.patch.object(dbfollow, "_seed") as seeded, \
                mock.patch("keel.monitor.alerting.alert",
                           return_value=True) as alerted:
            found = self.follow(1, server)
        return server, found, seeded, alerted

    def test_a_duplicate_key_right_after_the_rejoin_reseeds_it(self):
        """keel#387: the old primary's binary log lost its tail in a
        crash (sync_binlog 0) while InnoDB kept the commits; the replay
        of the holder's events stopped on a duplicate key, and a person
        had to reseed it. The dump of the rejoin holds what this node
        had, so it is reseeded from the holder with no person"""
        server, found, seeded, alerted = self.rejoined_then_stopped("1062")
        self.assertIsNone(found.problem, found.lines)
        self.assertEqual(seeded.call_count, 1)
        self.assertEqual(seeded.call_args.args[1], address(0))
        self.assertEqual(seeded.call_args.args[4], ("shop",))
        joined = "\n".join(found.lines)
        self.assertIn("keel#387", joined)
        self.assertIn("rejoin-", joined)
        self.assertEqual(alerted.call_count, 1)
        self.assertIn("reseeded", alerted.call_args.args[2])
        # the dump of the rejoin is the one kept: no second dump
        self.assertFalse(any(one[0] == "mariadb-dump" for one in server.argv))

    def lost_position(self, confirmed: bool):
        """keel#417: a replica of the holder whose I/O thread stopped on
        error 1236: its position is not in the holder's binary log (the
        holder's log restarted at a reseed), the SQL thread runs"""
        self.pair_nodes()
        server = Server(replicating_from=address(0), read_only="ON",
                        binlog_state="0-1-5,0-2-20", binlog_pos="0-2-20",
                        holder_state="0-1-5,0-2-20")
        server.io_errno = "1236"
        server.io_error = ("Got fatal error 1236 from master when reading"
                           " data from binary log: 'Error: connecting slave"
                           " requested to start from GTID 0-2-21, which is"
                           " not in the master's binlog'")
        with mock.patch.object(dbfollow, "_seed") as seeded:
            found = self.follow(1, server, confirmed=confirmed)
        return server, found, seeded

    def test_a_replica_whose_position_is_lost_is_not_unchanged(self):
        _, found, seeded = self.lost_position(confirmed=False)
        seeded.assert_not_called()
        self.assertIn("1236", found.problem or "", found.lines)
        self.assertIn("--destroy-local-database", found.problem)
        self.assertIn("keel#417", found.problem)

    def test_confirmed_a_replica_whose_position_is_lost_is_reseeded(self):
        """the operator's act: --destroy-local-database copies the holder
        again; before keel#417 it returned at once with no change"""
        _, found, seeded = self.lost_position(confirmed=True)
        self.assertIsNone(found.problem, found.lines)
        self.assertEqual(seeded.call_count, 1)
        self.assertEqual(seeded.call_args.args[1], address(0))
        self.assertIn("rejoin-", "\n".join(found.lines))

    def test_a_missing_row_right_after_the_rejoin_reseeds_it(self):
        _, found, seeded, _ = self.rejoined_then_stopped("1032")
        self.assertIsNone(found.problem, found.lines)
        self.assertEqual(seeded.call_count, 1)

    def test_another_error_after_the_rejoin_waits_for_the_operator(self):
        _, found, seeded, _ = self.rejoined_then_stopped("1146")
        seeded.assert_not_called()
        self.assertIn("SQL thread stopped", found.problem)

    def test_a_rejoin_of_another_holder_does_not_reseed(self):
        _, found, seeded, _ = self.rejoined_then_stopped(
            "1062", holder="2001:db8::99")
        seeded.assert_not_called()
        self.assertIn("SQL thread stopped", found.problem)

    def test_a_duplicate_key_with_no_rejoin_waits_for_the_operator(self):
        self.pair_nodes()
        with mock.patch.object(dbfollow, "_seed") as seeded:
            found = self.follow(1, Server(replicating_from=address(0),
                                          sql_running="No",
                                          sql_errno="1062"))
        seeded.assert_not_called()
        self.assertIn("SQL thread stopped", found.problem)

    def test_without_the_certificate_or_the_credential_nothing_follows(self):
        self.pair_nodes()
        os.remove(os.path.join(self.all[1].root, dbtls.KEY))
        found = self.follow(1, Server(schemas=""))
        self.assertIn("certificate is not in place", found.problem)

    def test_a_node_with_no_vip_that_asks_for_it_has_nothing_to_follow(self):
        """keel#211: the command and the unit are not a failure there; a
        spec apply that declares a role still refuses (above)"""
        self.nodes(vips=(None, None), paired=False)
        found = self.follow(2, Server(), nothing_without_vip=True)
        self.assertIsNone(found.problem, found.lines)
        self.assertTrue(any("nothing to follow" in line
                            for line in found.lines), found.lines)

    def test_a_node_in_no_pair_or_with_no_claim_says_so(self):
        self.nodes(vips=(None, None), paired=False)
        found = self.follow(2, Server())
        self.assertIn("declares no appliance.vip", found.problem)
        self.pair_nodes(claim=None)
        # no claim on a paired node: the declared primary is not proven,
        # so it stays read only until a claim is (keel#104)
        server = Server()
        found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn("SET GLOBAL read_only = ON;\n", server.sent)
        self.assertIn("holds no claim", "\n".join(found.lines))
        self.assertNotIn("role=primary", self.role_file(0))

    def test_followed_is_the_effects_face_of_follow(self):
        self.pair_nodes()
        here = self.all[0]
        with mock.patch.object(dbfollow, "follow") as inner:
            self.assertIsNone(dbfollow.followed(here.root, here.node.path))
        inner.assert_called_once()


class TestTheFirstPairing(FollowTestCase):
    """The replica of a cloud mode at its first pairing holds the schemas
    of its own first boot: the application's hooks ran before the role was
    known, with sql_log_bin=0. It never replicated and logged no write of
    its own, so it holds nothing the holder lacks (0049): it is seeded
    from the holder, its first-boot schemas dumped first (0020). Found on
    the real pair 9386/9387, 2026-11-06: rejoined by GTID instead, it kept
    its own WordPress and never got the primary's"""

    FIRST_BOOT = "wordpress\nkeel_check\n"

    def first(self, **changes) -> Server:
        values = {"schemas": self.FIRST_BOOT, "binlog_state": "",
                  "binlog_pos": "", "server_id": "1347191389",
                  "holder_state": "0-901478219-4",
                  "holder_pos": ""}
        values.update(changes)
        return Server(**values)

    def dumps(self) -> list[str]:
        where = os.path.join(self.all[1].root, dbfollow.BACKUPS)
        return sorted(os.listdir(where)) if os.path.isdir(where) else []

    def assert_nothing_dropped(self, server: Server) -> None:
        self.assertFalse(any("DROP DATABASE" in one for one in server.sent),
                         server.sent)

    def test_a_first_pairing_dumps_the_first_boot_schemas_and_seeds(self):
        self.pair_nodes(mode="cloud_simple")
        server = self.first()
        found = self.follow(1, server)
        self.assertIsNone(found.problem, found.lines)
        joined = "\n".join(found.lines)
        self.assertNotIn("rejoined", joined)
        self.assertIn(f"seeded from [{address(0)}]:3306", joined)
        self.assertIn("first pairing", joined)
        for schema in ("wordpress", "keel_check"):
            self.assertTrue(any(f"DROP DATABASE IF EXISTS `{schema}`" in one
                                for one in server.sent), server.sent)
        kept = self.dumps()
        self.assertEqual(len(kept), 1, kept)
        self.assertTrue(kept[0].startswith("first-boot-schemas-"), kept)
        path = os.path.join(self.all[1].root, dbfollow.BACKUPS, kept[0])
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertIn(path, joined)
        # the local dump (its last option --triggers) was taken before
        # anything was dropped
        self.assertLess(server.events.index("--triggers"),
                        next(i for i, one in enumerate(server.events)
                             if "DROP DATABASE" in one))

    def test_the_journal_says_where_the_first_boot_dump_is(self):
        # keel spec apply's output goes to the console of the first boot,
        # and the journal had no line of the seed (BR2 9357, 0.23.84)
        self.pair_nodes(mode="cloud_simple")
        with mock.patch.object(dbfollow.syslog, "syslog") as logged:
            found = self.follow(1, self.first())
        self.assertIsNone(found.problem, found.lines)
        # the seed's own progress lines are notices (keel.system.dbprogress)
        (priority, message), = [
            one.args for one in logged.call_args_list
            if one.args[0] == dbfollow.syslog.LOG_WARNING]
        kept = os.path.join(self.all[1].root, dbfollow.BACKUPS,
                            self.dumps()[0])
        self.assertIn(kept, message)
        self.assertIn("wordpress, keel_check", message)

    def test_cloud_advanced_is_a_cloud_mode_too(self):
        self.pair_nodes(mode="cloud_advanced")
        server = self.first()
        found = self.follow(1, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn("seeded from", "\n".join(found.lines))

    def test_a_node_that_logged_writes_of_its_own_is_never_dropped(self):
        self.pair_nodes(mode="cloud_simple")
        server = self.first(binlog_state="0-1347191389-3",
                            binlog_pos="0-1347191389-3",
                            holder_state="0-1347191389-3,0-901478219-4")
        found = self.follow(1, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn("rejoined: no errant GTID", "\n".join(found.lines))
        self.assert_nothing_dropped(server)

    def test_a_node_with_errant_writes_of_its_own_stays_diverged(self):
        self.pair_nodes(mode="cloud_simple")
        server = self.first(binlog_state="0-1347191389-3",
                            binlog_pos="0-1347191389-3")
        with mock.patch("keel.monitor.alerting.alert", return_value=True):
            found = self.follow(1, server)
        self.assertIn("diverged", found.problem)
        self.assert_nothing_dropped(server)
        self.assertFalse(any("CHANGE MASTER" in one for one in server.sent))

    def test_errant_gtids_of_another_server_id_are_not_dropped(self):
        # the packaged server_id of a first boot (keel.system.dbready):
        # writes it logged are not this server id's, and still errant
        self.pair_nodes(mode="cloud_simple")
        server = self.first(binlog_state="0-1-7", binlog_pos="0-1-7")
        with mock.patch("keel.monitor.alerting.alert", return_value=True):
            found = self.follow(1, server)
        self.assertIn("diverged", found.problem)
        self.assert_nothing_dropped(server)

    def test_a_node_that_replicated_before_rejoins_by_gtid(self):
        self.pair_nodes(mode="cloud_simple")
        server = self.first(binlog_state="0-901478219-3",
                            binlog_pos="0-901478219-3",
                            slave_pos="0-901478219-3")
        found = self.follow(1, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn("rejoined: no errant GTID", "\n".join(found.lines))
        self.assert_nothing_dropped(server)

    def test_a_simple_installation_is_never_dropped(self):
        self.pair_nodes(mode="cloud_simple")
        here = self.all[1]
        doc = here.node.document()
        doc["installation"]["mode"] = "simple"
        here.node.write(doc)
        server = self.first()
        found = self.follow(1, server)
        self.assertIn("rejoined", "\n".join(found.lines))
        self.assert_nothing_dropped(server)

    def test_a_server_with_no_binary_log_waits_and_drops_nothing(self):
        self.pair_nodes(mode="cloud_simple")
        server = self.first(log_bin="0")
        found = self.follow(1, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn(dbfollow.WAITS_FOR_BINARY_LOG, found.lines)
        self.assert_nothing_dropped(server)
        self.assertFalse(any("CHANGE MASTER" in one for one in server.sent))
        # the next follow, once the log is on, still seeds: the dump the
        # first run kept is used, not taken again
        later = self.first()
        found = self.follow(1, later)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn("seeded from", "\n".join(found.lines))
        self.assertEqual(len(self.dumps()), 1, self.dumps())

    def test_a_server_id_that_cannot_be_read_rejoins_as_before(self):
        self.pair_nodes(mode="cloud_simple")
        server = self.first(server_id="not a number")
        found = self.follow(1, server)
        self.assertIn("rejoined", "\n".join(found.lines))
        self.assert_nothing_dropped(server)

    def test_a_dump_that_cannot_be_kept_drops_nothing(self):
        self.pair_nodes(mode="cloud_simple")
        server = self.first(dump_fails=True)
        found = self.follow(1, server)
        self.assertIn("not kept", found.problem)
        self.assert_nothing_dropped(server)

    def test_the_first_pairing_rule(self):
        first = dbfollow._first_pairing
        doc = {"installation": {"mode": "cloud_simple"}}
        self.assertTrue(first(doc, "7\t\t\n", ""))
        self.assertFalse(first({"installation": {}}, "7\t\t\n", ""))
        self.assertFalse(first({}, "7\t\t\n", ""))
        self.assertFalse(first(doc, None, ""))
        self.assertFalse(first(doc, "7\t\t\n", "0-7-1"))
        self.assertFalse(first(doc, "7\t0-7-1\t\n", ""))
        self.assertFalse(first(doc, "7\t0-1-1\t0-1-1\n", "0-1-1"))
        self.assertFalse(first(doc, "7\tjunk\t\n", ""))
        self.assertFalse(first(doc, "7\n", ""))
        self.assertTrue(first(doc, "7\t\t\n", "0-1-3"))


class FailingServer(Server):
    """A Server whose answer to one question is an error"""

    def __init__(self, failing: str, **values):
        super().__init__(**values)
        self.failing = failing

    def __call__(self, argv, **kwargs):
        argv = list(argv)
        asked = argv[-1] if "--execute" in argv else ""
        stdin = kwargs.get("input") or ""
        if self.failing and (self.failing in asked or self.failing in stdin
                             or argv[:1] == [self.failing]):
            self.argv.append(argv)
            if stdin:
                self.sent.append(stdin)
            empty = "" if kwargs.get("text") else b""
            error = "ERROR 1 failed" if kwargs.get("text") else b"no"
            return subprocess.CompletedProcess(argv, 1, empty, error)
        return super().__call__(argv, **kwargs)


class TestTheRejoinsErrors(FollowTestCase):
    """Each error of the rejoin stops it and changes nothing"""

    OLD_PRIMARY = {"read_only": "OFF", "binlog_state": "0-2-20",
                   "binlog_pos": "0-2-20", "holder_state": "0-1-5,0-2-20"}

    def test_a_gtid_state_that_cannot_be_read_changes_nothing(self):
        self.pair_nodes()
        server = FailingServer("gtid_binlog_state, @@gtid_binlog_pos",
                               **self.OLD_PRIMARY)
        found = self.follow(1, server)
        self.assertIn("GTID state could not be read", found.problem)
        self.assertFalse(any("CHANGE MASTER" in one for one in server.sent))

    def test_a_holder_gtid_state_that_is_no_gtid_changes_nothing(self):
        self.pair_nodes()
        values = dict(self.OLD_PRIMARY, holder_state="junk")
        found = self.follow(1, Server(**values))
        self.assertIn("a GTID state could not be read", found.problem)

    def test_a_change_master_that_fails_is_said(self):
        self.pair_nodes()
        server = FailingServer("CHANGE MASTER", **self.OLD_PRIMARY)
        found = self.follow(1, server)
        self.assertIn("failed", found.problem)
        self.assertNotIn("rejoined", "\n".join(found.lines))

    def test_a_zstd_that_fails_keeps_the_plain_dump(self):
        self.pair_nodes()
        server = FailingServer("zstd", **self.OLD_PRIMARY)
        found = self.follow(1, server)
        self.assertIsNone(found.problem, found.lines)
        kept = os.listdir(os.path.join(self.all[1].root, dbfollow.BACKUPS))
        self.assertTrue(kept[0].endswith(".sql"), kept)

    def test_a_backup_directory_that_cannot_be_made_keeps_no_dump(self):
        self.pair_nodes()
        with mock.patch("keel.system.dbfollow.os.makedirs",
                        side_effect=PermissionError(13, "Permission denied")):
            self.assertEqual(dbfollow._dump(self.all[1].root, Server()),
                             "not kept (Permission denied)")

    def test_a_dump_that_cannot_be_run_keeps_no_dump(self):
        self.pair_nodes()

        def runner(argv, **kwargs):
            raise OSError(2, "No such file or directory")
        self.assertEqual(dbfollow._dump(self.all[1].root, runner),
                         "not kept (No such file or directory)")


class TestTheRefusals(FollowTestCase):
    """What follow refuses on, each said once"""

    def test_a_fence_that_fails_is_said(self):
        self.pair_nodes()
        with mock.patch.object(dbfollow.dbreadonly, "fence",
                               return_value="kill failed"):
            found = self.follow(1, Server(schemas=""))
        self.assertIn("kill failed", found.problem)

    def test_a_lock_that_fails_is_said(self):
        self.pair_nodes()
        with mock.patch.object(dbfollow.dbreadonly, "lock",
                               return_value="revoke failed"):
            found = self.follow(1, Server(schemas="", read_only="ON"))
        self.assertIn("revoke failed", found.problem)

    def test_a_promotion_that_fails_is_said(self):
        self.pair_nodes()
        with mock.patch.object(dbfollow.dbreadonly, "promote",
                               return_value="drain failed"):
            found = self.follow(0, Server(replicating_from=address(1),
                                          read_only="ON"))
        self.assertIn("drain failed", found.problem)

    def test_a_holder_that_cannot_be_made_writable_says_so(self):
        self.pair_nodes()
        found = self.follow(0, FailingServer("read_only = OFF",
                                             read_only="ON"))
        self.assertIn("failed", found.problem)

    def test_a_privilege_that_cannot_be_given_back_is_said(self):
        self.pair_nodes()
        record = os.path.join(self.all[0].root, dbfollow.dbreadonly.RECORD)
        os.makedirs(os.path.dirname(record), exist_ok=True)
        with open(record, "w") as fob:
            fob.write("root\tlocalhost\n")
        with mock.patch.object(dbfollow.dbreadonly, "unlock",
                               return_value="grant failed"):
            found = self.follow(0, Server())
        self.assertIn("grant failed", found.problem)

    def test_a_replica_without_the_credential_follows_nobody(self):
        self.pair_nodes()
        os.remove(os.path.join(self.all[1].root, dbsecret.SECRET))
        server = Server(schemas="")
        found = self.follow(1, server)
        self.assertIsNotNone(found.problem)
        self.assertFalse(any("CHANGE MASTER" in one for one in server.sent))

    def test_a_seed_that_fails_is_said(self):
        self.pair_nodes()
        with mock.patch.object(dbfollow.dbseed, "seed",
                               return_value="the copy failed"):
            found = self.follow(1, Server(schemas=""))
        self.assertIn("the copy failed", found.problem)

    def test_a_follow_that_waits_too_long_for_its_lock_is_refused(self):
        self.pair_nodes()
        here = self.all[1]
        found = dbfollow.Followed()
        with mock.patch.object(dbfollow.dbreadonly, "replication_locked",
                               side_effect=TimeoutError("locked")):
            dbfollow.follow(here.root, here.node.path, False, found)
        self.assertIn("locked", found.problem)

    def test_a_spec_that_cannot_be_read_is_refused(self):
        self.pair_nodes()
        found = dbfollow.Followed()
        dbfollow.follow(self.all[1].root, "/nonexistent/instance.yaml",
                        False, found, runner=Server())
        self.assertIsNotNone(found.problem)


class TestTheHelpers(unittest.TestCase):
    def test_ask_is_none_when_the_client_cannot_run_or_fails(self):
        def missing(argv, **kwargs):
            raise OSError(2, "No such file or directory")
        self.assertIsNone(dbfollow._ask(missing, ("mariadb",)))
        failing = FailingServer("mariadb")
        self.assertIsNone(dbfollow._ask(failing, ("mariadb", "-e", "x")))

    def test_send_says_why_it_failed(self):
        def missing(argv, **kwargs):
            raise OSError(2, "No such file or directory")
        self.assertIn("No such file", dbfollow._send(missing, "SELECT 1"))

        def silent(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 3, "", "")
        self.assertEqual(dbfollow._send(silent, "SELECT 1"), "exited 3")

    def test_a_record_that_names_nothing_is_described_as_unknown(self):
        self.assertEqual(dbfollow.described({}), "unknown")
        self.assertEqual(dbfollow.described(
            {"holder_timeline": 3, "own_timeline": 2}),
            "timeline 2 against the holder's 3")

    def test_the_holder_cannot_be_asked_without_a_spool(self):
        state = mock.Mock()
        with mock.patch.object(dbfollow.dbseed, "spool",
                               side_effect=OSError(28, "No space")):
            self.assertIsNone(dbfollow._holder_gtid("/", "h", 1, state,
                                                    Server()))

    def test_status_fields_read_a_status(self):
        from keel.inspect.tree import File
        self.assertEqual(
            dbfollow.status_fields(File("", "  Master_Host: h\n"))
            .get("Master_Host"), "h")


class TestTheFenceOfACaughtUpReplica(FollowTestCase):
    """keel#192: the VIP fence of a replica that rejoined or was reseeded
    is cleared once it applied everything the holder logged, as keel#166
    does for PostgreSQL; before, a MariaDB pair failed over once only"""

    def fence_vip(self, index: int) -> None:
        from dataclasses import replace

        from keel.mesh import vip as vipstate
        from keel.mesh import vipnode
        held = vipnode.current(self.all[index], VIP)
        vipstate.write(self.all[index].root, replace(held, fenced=True))

    def fenced(self, index: int) -> bool:
        from keel.mesh import vipnode
        return vipnode.current(self.all[index], VIP).fenced

    def test_a_replica_caught_up_with_the_holder_is_unfenced(self):
        self.pair_nodes()
        self.fence_vip(1)
        # reseeded: the dump's position is the slave position, the
        # holder's older GTIDs of another server id are not in the binlog
        server = Server(replicating_from=address(0), read_only="ON",
                        binlog_state="0-2-3", slave_pos="0-1-30",
                        holder_state="0-2-7,0-1-30")
        found = self.follow(1, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertFalse(self.fenced(1))
        self.assertIn(dbfollow.UNFENCED_SAID, found.lines)

    def test_a_replica_behind_the_holder_stays_fenced(self):
        self.pair_nodes()
        self.fence_vip(1)
        server = Server(replicating_from=address(0), read_only="ON",
                        binlog_state="0-2-3", slave_pos="0-1-29",
                        holder_state="0-2-7,0-1-30")
        found = self.follow(1, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertTrue(self.fenced(1))
        self.assertNotIn(dbfollow.UNFENCED_SAID, found.lines)

    def test_a_holder_that_does_not_answer_keeps_the_fence(self):
        self.pair_nodes()
        self.fence_vip(1)
        server = Server(replicating_from=address(0), read_only="ON",
                        slave_pos="0-1-30", holder_down=True)
        found = self.follow(1, server)
        self.assertTrue(self.fenced(1))

    def test_a_replica_whose_sql_thread_stopped_stays_fenced(self):
        self.pair_nodes()
        self.fence_vip(1)
        server = Server(replicating_from=address(0), read_only="ON",
                        sql_running="No", slave_pos="0-1-30",
                        holder_state="0-1-30")
        self.follow(1, server)
        self.assertTrue(self.fenced(1))

    def test_the_watch_follows_a_fenced_replica_of_either_engine(self):
        from keel.inspect.dbreading import Reading, Value
        root = self.enterContext(__import__("tempfile").TemporaryDirectory())
        os.makedirs(os.path.join(root, "var/lib/keel"))
        with open(os.path.join(root, dbpair.ROLE_FILE), "w") as fob:
            fob.write(dbpair.role_text("replica", VIP))
        fenced = dbpair.PairState(VIP, KEYS[1], KEYS[0], address(0),
                                  "replica", address(0), fenced=True)
        replicates = Reading(role=Value("replica"), read_only=Value(True),
                             primary=Value({"host": address(0),
                                            "port": 3306}))
        maria = {"database": {"server": {"engine": "mariadb"}}}
        self.assertTrue(dbwatch.needs_follow(root, fenced, replicates,
                                             maria))


class TestTheOldHolderFencedFirst(FollowTestCase):
    """The #386 comment (Nextcloud failure campaign, 2026-12-07, load 40
    to 74): the holder lost the VIP at 06:52:00 and knew the other
    member's claim at 06:52:16, but its server stayed writable until
    the follow behind the lock of keel database watch made it read only,
    after 06:52:48, when a background job of the application committed
    a transaction there through the local socket. The node was diverged
    and a person reseeded it. A node whose VIP state names another
    holder, and whose server is writable, is fenced first, before the
    lock and before any ask of the other member"""

    def moved(self) -> None:
        self.pair_nodes()
        self.assertEqual(vippromote.promote(self.all[1], False,
                                            lambda line: None), 0)

    def test_a_writable_old_holder_is_fenced_before_the_lock(self):
        self.moved()
        server = Server(read_only="OFF", binlog_state="0-1-10",
                        binlog_pos="0-1-10", holder_state="0-1-10,0-2-20")
        seen: list[bool] = []
        real = dbfollow._learn

        def learn(*args, **kwargs):
            seen.append("SET GLOBAL read_only = ON;\n" in server.sent)
            return real(*args, **kwargs)

        with mock.patch.object(dbfollow, "_learn", side_effect=learn):
            found = self.follow(0, server)
        self.assertEqual(seen, [True])
        self.assertTrue(any(one.startswith("read only first: another"
                                           " member holds")
                            for one in found.lines), found.lines)
        self.assertNotIn("SET GLOBAL read_only = OFF;\n", server.sent)

    def test_the_fence_first_does_not_wait_for_the_lock(self):
        self.moved()
        server = Server(read_only="OFF")
        found = dbfollow.Followed()
        with mock.patch.object(dbfollow, "_follow") as rest, \
                mock.patch("keel.system.dbreadonly.replication_locked",
                           side_effect=TimeoutError("the lock is held")):
            dbfollow.follow(self.all[0].root, self.all[0].node.path, False,
                            found, runner=server)
        rest.assert_not_called()
        self.assertIn("SET GLOBAL read_only = ON;\n", server.sent)

    def test_a_read_only_old_holder_is_not_fenced_again(self):
        """No kill of the clients each 30 s on a replica"""
        self.moved()
        found = dbfollow.Followed()
        with mock.patch("keel.system.dbreadonly.fence") as fenced:
            dbfollow._fence_in_doubt(self.all[0].root, self.all[0].node.path,
                                     found, Server(read_only="ON"))
        fenced.assert_not_called()

    def test_a_claim_taken_after_the_first_read_is_not_fenced(self):
        """The promotion of this node can make the server writable
        between the first read of the VIP's state and the question"""
        self.moved()
        stale = dbpair.observe_pair(self.all[0].root,
                                    self.all[0].node.document())
        now = __import__("dataclasses").replace(stale, role="primary")
        found = dbfollow.Followed()
        with mock.patch("keel.system.dbreadonly.fence") as fenced, \
                mock.patch.object(dbpair, "observe_pair",
                                  side_effect=[stale, now]):
            dbfollow._fence_in_doubt(self.all[0].root, self.all[0].node.path,
                                     found, Server(read_only="OFF"))
        fenced.assert_not_called()

    def test_the_holder_itself_is_not_fenced_first(self):
        self.moved()
        found = dbfollow.Followed()
        with mock.patch("keel.system.dbreadonly.fence") as fenced:
            dbfollow._fence_in_doubt(self.all[1].root, self.all[1].node.path,
                                     found, Server(read_only="OFF"))
        fenced.assert_not_called()


class TestTheOldPrimaryAtBoot(FollowTestCase):
    """keel#104: a stale claim of its own never makes a server writable.
    The node is read only from its first second (the role's drop-in),
    and read_only goes off only once the VIP is on wg0, which keel puts
    there only after a proof: a peer's answer and no newer claim (keel
    vip check), the node's own fresh claim (keel vip promote), or, with
    etcd, a renewal of its lease the majority confirmed"""

    def booted(self, index: int) -> None:
        """The node crashed and booted: wg0 lost every address"""
        self.nets[index].addresses.clear()

    def no_write_taken(self, server: Server) -> None:
        self.assertFalse(any("read_only = OFF" in one for one in server.sent),
                         server.sent)

    def test_crashed_another_promoted_it_stays_read_only_then_follows(self):
        # the tester's mesh: a cloud simple pair, no etcd
        self.pair_nodes(mode="cloud_simple")
        a, b = self.all[0], self.all[1]
        # A crashes; B is promoted at a newer epoch with A gone
        self.down.add(address(0))
        said: list[str] = []
        self.assertEqual(vippromote.promote(b, True, said.append), 0, said)
        self.assertTrue(self.carried(1))
        # A boots: its file still says it holds epoch 1, unfenced
        self.down.discard(address(0))
        self.booted(0)
        # no other member answers yet: follow asks them first without
        # etcd (keel#154), and an answer with no newer claim proves it
        self.down.update({address(1), address(2)})
        self.assertEqual(dbpair.observe_pair(a.root, a.node.document()).role,
                         dbpair.PRIMARY)
        server = Server(read_only="ON")
        found = self.follow(0, server, wait=3.0)
        self.assertIsNone(found.problem, found.lines)
        self.no_write_taken(server)
        joined = "\n".join(found.lines)
        self.assertIn("not proven", joined)
        self.assertNotIn("role=primary", self.role_file(0))
        # READ_ONLY ADMIN taken too: root writes nothing either
        self.assertTrue(any("REVOKE READ_ONLY ADMIN" in one
                            for one in server.sent), server.sent)
        # it waited for a proof, polling, and none came
        self.assertGreaterEqual(self.monotonic(), 1003.0)
        # keel vip check learns epoch 2: A is fenced, then a replica of B
        self.down.clear()
        vippromote.check(a, lambda line: None)
        self.assertFalse(self.carried(0))
        server = Server(read_only="ON", binlog_state="0-1-10",
                        binlog_pos="0-1-10", holder_state="0-1-10,0-2-20")
        found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        self.no_write_taken(server)
        joined = "\n".join(found.lines)
        self.assertIn(f"rejoined: no errant GTID, replicating from"
                      f" [{address(1)}]:3306", joined)
        self.assertIn("role=replica", self.role_file(0))

    def test_without_etcd_follow_learns_the_newer_claim_by_itself(self):
        """keel#154: without etcd nothing ran keel vip check, so the old
        primary never learned the newer claim. Follow asks the other
        members first and rejoins in the same run"""
        self.pair_nodes(mode="cloud_simple")
        self.down.add(address(0))
        self.assertEqual(vippromote.promote(self.all[1], True,
                                            lambda line: None), 0)
        self.down.discard(address(0))
        self.booted(0)
        server = Server(read_only="ON", binlog_state="0-1-10",
                        binlog_pos="0-1-10", holder_state="0-1-10,0-2-20")
        found = self.follow(0, server, wait=3.0)
        self.assertIsNone(found.problem, found.lines)
        self.no_write_taken(server)
        joined = "\n".join(found.lines)
        self.assertIn("took epoch 2", joined)
        self.assertNotIn("not proven", joined)
        self.assertIn("role=replica", self.role_file(0))

    def test_a_server_found_writable_without_a_proof_is_made_read_only(self):
        self.pair_nodes(mode="cloud_simple")
        self.booted(0)
        # no other member answers yet: follow asks them first without
        # etcd (keel#154), and an answer with no newer claim proves it
        self.down.update({address(1), address(2)})
        server = Server(read_only="OFF")
        found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn("SET GLOBAL read_only = ON;\n", server.sent)
        self.no_write_taken(server)

    def test_the_holder_proven_again_after_its_boot_takes_writes(self):
        self.pair_nodes(mode="cloud_simple")
        self.booted(0)
        # no other member answers yet: follow asks them first without
        # etcd (keel#154), and an answer with no newer claim proves it
        self.down.update({address(1), address(2)})
        server = Server(read_only="ON")
        self.follow(0, server)
        self.no_write_taken(server)
        # nobody promoted: a peer answers, none knows a newer claim, and
        # keel vip check carries the VIP again
        self.down.clear()
        vippromote.check(self.all[0], lambda line: None)
        self.assertTrue(self.carried(0))
        server = Server(read_only="ON")
        found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn("SET GLOBAL read_only = OFF;\n", server.sent)
        self.assertIn("primary", self.role_file(0))

    def test_no_peer_answers_at_boot_it_stays_read_only(self):
        self.pair_nodes(mode="cloud_simple")
        self.booted(0)
        self.down.update({address(1), address(2)})
        vippromote.check(self.all[0], lambda line: None)
        server = Server(read_only="ON")
        found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        self.no_write_taken(server)

    def test_a_proof_that_comes_while_follow_waits_is_taken(self):
        """keel vip promote records its claim, then carries the VIP: the
        follow its record started waits for the address"""
        self.pair_nodes(mode="cloud_simple")
        self.booted(0)
        net = self.nets[0]
        polls: list[str] = []
        real = net.output

        def output(argv):
            polls.append(argv[0])
            if len(polls) == 2:
                net.addresses.append(f"{VIP}/128")
            return real(argv)
        net.output = output
        server = Server(read_only="ON")
        found = self.follow(0, server, wait=5.0)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn("SET GLOBAL read_only = OFF;\n", server.sent)

    def test_with_etcd_unreachable_at_boot_it_stays_read_only(self):
        from keel.mesh import etcdstate, vipetcd
        from keel.mesh.etcdstate import Cluster, Member
        from vip_helpers import KEYS as keys
        self.pair_nodes(claim=None, etcd="enabled")
        cluster = Cluster("new", tuple(Member(keys[i], address(i))
                                       for i in range(3)),
                          bytes(range(16)).hex())
        for one in self.all:
            etcdstate.save_cluster(one.root, cluster)
        a = self.all[0]
        controller = vipetcd.Controller(
            vipetcd.Ops(a), lambda: self.kv, __import__("threading").Event(),
            self.said[0].append, self.monotonic, lambda *args: None)
        with mock.patch.object(vippromote, "carried_soon",
                               return_value=True):
            vippromote.promote(a, False, self.said[0].append)
        self.assertIsNotNone(vipstate_read(a).lease)
        # A boots and etcd answers nothing: no renewal, nothing carried
        self.booted(0)
        self.kv.refuse = "all"
        for _ in range(3):
            self.sleep(vipetcd.RENEW)
            controller.holding()
        self.assertFalse(self.carried(0))
        server = Server(read_only="ON")
        found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        self.no_write_taken(server)
        self.assertIn("not proven", "\n".join(found.lines))
        # etcd back, the lease renewed by the majority: proven
        self.kv.refuse = None
        self.sleep(vipetcd.RENEW)
        controller.holding()
        self.sleep(vipetcd.RENEW)
        controller.holding()
        self.assertTrue(self.carried(0))
        server = Server(read_only="ON")
        found = self.follow(0, server)
        self.assertIn("SET GLOBAL read_only = OFF;\n", server.sent)


class TestTheHolderInDoubt(FollowTestCase):
    """keel#195: a holder whose lease has no renewal the majority
    confirmed for vipetcd.DOUBT s may be cut off; a write that waits for
    the replica there returns OK when the dump thread to it ends, before
    the release. So follow fences the server while the mark is there,
    and the watch does not lift it"""

    def mark(self, index: int, on: bool = True) -> None:
        from keel.mesh import vip as vipstate
        vipstate.mark_unconfirmed(self.all[index].root, VIP, on)

    def test_a_writable_holder_in_doubt_is_fenced(self):
        self.pair_nodes()
        self.mark(0)
        server = Server()
        found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn("SET GLOBAL read_only = ON;\n", server.sent)
        self.assertNotIn("SET GLOBAL read_only = OFF;\n", server.sent)
        self.assertIn("keel#195", " ".join(found.lines))

    def test_the_fence_comes_before_any_ask_of_the_other_member(self):
        """keel#366: the follow of the doubt took 13 s on a cut mesh
        (the asks of the other member, the lock of the watch); the dump
        thread to a cut replica ends about 12.6 s after the cut. The
        fence comes first"""
        self.pair_nodes()
        self.mark(0)
        server = Server()
        seen: list[bool] = []
        real = dbfollow._learn

        def learn(*args, **kwargs):
            seen.append("SET GLOBAL read_only = ON;\n" in server.sent)
            return real(*args, **kwargs)

        with mock.patch.object(dbfollow, "_learn", side_effect=learn):
            found = self.follow(0, server)
        self.assertEqual(seen, [True])
        self.assertTrue(any(one.startswith("read only first")
                            for one in found.lines), found.lines)

    def test_the_doubt_holds_the_commits_then_takes_the_bypass(self):
        """keel#377: a commit that waits for the cut replica's ACK was
        released alone when the dump thread ended (wait_no_slave OFF),
        and an account with READ_ONLY ADMIN wrote through read_only
        until the root lock, which came late in the run. So the doubt
        first keeps every commit waiting, then takes READ_ONLY ADMIN,
        then sets read_only while the clients are killed"""
        self.pair_nodes()
        self.mark(0)
        server = Server()
        found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        text = "".join(server.sent)
        hold = text.index("rpl_semi_sync_master_wait_no_slave = ON")
        self.assertIn("rpl_semi_sync_master_timeout = 4294967295", text)
        revoke = text.index("REVOKE READ_ONLY ADMIN")
        fence = text.index("SET GLOBAL read_only = ON")
        self.assertLess(hold, revoke)
        self.assertLess(revoke, fence)
        self.assertTrue(os.path.exists(os.path.join(
            self.all[0].root, dbfollow.SEMI_SYNC_HELD)))

    def test_a_doubt_that_ends_before_the_fence_is_not_fenced(self):
        """keel#409: the doubt is read again after the hold and the lock,
        which take time on a loaded node; a doubt that ended meanwhile
        does not make the holder read only"""
        self.pair_nodes()
        self.mark(0)
        server = Server()
        real = dbreadonly.lock

        def lock(root, runner):
            self.mark(0, False)
            return real(root, runner)

        with mock.patch.object(dbreadonly, "lock", side_effect=lock):
            found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        text = "".join(server.sent)
        self.assertNotIn("SET GLOBAL read_only = ON", text)
        # the commits stay held for the replica (keel#413)
        self.assertNotIn("rpl_semi_sync_master_wait_no_slave = OFF", text)
        self.assertTrue(any("ended before the fence" in one
                            for one in found.lines), found.lines)
        self.assertFalse(os.path.exists(os.path.join(
            self.all[0].root, dbfollow.SEMI_SYNC_HELD)))
        # what the lock took, the rest of the run gave back
        self.assertLess(text.index("REVOKE READ_ONLY ADMIN"),
                        text.index("GRANT READ_ONLY ADMIN"))

    def test_in_doubt_the_holder_keeps_the_hold_it_took(self):
        """keel#420: the follow that fences a holder in doubt held the
        commits and then, through the replica's statements, put
        wait_no_slave OFF, sync_binlog 0 and turned semi-synchronous
        replication off and on: the hold was gone when the doubt ended"""
        self.pair_nodes()
        self.mark(0)
        server = Server()
        found = self.follow(0, server)
        text = "".join(server.sent)
        self.assertIn("rpl_semi_sync_master_wait_no_slave = ON", text)
        self.assertNotIn("rpl_semi_sync_master_wait_no_slave = OFF", text,
                         found.lines)
        self.assertNotIn("rpl_semi_sync_master_enabled = OFF", text)
        self.assertNotIn("sync_binlog = 0", text)
        self.assertEqual(server.held, "1")
        self.assertIn("SET GLOBAL read_only = ON", text)

    def test_an_unproven_claim_is_read_only_and_not_a_replica(self):
        """keel#420: the unproven path makes the server read only and
        sends none of the replica's statements"""
        self.pair_nodes()
        server = Server()
        with mock.patch.object(dbfollow.vipnet, "carried",
                               return_value=False):
            self.follow(0, server)
        text = "".join(server.sent)
        self.assertNotIn("sync_binlog = 0", text)
        self.assertNotIn("rpl_semi_sync_master_enabled = OFF", text)

    def test_out_of_doubt_the_holder_keeps_the_hold(self):
        """keel#413: a holder whose doubt ended goes on holding every
        commit for the replica; only keel database watch lets it commit
        alone, so the values with an engine fallback never come back
        here"""
        self.pair_nodes()
        self.mark(0)
        self.follow(0, Server())
        self.mark(0, False)
        server = Server(read_only="ON")
        found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        text = "".join(server.sent)
        self.assertNotIn("rpl_semi_sync_master_wait_no_slave = OFF", text)
        self.assertIn("SET GLOBAL read_only = OFF", text)
        self.assertFalse(os.path.exists(os.path.join(
            self.all[0].root, dbfollow.SEMI_SYNC_HELD)))
        self.assertTrue(any("go on waiting for the replica" in one
                            for one in found.lines), found.lines)

    def test_a_node_that_follows_the_holder_puts_the_values_back(self):
        """The old holder, now the other member's replica: the values go
        back before it replicates"""
        self.pair_nodes(claim=1)
        dbfollow._write(self.all[0].root, dbfollow.SEMI_SYNC_HELD,
                        "held\n", 0o644)
        server = Server(replicating_from=address(1), read_only="ON")
        self.follow(0, server)
        text = "".join(server.sent)
        self.assertIn("rpl_semi_sync_master_wait_no_slave = OFF", text)
        self.assertFalse(os.path.exists(os.path.join(
            self.all[0].root, dbfollow.SEMI_SYNC_HELD)))

    def test_a_hold_that_fails_is_said_and_the_fence_still_runs(self):
        self.pair_nodes()
        self.mark(0)
        found = dbfollow.Followed()
        with mock.patch("keel.system.dbreadonly.send",
                        return_value="no server") as sent, \
                mock.patch("keel.system.dbreadonly.lock",
                           return_value=None), \
                mock.patch("keel.system.dbreadonly.fence",
                           return_value=None) as fenced:
            dbfollow._fence_in_doubt(self.all[0].root, self.all[0].node.path,
                                     found, Server())
        sent.assert_called_once()
        fenced.assert_called_once()
        self.assertTrue(any("could not be held" in one
                            for one in found.lines), found.lines)

    def test_a_holder_whose_replica_is_caught_up_holds_every_commit(self):
        """keel#413: no fallback of the engine on the holder: every
        commit waits for the replica's ACK, with no replica too"""
        self.pair_nodes()
        server = Server()
        found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn(mariadb.SEMI_SYNC_HOLD, server.sent)
        self.assertTrue(any("keel#413" in one for one in found.lines),
                        found.lines)
        # held already: nothing is sent again
        server.sent.clear()
        self.follow(0, server)
        self.assertNotIn(mariadb.SEMI_SYNC_HOLD, server.sent)

    def test_a_holder_with_no_replica_is_not_held(self):
        """A fresh holder after a failover has no replica yet: its
        commits are not held until one is caught up (the keel#148
        budgets), and the watch holds them later"""
        self.pair_nodes()
        server = Server(semi_clients=0)
        self.follow(0, server)
        self.assertNotIn(mariadb.SEMI_SYNC_HOLD, server.sent)

    def test_a_replica_never_holds_its_own_commits(self):
        """With wait_no_slave ON a replica's apply would wait on its
        commits: a replica runs with the values that do not hold"""
        self.assertIn(mariadb.SEMI_SYNC_BACK, mariadb.REPLICA_DURABLE)
        self.assertIn("rpl_semi_sync_master_wait_no_slave = OFF",
                      mariadb.REPLICA_DURABLE)

    def test_values_that_cannot_go_back_are_tried_again(self):
        # the old holder, now the other member's replica
        self.pair_nodes(claim=1)
        dbfollow._write(self.all[0].root, dbfollow.SEMI_SYNC_HELD,
                        "held\n", 0o644)
        found = dbfollow.Followed()
        with mock.patch("keel.system.dbreadonly.send",
                        return_value="no server"), \
                mock.patch("keel.system.dbreadonly.kill_clients",
                           return_value=""):
            dbfollow._fence_in_doubt(self.all[0].root, self.all[0].node.path,
                                     found, Server())
        self.assertTrue(os.path.exists(os.path.join(
            self.all[0].root, dbfollow.SEMI_SYNC_HELD)))
        self.assertTrue(any("tries again" in one for one in found.lines))

    def test_no_held_values_send_nothing_back(self):
        self.pair_nodes()
        server = Server()
        self.follow(0, server)
        self.assertNotIn("rpl_semi_sync_master_wait_no_slave = OFF",
                         "".join(server.sent))

    def test_a_doubt_that_comes_during_the_drain_stops_the_promotion(self):
        """keel#384: the follow of a planned promote drained for about
        48 s on a loaded node; the doubt came during the drain, and the
        promotion turned read_only off anyway: the old holder took
        writes after the other member claimed. The doubt and the proof
        are read again just before read_only goes off"""
        self.pair_nodes()
        server = Server(replicating_from=address(1), read_only="ON",
                        binlog_state="0-1-10", slave_pos="0-1-10")
        real = dbreadonly._drain

        def drain(*args, **kwargs):
            self.mark(0)
            return real(*args, **kwargs)
        with mock.patch.object(dbreadonly, "_drain", side_effect=drain):
            found = self.follow(0, server)
        self.assertNotIn("SET GLOBAL read_only = OFF;\n", server.sent)
        self.assertFalse(any("RESET SLAVE ALL" in one for one in server.sent))
        self.assertFalse(any("drained and promoted" in one
                             for one in found.lines), found.lines)
        self.assertTrue(any("keel#384" in one for one in found.lines),
                        found.lines)

    def test_a_doubt_during_the_wait_for_the_replica_stops_it(self):
        """The read-only branch: the doubt came while the holder waited
        for its replica (keel#242); read_only stays on"""
        self.pair_nodes()
        turns = int(dbfollow.REPLICA_WAIT / dbfollow.REPLICA_POLL) + 1
        server = Server(read_only="ON", clients=(0,) * turns)
        real = dbfollow._replica_back

        def back(*args, **kwargs):
            self.mark(0)
            return real(*args, **kwargs)
        with mock.patch.object(dbfollow, "_replica_back", side_effect=back):
            found = self.follow(0, server)
        self.assertNotIn("SET GLOBAL read_only = OFF;\n", server.sent)
        # keel#420 and keel#426: in doubt the hold stays, and the node
        # does not say that it takes writes alone
        self.assertNotIn(mariadb.SEMI_SYNC_FALLBACK, server.sent)
        self.assertNotIn(dbfollow.NO_REPLICA.format(
            wait=dbfollow.REPLICA_WAIT), found.lines)

    def test_a_fence_first_that_fails_is_said(self):
        self.pair_nodes()
        self.mark(0)
        found = dbfollow.Followed()
        with mock.patch("keel.system.dbreadonly.fence",
                        return_value="no server"):
            dbfollow._fence_in_doubt(self.all[0].root, self.all[0].node.path,
                                     found, Server())
        self.assertIn("could not be made read only", found.problem)

    def test_the_replica_in_doubt_is_not_fenced_first(self):
        self.pair_nodes()
        self.mark(1)
        found = dbfollow.Followed()
        # read only, as a replica is: a writable one is fenced first for
        # another reason (TestTheOldHolderFencedFirst)
        with mock.patch("keel.system.dbreadonly.fence") as fenced:
            dbfollow._fence_in_doubt(self.all[1].root, self.all[1].node.path,
                                     found, Server(read_only="ON"))
        fenced.assert_not_called()

    def test_a_read_only_holder_in_doubt_stays_read_only(self):
        self.pair_nodes()
        self.mark(0)
        server = Server(read_only="ON")
        found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertNotIn("SET GLOBAL read_only = OFF;\n", server.sent)

    def test_once_confirmed_the_holder_is_writable_again(self):
        self.pair_nodes()
        self.mark(0)
        self.mark(0, False)
        server = Server(read_only="ON")
        found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertIn("SET GLOBAL read_only = OFF;\n", server.sent)

    def test_the_watch_follows_a_writable_holder_in_doubt_only(self):
        from keel.inspect.dbreading import Reading, Value
        from keel.mesh import vip as vipstate
        root = self.enterContext(__import__("tempfile").TemporaryDirectory())
        os.makedirs(os.path.join(root, "var/lib/keel"))
        with open(os.path.join(root, dbpair.ROLE_FILE), "w") as fob:
            fob.write(dbpair.role_text("primary", VIP))
        holder = dbpair.PairState(VIP, KEYS[0], KEYS[1], address(1),
                                  "primary", address(0))
        doc = {"database": {"server": {"engine": "mariadb"}}}
        writable = Reading(role=Value("primary"), read_only=Value(False))
        fenced = Reading(role=Value("primary"), read_only=Value(True))
        vipstate.mark_unconfirmed(root, VIP, True)
        self.assertTrue(dbwatch.needs_follow(root, holder, writable, doc))
        self.assertFalse(dbwatch.needs_follow(root, holder, fenced, doc))

    def test_the_watch_follows_a_postgresql_holder_alone_in_doubt(self):
        """keel#366: if the path unit's run missed the mark, the watch
        has follow stop a holder that commits alone in doubt"""
        from keel.inspect.dbreading import Reading, Value
        from keel.mesh import vip as vipstate
        root = self.enterContext(__import__("tempfile").TemporaryDirectory())
        os.makedirs(os.path.join(root, "var/lib/keel"))
        with open(os.path.join(root, dbpair.ROLE_FILE), "w") as fob:
            fob.write(dbpair.role_text("primary", VIP))
        holder = dbpair.PairState(VIP, KEYS[0], KEYS[1], address(1),
                                  "primary", address(0))
        doc = {"database": {"server": {"engine": "postgresql"}}}
        primary = Reading(role=Value("primary"), read_only=Value(False))
        vipstate.mark_unconfirmed(root, VIP, True)
        with mock.patch.object(dbwatch.vipnet, "carried", return_value=True):
            with mock.patch("keel.system.dbpgalone.asynchronous",
                            return_value=True):
                self.assertTrue(dbwatch.needs_follow(root, holder, primary,
                                                     doc))
            # its commits wait for the standby: it is left as it is
            with mock.patch("keel.system.dbpgalone.asynchronous",
                            return_value=False):
                self.assertFalse(dbwatch.needs_follow(root, holder, primary,
                                                      doc))


class TestNoClaimAndNoAddress(FollowTestCase):
    """The security review of keel#104: no claim is no proof, a VIP gone
    from wg0 is followed again, and two runs never interleave"""

    def test_a_primary_whose_vip_state_file_was_removed_stays_read_only(
            self):
        self.pair_nodes(mode="cloud_simple")
        a = self.all[0]
        from keel.mesh import vip as vipstate
        # docs tell the operator to remove a damaged file; the pair
        # record stays, and the address is still on wg0
        os.remove(os.path.join(a.root, vipstate.file_of(VIP)))
        self.assertTrue(self.carried(0))
        pair = dbpair.observe_pair(a.root, a.node.document())
        self.assertFalse(pair.claimed)
        self.assertIsNotNone(pair.peer_key)
        server = Server(read_only="ON")
        found = self.follow(0, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertFalse(any("read_only = OFF" in one for one in server.sent))
        self.assertNotIn("role=primary", self.role_file(0))
        # and watch follows a server that is writable with no claim
        from keel.inspect.dbreading import Reading, Value
        writable = Reading(role=Value("standalone"), read_only=Value(False))
        read_only = Reading(role=Value("standalone"), read_only=Value(True))
        doc = a.node.document()
        self.assertTrue(dbwatch.needs_follow(a.root, pair, writable, doc,
                                             self.nets[0].output))
        self.assertFalse(dbwatch.needs_follow(a.root, pair, read_only, doc,
                                              self.nets[0].output))
        self.assertFalse(dbwatch.needs_follow(
            a.root, dbpair.PairState(VIP, KEYS[0]), writable, doc,
            self.nets[0].output))

    def test_watch_follows_a_writable_primary_whose_vip_left_wg0(self):
        from keel.inspect.dbreading import Reading, Value
        self.pair_nodes()
        a = self.all[0]
        self.follow(0, Server(read_only="ON"))
        self.assertIn("primary", self.role_file(0))
        pair = dbpair.observe_pair(a.root, a.node.document())
        doc = a.node.document()
        writable = Reading(role=Value("standalone"), read_only=Value(False))
        self.assertFalse(dbwatch.needs_follow(a.root, pair, writable, doc,
                                              self.nets[0].output))
        # the kernel ended the address (valid_lft): follow again, and
        # follow makes it read only
        self.nets[0].addresses.clear()
        self.assertTrue(dbwatch.needs_follow(a.root, pair, writable, doc,
                                             self.nets[0].output))
        # no other member answers yet: follow asks them first without
        # etcd (keel#154), and an answer with no newer claim proves it
        self.down.update({address(1), address(2)})
        server = Server(read_only="OFF")
        self.follow(0, server)
        self.assertIn("SET GLOBAL read_only = ON;\n", server.sent)

    def test_follow_runs_under_its_lock(self):
        import fcntl
        self.pair_nodes()
        taken: list[int] = []
        real = fcntl.flock

        def flock(fd, how):
            taken.append(how)
            return real(fd, how)
        with mock.patch.object(dbfollow.dbreadonly.fcntl, "flock",
                               side_effect=flock):
            self.follow(0, Server())
        self.assertEqual(taken, [fcntl.LOCK_EX | fcntl.LOCK_NB])
        self.assertTrue(os.path.exists(os.path.join(
            self.all[0].root, dbfollow.FOLLOW_LOCK)))


def vipstate_read(here):
    from keel.mesh import vip as vipstate
    return vipstate.read(here.root, VIP)


class TestWatch(FollowTestCase):
    def test_the_fallback_and_the_recovery_are_alerted_once_each(self):
        self.pair_nodes()
        here = self.all[0]
        answers = {"status": "ON"}

        def server(argv, **kwargs):
            asked = argv[-1] if "--execute" in argv else ""
            out = ""
            if "Rpl_semi_sync" in asked:
                out = f"Rpl_semi_sync_master_status\t{answers['status']}\n"
            elif "Variable_name IN" in asked:
                out = ("log_bin\tON\nport\t3306\nserver_id\t1\nwsrep_on\tOFF\n"
                       "read_only\tOFF\n")
            elif "Repl_slave_priv" in asked:
                out = f"{address(1)}\n"
            return subprocess.CompletedProcess(argv, 0, out, "")
        said: list[str] = []
        with mock.patch("keel.inspect.collect.paths.ROOT_DEFAULT",
                        here.root), \
                mock.patch("keel.inspect.collect.subprocess.run", server), \
                mock.patch("keel.system.dbwatch.certificate",
                           return_value=True), \
                mock.patch("keel.system.dbwatch.needs_follow",
                           return_value=False), \
                mock.patch("keel.monitor.alerting.alert") as alerted:
            dbwatch.watch(here.root, here.node.path, said.append,
                          said.append)
            alerted.assert_not_called()
            answers["status"] = "OFF"
            dbwatch.watch(here.root, here.node.path, said.append,
                          said.append)
            self.assertEqual(alerted.call_count, 1)
            self.assertIn("fell back", alerted.call_args.args[2])
            dbwatch.watch(here.root, here.node.path, said.append,
                          said.append)
            self.assertEqual(alerted.call_count, 1)
            answers["status"] = "ON"
            dbwatch.watch(here.root, here.node.path, said.append,
                          said.append)
            self.assertEqual(alerted.call_count, 2)
            self.assertIn("is back", alerted.call_args.args[2])
            self.assertEqual(alerted.call_args.args[5], "recovery")
        with open(os.path.join(here.root, dbwatch.STATE)) as fob:
            self.assertEqual(json.load(fob)["semi_sync"], "on")
        self.assertTrue(any("semi-synchronous on" in one for one in said))
        # off at the pair's first watch is alerted at once, and the
        # recovery never before an off was seen
        os.remove(os.path.join(here.root, dbwatch.STATE))
        answers["status"] = "OFF"
        with mock.patch("keel.inspect.collect.paths.ROOT_DEFAULT",
                        here.root), \
                mock.patch("keel.inspect.collect.subprocess.run", server), \
                mock.patch("keel.system.dbwatch.certificate",
                           return_value=True), \
                mock.patch("keel.system.dbwatch.needs_follow",
                           return_value=False), \
                mock.patch("keel.monitor.alerting.alert") as alerted:
            dbwatch.watch(here.root, here.node.path, said.append,
                          said.append)
            self.assertEqual(alerted.call_count, 1)
            self.assertIn("fell back", alerted.call_args.args[2])

    def test_a_pending_file_flip_is_followed_again(self):
        self.pair_nodes()
        here = self.all[0]
        with mock.patch("keel.system.dbwatch.certificate",
                        return_value=True), \
                mock.patch("keel.system.dbwatch.semi_sync",
                           return_value=None), \
                mock.patch("keel.system.filesync.flip_pending",
                           return_value=True), \
                mock.patch("keel.system.filesync_watch.watch_counts"), \
                mock.patch.object(dbfollow, "follow") as followed:
            code = dbwatch.watch(here.root, here.node.path, lambda x: None,
                                 lambda x: None)
        followed.assert_called_once()
        self.assertEqual(code, 0)

    def test_nothing_is_followed_when_nothing_is_pending(self):
        self.pair_nodes()
        here = self.all[0]
        with mock.patch("keel.system.dbwatch.certificate",
                        return_value=True), \
                mock.patch("keel.system.dbwatch.semi_sync",
                           return_value=None), \
                mock.patch("keel.system.filesync.flip_pending",
                           return_value=False), \
                mock.patch("keel.system.filesync_watch.watch_counts"), \
                mock.patch.object(dbfollow, "follow") as followed:
            dbwatch.watch(here.root, here.node.path, lambda x: None,
                          lambda x: None)
        followed.assert_not_called()

    def test_the_file_replication_alert_goes_through_the_channels(self):
        self.pair_nodes()
        here = self.all[0]

        def watch_counts(root, doc, out, deliver):
            self.assertTrue(deliver("title", "text", "filesync-counts",
                                    "critical"))

        with mock.patch("keel.system.dbwatch.certificate",
                        return_value=True), \
                mock.patch("keel.system.dbwatch.semi_sync",
                           return_value=None), \
                mock.patch("keel.system.filesync_watch.watch_counts",
                           watch_counts), \
                mock.patch("keel.monitor.alerting.alert",
                           return_value=True) as alerted:
            dbwatch.watch(here.root, here.node.path, lambda x: None,
                          lambda x: None)
        self.assertEqual(alerted.call_args.args[2:],
                         ("title", "text", "filesync-counts", "critical"))

    def test_a_node_in_no_pair_has_nothing_to_watch(self):
        self.nodes(vips=(None, None), paired=False)
        said: list[str] = []
        here = self.all[2]
        self.assertEqual(dbwatch.watch(here.root, here.node.path, said.append,
                                       said.append), 0)
        self.assertIn("nothing to watch", said[0])

    def test_needs_follow_when_the_server_disagrees_with_the_vip(self):
        from keel.inspect.dbreading import Reading, Value
        pair = dbpair.PairState(VIP, KEYS[1], KEYS[0], address(0), "replica",
                                address(0))
        root = self.enterContext(__import__("tempfile").TemporaryDirectory())
        standalone = Reading(role=Value("standalone"), read_only=Value(False))
        self.assertTrue(dbwatch.needs_follow(root, pair, standalone, {}))
        os.makedirs(os.path.join(root, "var/lib/keel"))
        with open(os.path.join(root, dbpair.ROLE_FILE), "w") as fob:
            fob.write(dbpair.role_text("replica", VIP))
        self.assertTrue(dbwatch.needs_follow(root, pair, standalone, {}))
        replica = Reading(role=Value("replica"), read_only=Value(True))
        self.assertFalse(dbwatch.needs_follow(root, pair, replica, {}))
        primary = dbpair.PairState(VIP, KEYS[0], KEYS[1], address(1),
                                   "primary", address(0))
        with open(os.path.join(root, dbpair.ROLE_FILE), "w") as fob:
            fob.write(dbpair.role_text("primary", VIP))
        self.assertTrue(dbwatch.needs_follow(root, primary, replica, {}))
        self.assertFalse(dbwatch.needs_follow(root, primary, standalone, {}))
        self.assertFalse(dbwatch.needs_follow(
            root, dbpair.PairState(VIP, KEYS[0]), standalone, {}))

    def test_needs_follow_on_a_stopped_server_that_carries_the_vip(self):
        """keel#168: the holder's server was stopped while the VIP was
        off wg0, and stayed stopped after the VIP came back: the watch
        followed only a server that answered"""
        from keel.inspect.dbreading import Reading, Value
        root = self.enterContext(__import__("tempfile").TemporaryDirectory())
        os.makedirs(os.path.join(root, "var/lib/keel"))
        with open(os.path.join(root, dbpair.ROLE_FILE), "w") as fob:
            fob.write(dbpair.role_text("primary", VIP))
        primary = dbpair.PairState(VIP, KEYS[0], KEYS[1], address(1),
                                   "primary", address(0))
        stopped = Reading(role=Value(problem="no socket"))
        writable = Reading(role=Value("primary"), read_only=Value(False))
        doc = {"network": {"overlay": {"wireguard": {}}}}

        def carried(argv):
            return f"5: wg0    inet6 {VIP}/128 scope global\n"
        self.assertTrue(dbwatch.needs_follow(root, primary, stopped, doc,
                                             output=carried))
        self.assertFalse(dbwatch.needs_follow(root, primary, writable, doc,
                                              output=carried))

    def test_needs_follow_on_a_fenced_postgresql_standby(self):
        """keel#166: a fenced replica that streams is followed again, so
        follow clears the fence once it caught up; one that follows
        nobody is not"""
        from keel.inspect.dbreading import Reading, Value
        root = self.enterContext(__import__("tempfile").TemporaryDirectory())
        os.makedirs(os.path.join(root, "var/lib/keel"))
        with open(os.path.join(root, dbpair.ROLE_FILE), "w") as fob:
            fob.write(dbpair.role_text("replica", VIP))
        fenced = dbpair.PairState(VIP, KEYS[1], KEYS[0], address(0),
                                  "replica", address(0), fenced=True)
        streams = Reading(role=Value("replica"), read_only=Value(True),
                          primary=Value({"host": address(0), "port": 5432}))
        nobody = Reading(role=Value("replica"), read_only=Value(True))
        pg = {"database": {"server": {"engine": "postgresql"}}}
        maria = {"database": {"server": {"engine": "mariadb"}}}
        self.assertTrue(dbwatch.needs_follow(root, fenced, streams, pg))
        self.assertFalse(dbwatch.needs_follow(root, fenced, nobody, pg))
        # a MariaDB replica too since keel#192
        self.assertTrue(dbwatch.needs_follow(root, fenced, streams, maria))


class TestStatus(FollowTestCase):
    def test_a_primary_with_no_replica_shows_the_fallback(self):
        """keel#270: the status variable stays ON, so the screen says it"""
        from keel.system import dbstatus
        self.pair_nodes()
        here = self.all[0]
        clients = {"now": "0"}

        def server(argv, **kwargs):
            asked = argv[-1] if "--execute" in argv else ""
            out = ""
            if "Rpl_semi_sync" in asked:
                out = ("Rpl_semi_sync_master_status\tON\n"
                       f"Rpl_semi_sync_master_clients\t{clients['now']}\n"
                       "Rpl_semi_sync_master_no_tx\t77\n")
            elif "Variable_name IN" in asked:
                out = ("log_bin\tON\nport\t3306\nserver_id\t1\n"
                       "wsrep_on\tOFF\nread_only\tOFF\n")
            return subprocess.CompletedProcess(argv, 0, out, "")

        def screen() -> str:
            with mock.patch("keel.inspect.collect.paths.ROOT_DEFAULT",
                            here.root), \
                    mock.patch("keel.inspect.collect.subprocess.run", server), \
                    mock.patch("keel.system.dbstatus.vip_lines",
                               return_value=[]):
                return "\n".join(dbstatus.lines(here.root, here.node.path))
        self.assertIn("FALLBACK: no replica is connected", screen())
        clients["now"] = "1"
        self.assertNotIn("FALLBACK", screen())

    def test_one_screen_for_the_operator(self):
        from keel.system import dbstatus
        self.pair_nodes()
        here = self.all[1]
        server = Server(replicating_from=address(0), read_only="ON")
        with mock.patch("keel.inspect.collect.paths.ROOT_DEFAULT",
                        here.root), \
                mock.patch("keel.inspect.collect.subprocess.run", server), \
                mock.patch("keel.system.dbstatus.vip_lines",
                           return_value=["vip: faked"]):
            lines = dbstatus.lines(here.root, here.node.path)
        joined = "\n".join(lines)
        self.assertIn(f"pair: VIP {VIP}; role here replica", joined)
        self.assertIn(f"the primary's address: {address(0)}", joined)
        self.assertIn(f"replicating from: [{address(0)}]:3306", joined)
        self.assertIn("semi-synchronous: master ON", joined)
        self.assertIn("certificate: not a certificate", joined)
        self.assertIn("vip: faked", joined)
        self.nodes(vips=(None, None), paired=False)
        with mock.patch("keel.system.dbstatus.vip_lines", return_value=[]):
            lines = dbstatus.lines(self.all[2].root, self.all[2].node.path)
        self.assertIn("pair: none", lines[0])


class TestTheFileFlip(FollowTestCase):
    """0050's amendment, point 5: the file folders flip with the
    database role, in the same operation. A core appliance replicates
    no file: the flip is a no-op and the role file keeps
    replicates=database"""

    def test_a_spec_without_the_overlay_warns_and_follows(self):
        self.pair_nodes()
        text = "overlays.syncthing: not declared"
        with mock.patch("keel.system.filesync.undeclared_problem",
                        return_value=text), \
                mock.patch("keel.system.dbfollow.alerting.alert") as alert:
            found = self.follow(0, Server())
        self.assertIsNone(found.problem, found.lines)
        self.assertTrue(any("WARNING: file replication is off" in line
                            and text in line for line in found.lines))
        self.assertIn("primary", self.role_file(0))
        self.assertEqual(alert.call_count, 1)

    def test_the_alert_is_sent_once_while_the_spec_stays_undeclared(self):
        self.pair_nodes()
        with mock.patch("keel.system.filesync.undeclared_problem",
                        return_value="x"), \
                mock.patch("keel.system.dbfollow.alerting.alert") as alert:
            self.follow(0, Server())
            self.follow(0, Server())
        self.assertEqual(alert.call_count, 1)

    def test_the_primary_flip_flips_the_folders(self):
        self.pair_nodes()
        with mock.patch("keel.system.filesync.follow_flip") as flipped:
            found = self.follow(0, Server())
        self.assertIsNone(found.problem, found.lines)
        self.assertEqual(flipped.call_count, 1)
        self.assertEqual(flipped.call_args.args[3], "primary")
        self.assertIn("replicates=database\n", self.role_file(0))

    def test_a_replica_flip_flips_the_folders(self):
        self.pair_nodes()
        server = Server(replicating_from=address(0), read_only="ON")
        with mock.patch("keel.system.filesync.follow_flip") as flipped:
            found = self.follow(1, server)
        self.assertIsNone(found.problem, found.lines)
        self.assertEqual(flipped.call_args.args[3], "replica")

    def test_an_in_doubt_holder_pauses_the_folders(self):
        from keel.mesh import vip as vipstate
        self.pair_nodes()
        vipstate.mark_unconfirmed(self.all[0].root, VIP, True)
        with mock.patch("keel.system.filesync.follow_flip") as flipped:
            found = self.follow(0, Server())
        self.assertIsNone(found.problem, found.lines)
        self.assertIsNone(flipped.call_args.args[3])
        self.assertEqual(self.role_file(0), "")

    def paused_once(self, flipped, found):
        """Every exit that proved no role pauses the folders, once"""
        self.assertEqual(flipped.call_count, 1)
        self.assertIsNone(flipped.call_args.args[3])

    def test_a_holder_that_does_not_answer_pauses_the_folders(self):
        self.pair_nodes()
        with mock.patch("keel.system.filesync.follow_flip") as flipped:
            found = self.follow(1, Server(holder_down=True))
        self.assertIsNotNone(found.problem)
        self.paused_once(flipped, found)

    def test_the_certificate_missing_pauses_the_folders(self):
        self.pair_nodes()
        os.remove(os.path.join(self.all[1].root, dbtls.KEY))
        with mock.patch("keel.system.filesync.follow_flip") as flipped:
            found = self.follow(1, Server(schemas=""))
        self.assertIsNotNone(found.problem)
        self.paused_once(flipped, found)

    def test_a_node_in_no_pair_pauses_the_folders(self):
        self.nodes(vips=(None, None), paired=False)
        with mock.patch("keel.system.filesync.follow_flip") as flipped:
            found = self.follow(2, Server())
        self.assertIsNotNone(found.problem)
        self.paused_once(flipped, found)
        self.assertIsNone(flipped.call_args.args[2])

    def test_a_node_without_a_vip_that_asks_nothing_pauses_them_too(self):
        self.nodes(vips=(None, None), paired=False)
        with mock.patch("keel.system.filesync.follow_flip") as flipped:
            self.follow(2, Server(), nothing_without_vip=True)
        self.paused_once(flipped, None)

    def test_a_server_that_is_not_answering_pauses_the_folders(self):
        import dataclasses
        self.pair_nodes()
        real = dbfollow.observe_database

        def down(*args, **kwargs):
            return dataclasses.replace(real(*args, **kwargs),
                                       down="connection refused")

        with mock.patch("keel.system.filesync.follow_flip") as flipped, \
                mock.patch.object(dbfollow, "observe_database", down):
            found = self.follow(0, Server())
        self.assertIn("not answering", found.problem)
        self.paused_once(flipped, found)

    def test_a_pair_with_a_problem_pauses_the_folders(self):
        import dataclasses
        self.pair_nodes()
        real = dbfollow.observe_database

        def broken(*args, **kwargs):
            state = real(*args, **kwargs)
            return dataclasses.replace(state, pair=dataclasses.replace(
                state.pair, problem="the pair record is damaged"))

        with mock.patch("keel.system.filesync.follow_flip") as flipped, \
                mock.patch.object(dbfollow, "observe_database", broken):
            found = self.follow(0, Server())
        self.assertIn("damaged", found.problem)
        self.paused_once(flipped, found)

    def test_a_server_that_cannot_be_asked_pauses_the_folders(self):
        import dataclasses
        self.pair_nodes()
        real = dbfollow.observe_database

        def mute(*args, **kwargs):
            state = real(*args, **kwargs)
            role = dataclasses.replace(state.reading.role, value=None,
                                       problem="timed out")
            return dataclasses.replace(
                state, reading=dataclasses.replace(state.reading, role=role))

        with mock.patch("keel.system.filesync.follow_flip") as flipped, \
                mock.patch.object(dbfollow, "observe_database", mute):
            found = self.follow(0, Server())
        self.assertIn("could not be asked", found.problem)
        self.paused_once(flipped, found)

    def test_a_flip_that_raises_leaves_the_follow_result_alone(self):
        self.pair_nodes()
        with mock.patch("keel.system.filesync.follow_flip",
                        side_effect=RuntimeError("boom")) as flipped:
            with self.assertRaises(RuntimeError):
                self.follow(0, Server())
        flipped.assert_called_once()


if __name__ == "__main__":
    unittest.main()


class TestTheFollowAgain(unittest.TestCase):
    """keel#370: a mark of the doubt written while the follow ran started
    no run (the path unit was active); the next came 30 s later. keel
    database follow now runs again when the VIP's state changed during a
    run, a bounded number of times"""

    def setUp(self):
        import tempfile
        self.root = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.root, "var/lib/keel/vip"))
        self.runs = 0

    def write(self, name: str, text: str) -> None:
        with open(os.path.join(self.root, "var/lib/keel/vip", name),
                  "w") as fob:
            fob.write(text)

    def once(self, change):
        def run(root, spec, confirmed, found):
            self.runs += 1
            change(self.runs, found)
        return run

    def test_a_quiet_run_is_one_run(self):
        found = dbfollow.Followed()
        dbfollow.follow_settled(self.root, "spec", False, found,
                                self.once(lambda n, f: self.write(
                                    "lock", str(n))))
        self.assertEqual(self.runs, 1)

    def test_a_change_during_the_run_runs_it_again(self):
        def change(n, found):
            if n == 1:
                self.write("x.unconfirmed", "doubt")
                found.fail("first")
        found = dbfollow.Followed()
        dbfollow.follow_settled(self.root, "spec", False, found,
                                self.once(change))
        self.assertEqual(self.runs, 2)
        self.assertIsNone(found.problem)
        self.assertTrue(any("following again" in one for one in found.lines))

    def test_the_runs_are_bounded(self):
        found = dbfollow.Followed()
        dbfollow.follow_settled(self.root, "spec", False, found,
                                self.once(lambda n, f: self.write(
                                    "x.json", str(n))))
        self.assertEqual(self.runs, dbfollow.AGAIN + 1)

    def test_the_same_text_written_again_is_no_change(self):
        self.write("x.json", "same")
        found = dbfollow.Followed()
        dbfollow.follow_settled(self.root, "spec", False, found,
                                self.once(lambda n, f: self.write(
                                    "x.json", "same")))
        self.assertEqual(self.runs, 1)

    def test_no_state_directory_is_one_run(self):
        import shutil
        shutil.rmtree(os.path.join(self.root, "var"))
        found = dbfollow.Followed()
        dbfollow.follow_settled(self.root, "spec", False, found,
                                self.once(lambda n, f: None))
        self.assertEqual(self.runs, 1)

    def test_an_unreadable_file_still_counts(self):
        os.makedirs(os.path.join(self.root, "var/lib/keel/vip/sub"))
        self.assertIn(("sub", None), vipstate_signature(self.root))

    def test_an_alert_that_fails_is_said(self):
        found = dbfollow.Followed()
        with mock.patch("keel.system.dbstopped.alert",
                        side_effect=OSError(13, "Permission denied")):
            dbfollow._alert_stopped(self.root, "/nonexistent/spec", found)
        self.assertTrue(any("no alert" in one for one in found.lines),
                        found.lines)


def vipstate_signature(root):
    from keel.mesh import vip as vipstate
    return vipstate.signature(root)



class TestTheLearnStopsAtTheCarry(unittest.TestCase):
    """keel#428: in a cloud_simple pair the promote writes the claim
    before the VIP is on wg0. A follow in that gap asked the dead old
    primary and waited the channel's timeouts (15.26 s in CI run 1350);
    the VIP landed meanwhile, and the server stayed read only until the
    asks ended. A node that carries the VIP asks nobody (keel#154), so
    the follow stops waiting once the carry comes"""

    def learn(self, carried_after: float | None, answers=None):
        import threading
        import time
        release = threading.Event()
        began = time.monotonic()

        def epochs(here, vip, only=None):
            if answers is None:
                # a dead peer: no answer for as long as the test waits
                release.wait(30)
            return answers or {}

        def carried(iface, vip, output):
            return carried_after is not None and \
                time.monotonic() - began >= carried_after
        pair = dbpair.PairState(VIP, "a", "b", "fd00::2", dbpair.PRIMARY,
                                None)
        said: list[str] = []
        found = mock.Mock()
        found.say.side_effect = said.append
        doc = {"network": {"overlay": {"wireguard": {}}}}
        with mock.patch("keel.system.dbfollow.dbpair.observe_pair",
                        return_value=pair), \
                mock.patch("keel.system.dbfollow.vipnet.carried",
                           side_effect=carried), \
                mock.patch("keel.system.dbfollow._here"), \
                mock.patch("keel.mesh.vippromote.with_etcd",
                           return_value=False), \
                mock.patch("keel.mesh.vipnode.epochs",
                           side_effect=epochs), \
                mock.patch("keel.mesh.vippromote.checked") as checked:
            dbfollow._learn("/", "/spec", doc, found, None)
            took = time.monotonic() - began
        release.set()
        return took, said, checked

    def test_the_carry_ends_the_wait_for_a_dead_peer(self):
        took, said, checked = self.learn(carried_after=0.5)
        self.assertLess(took, 2.0)
        checked.assert_not_called()
        self.assertTrue(any("carries" in one for one in said), said)

    def test_the_answers_are_used_when_they_come_first(self):
        took, said, checked = self.learn(carried_after=None,
                                         answers={"fd00::2": None})
        self.assertLess(took, 2.0)
        checked.assert_called_once()
        self.assertEqual(checked.call_args.kwargs.get("answers"),
                         {"fd00::2": None})
