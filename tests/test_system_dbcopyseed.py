# Copyright (c) 2026 KeelLinux maintainers
"""The replica's side of a physical seed (decision 0104)

The holder is keel.system.dbcopy on a directory of its own, reached
through a fake members' channel; the server's commands go to a fake
runner. Up to the swap, any failure changes nothing here and asks for
the client dump; from the swap on, a failure puts the old data
directory back.
"""

import base64
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from keel.mesh.memberlink import LinkError
from keel.system import dbaccounts, dbcopy, dbcopyseed, dbseed
from keel.system.actions import SeedReplica

OWNED = dbcopyseed.owned

VIP = "fd00::ffff:100"
AT = "fd00::2"
POSITION = "0-2-211"
DATA = os.urandom(300000)

ROOT_CREATE = ("CREATE USER `root`@`localhost` IDENTIFIED VIA unix_socket")
ROOT_GRANT = ("GRANT ALL PRIVILEGES ON *.* TO `root`@`localhost`"
              " WITH GRANT OPTION")
ROOT_LOCKED = "GRANT SELECT ON *.* TO `root`@`localhost`"
APP_MINE = ("CREATE USER `nextcloud`@`localhost` IDENTIFIED BY PASSWORD"
            " '*MINE'")
APP_THEIRS = ("CREATE USER `nextcloud`@`localhost` IDENTIFIED BY PASSWORD"
              " '*THEIRS'")
APP_GRANT = "GRANT ALL PRIVILEGES ON `nextcloud`.* TO `nextcloud`@`localhost`"
ONLY_MINE = "CREATE USER `local`@`%` IDENTIFIED BY PASSWORD '*LOCAL'"
ONLY_MINE_GRANT = "GRANT USAGE ON *.* TO `local`@`%`"


class Holder:
    """The holder: keel.system.dbcopy on a root of its own"""

    def __init__(self, root: str, data: bytes = DATA):
        self.root = root
        self.data = data
        self.asked: list[dict] = []
        self.refuse = ""
        self.server = "11.8.9"
        os.makedirs(os.path.join(root, dbcopy.DATADIR), exist_ok=True)

    def make(self, target: str, out: str) -> str:
        with open(out, "wb") as fob:
            fob.write(self.data)
        return ""

    def say(self, kind: str, at: str, body: dict) -> bytes:
        self.asked.append(body)
        if self.refuse:
            raise LinkError(f"[{at}]:51821 refused: {self.refuse}")
        op = body["op"]
        if op == "make":
            found = dbcopy.start(self.root, body["vip"], "replica",
                                 lambda line: None, make=self.make,
                                 spawn=lambda job: job())
            found = dict(dbcopy.state(self.root, body["vip"]) or found)
            found["server"] = self.server
            return json.dumps(found).encode()
        if op == "done":
            dbcopy.done(self.root, body["vip"], body["id"])
            return b"{}"
        data = dbcopy.piece(self.root, body["vip"], body["id"],
                            body["offset"])
        return json.dumps({"data": base64.b64encode(data).decode()}).encode()


class Server:
    """The replica's server and its tools, as a runner"""

    def __init__(self, root: str):
        self.root = root
        self.info = f"bin.000001\t83339\t{POSITION}\n"
        self.datadir = os.path.join(root, dbcopy.DATADIR)
        self.ran: list[tuple] = []
        self.texts: list[str] = []
        self.fail: dict[str, str] = {}
        self.copied_accounts = False
        self.bypass = ""
        self.tool = self.version = "11.8.9"
        self.revoked_at: list[int] = []
        self.revoked_text = -1
        self.mine = {("root", "localhost"): (ROOT_CREATE, (ROOT_LOCKED,)),
                     ("nextcloud", "localhost"): (APP_MINE, (APP_GRANT,)),
                     ("local", "%"): (ONLY_MINE, (ONLY_MINE_GRANT,))}
        self.theirs = {("root", "localhost"): (ROOT_CREATE, (ROOT_GRANT,)),
                       ("nextcloud", "localhost"): (APP_THEIRS,
                                                    (APP_GRANT,))}

    def accounts(self):
        swapped = os.path.exists(os.path.join(self.datadir, "copied"))
        return self.theirs if swapped else self.mine

    def __call__(self, argv, input=None, **kwargs):
        argv = tuple(argv)
        self.ran.append(argv)
        for key, why in self.fail.items():
            if key in " ".join(argv) or (input and key in input):
                return subprocess.CompletedProcess(argv, 1, "", why)
        out = ""
        if argv == dbcopy.TOOL_VERSION:
            out = (f"mariadb-backup based on MariaDB server"
                   f" {self.tool}-MariaDB debian-linux-gnu (x86_64)\n")
        elif argv[-1] == dbcopy.SERVER_VERSION[-1]:
            out = f"{self.version}-MariaDB-0+deb13u1\n"
        elif argv[:1] == ("sh",):
            fresh = argv[-1]
            for name, text in (
                    (dbcopyseed.INFO, self.info),
                    ("ibdata1", "x"), ("copied", "x"),
                    ("master.info", "old"), ("relay-log.info", "old"),
                    ("multi-master.info", "old")):
                with open(os.path.join(fresh, name), "w") as fob:
                    fob.write(text)
        elif input and input.startswith(dbaccounts.LIST_SQL):
            out = "".join(f"{user}\t{host}\tN\n"
                          for user, host in self.accounts())
        elif input and dbaccounts.MARKER in input:
            for create, grants in self.accounts().values():
                out += dbaccounts.MARKER + "\n" + create + "\n" + \
                    "".join(one + "\n" for one in grants)
            out += dbaccounts.MARKER + "\n"
        elif any("READ_ONLY ADMIN" in part for part in argv):
            out = self.bypass
        elif input:
            if "REVOKE READ_ONLY ADMIN" in input:
                self.revoked_at.append(len(self.ran) - 1)
                self.revoked_text = len(self.texts)
            self.texts.append(input)
        return subprocess.CompletedProcess(argv, 0, out, "")


class Seed(unittest.TestCase):
    def setUp(self):
        self.parent = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.parent)
        self.root = os.path.join(self.parent, "replica")
        os.makedirs(os.path.join(self.root, dbcopy.DATADIR))
        with open(os.path.join(self.root, dbcopy.DATADIR, "old"), "w") as fob:
            fob.write("the replica's own data")
        self.holder = Holder(os.path.join(self.parent, "holder"))
        self.server = Server(self.root)
        self.action = SeedReplica("fd00::2", 3306, "secret", vip=VIP)
        for name, value in (("owned", None),):
            patcher = mock.patch.object(dbcopyseed, name,
                                        lambda path: value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.object(dbcopyseed.dbprogress, "say")
        self.said = patcher.start()
        self.addCleanup(patcher.stop)

    def seed(self, history=lambda position: ("RESET MASTER;\n", "")):
        return dbcopyseed.seed(self.root, self.action, self.holder, VIP, AT,
                               history, self.server, clock=lambda: 0.0,
                               sleep=lambda seconds: None, wait=10)

    def datadir(self) -> list[str]:
        return sorted(os.listdir(os.path.join(self.root, dbcopy.DATADIR)))


class TestTheCopyIsPutInPlace(Seed):
    def test_the_copy_replaces_the_data_directory_and_replicates(self):
        self.assertIsNone(self.seed())
        found = self.datadir()
        self.assertIn("copied", found)
        self.assertNotIn("old", found)
        for name in dbcopyseed.REPLICATION_FILES:
            self.assertNotIn(name, found)
        self.assertFalse(os.path.exists(os.path.join(
            self.root, dbcopy.DATADIR + dbcopyseed.ASIDE_SUFFIX)))
        text = self.server.texts[-1]
        self.assertIn(f"SET GLOBAL gtid_slave_pos = '{POSITION}'", text)
        self.assertLess(text.index("RESET MASTER"),
                        text.index("CHANGE MASTER"))
        self.assertTrue(text.startswith(dbaccounts.NO_LOG))

    def test_a_new_pair_s_holder_that_logged_nothing_is_copied_too(self):
        # keel#452: the holder's copy names an empty GTID position; the
        # replica replicates from the start of the holder's binary log
        self.server.info = "mariadb-bin.000001\t330\n"
        positions = []
        self.assertIsNone(self.seed(
            history=lambda position: positions.append(position)
            or ("RESET MASTER;\n", "")))
        self.assertEqual(positions, [""])
        self.assertIn("copied", self.datadir())
        self.assertIn("SET GLOBAL gtid_slave_pos = ''", self.server.texts[-1])

    def test_this_server_keeps_its_own_accounts(self):
        self.seed()
        text = self.server.texts[-1]
        self.assertIn("ALTER USER `nextcloud`@`localhost` IDENTIFIED BY"
                      " PASSWORD '*MINE'", text)
        self.assertIn(ONLY_MINE + ";", text)
        self.assertIn("REVOKE ALL PRIVILEGES, GRANT OPTION FROM"
                      " 'root'@'localhost'", text)
        self.assertIn(ROOT_LOCKED + ";", text)
        self.assertNotIn(f"REVOKE ALL PRIVILEGES, GRANT OPTION FROM"
                         f" 'nextcloud'", text)

    def test_the_holder_is_told_and_removes_its_copy(self):
        self.seed()
        self.assertEqual(self.holder.asked[-1]["op"], "done")
        self.assertIsNone(dbcopy.state(self.holder.root, VIP))

    def test_the_sockets_that_run_are_stopped_with_the_server(self):
        self.seed()
        stops = [one for one in self.server.ran
                 if one[:2] == ("systemctl", "stop")]
        self.assertEqual(len(stops), 2)
        self.assertIn("mariadb", stops[0])
        self.assertIn("mariadb.socket", stops[0])
        # the closed server alone is stopped to open it
        self.assertEqual(stops[1], ("systemctl", "stop", "mariadb"))


class TestTheServerIsClosedUntilLocked(Seed):
    """The copy has the holder's grants: until READ_ONLY ADMIN is taken
    again, no client but keel's may reach the server"""

    def setUp(self):
        super().setUp()
        self.server.bypass = "'admin'@'localhost'\n'mysql'@'localhost'\n"
        self.closed_seen: list[str] = []
        real = self.server.__call__

        def runner(argv, input=None, **kwargs):
            argv = tuple(argv)
            if argv[:2] == ("systemctl", "start"):
                path = os.path.join(self.root, dbcopyseed.CLOSED)
                self.closed_seen.append(
                    open(path).read() if os.path.exists(path) else "")
            return real(argv, input=input, **kwargs)
        self.runner = runner

    def seed(self, history=lambda position: ("RESET MASTER;\n", "")):
        return dbcopyseed.seed(self.root, self.action, self.holder, VIP, AT,
                               history, self.runner, clock=lambda: 0.0,
                               sleep=lambda seconds: None, wait=10)

    def test_the_server_starts_closed_on_the_copy(self):
        self.assertIsNone(self.seed())
        starts = [one for one in self.server.ran
                  if one[:2] == ("systemctl", "start")]
        # closed: the server alone, no socket unit, no TCP
        self.assertEqual(starts[0], ("systemctl", "start", "mariadb"))
        self.assertIn("skip-networking", self.closed_seen[0])
        socket = os.path.join(self.root, dbcopyseed.CLOSED_DIR,
                              dbcopyseed.CLOSED_SOCKET)
        self.assertIn(f"socket = {socket}", self.closed_seen[0])
        self.assertEqual(os.stat(os.path.dirname(socket)).st_mode & 0o777,
                         0o700)
        # open: the options gone, the server and its sockets started
        self.assertEqual(self.closed_seen[1], "")
        self.assertIn("mariadb.socket", starts[1])
        self.assertFalse(os.path.exists(
            os.path.join(self.root, dbcopyseed.CLOSED)))

    def test_the_accounts_are_locked_before_the_server_opens(self):
        self.assertIsNone(self.seed())
        ran = self.server.ran
        revoke = next(i for i, one in enumerate(ran)
                      if any("--socket=" in part for part in one)
                      and i in self.server.revoked_at)
        opened = max(i for i, one in enumerate(ran)
                     if one[:2] == ("systemctl", "start"))
        self.assertLess(revoke, opened)
        text = self.server.texts[self.server.revoked_text]
        self.assertIn("REVOKE READ_ONLY ADMIN ON *.* FROM"
                      " 'admin'@'localhost'", text)
        self.assertNotIn("'mysql'@'localhost'", text)

    def test_keel_s_statements_go_to_the_closed_socket(self):
        self.assertIsNone(self.seed())
        socket = os.path.join(self.root, dbcopyseed.CLOSED_DIR,
                              dbcopyseed.CLOSED_SOCKET)
        starts = [i for i, one in enumerate(self.server.ran)
                  if one[:2] == ("systemctl", "start")]
        client = dbcopyseed.mariadb.AS_MYSQL + ("mariadb",)
        clients = [one for one in self.server.ran[starts[0]:starts[1]]
                   if one[:len(client)] == client]
        before = self.server.ran[:starts[0]]
        self.assertFalse(any("--socket" in " ".join(one) for one in before))
        self.assertTrue(clients)
        for one in clients:
            self.assertIn(f"--socket={socket}", one)

    def test_accounts_that_cannot_be_locked_undo_the_copy(self):
        self.server.fail["REVOKE READ_ONLY ADMIN"] = "error 1227"
        problem = self.seed()
        self.assertIn("could not be locked", problem)
        self.assertIn("the old data directory is back", problem)
        self.assertIn("old", self.datadir())
        self.assertFalse(os.path.exists(
            os.path.join(self.root, dbcopyseed.CLOSED)))

    def test_a_server_that_does_not_open_undoes_the_copy(self):
        real = self.runner
        stops = []

        def runner(argv, input=None, **kwargs):
            argv = tuple(argv)
            if argv == ("systemctl", "stop", "mariadb"):
                stops.append(argv)
                return subprocess.CompletedProcess(argv, 1, "", "busy")
            return real(argv, input=input, **kwargs)
        self.runner = runner
        problem = self.seed()
        self.assertIn("did not start open on the copy", problem)
        self.assertIn("old", self.datadir())

    def test_this_server_s_upgrade_info_is_carried_into_the_copy(self):
        old = os.path.join(self.root, dbcopy.DATADIR, "mariadb_upgrade_info")
        with open(old, "w") as fob:
            fob.write("11.8.9-MariaDB")
        self.assertIsNone(self.seed())
        with open(old) as fob:
            self.assertEqual(fob.read(), "11.8.9-MariaDB")
        self.assertIn("copied", self.datadir())

    def test_a_seed_cut_short_while_closed_opens_the_server_first(self):
        path = os.path.join(self.root, dbcopyseed.CLOSED)
        os.makedirs(os.path.dirname(path))
        with open(path, "w") as fob:
            fob.write("[mysqld]\nskip-networking\n")
        self.assertIsNone(self.seed())
        self.assertIn(("systemctl", "restart", "mariadb"), self.server.ran[:3])

    def test_each_step_is_said(self):
        self.seed()
        said = " ".join(str(one) for one in self.said.call_args_list)
        for step in ("the copy on the holder", "the pull of the copy",
                     "the unpack and prepare", "the swap of the data"):
            self.assertIn(step, said)


class TestNothingChangesBeforeTheSwap(Seed):
    def assert_kept(self, caught):
        self.assertIn("old", self.datadir())
        self.assertFalse(os.path.exists(os.path.join(
            self.root, dbcopy.DATADIR + dbcopyseed.FRESH_SUFFIX)))
        self.assertFalse(any(one[:2] == ("systemctl", "stop")
                             for one in self.server.ran))
        return str(caught.exception)

    def test_an_older_holder_asks_for_the_dump(self):
        self.holder.refuse = "not a signed VIP message"
        with self.assertRaises(dbcopyseed.Fallback) as caught:
            self.seed()
        self.assertIn("makes no copy", self.assert_kept(caught))

    def test_a_replica_whose_tool_and_server_differ_asks_for_the_dump(self):
        self.server.version = "11.8.6"
        with self.assertRaises(dbcopyseed.Fallback) as caught:
            self.seed()
        self.assertIn("mariadb-backup is 11.8.9 and the running server"
                      " 11.8.6", str(caught.exception))
        self.assertEqual(self.holder.asked, [])
        self.assertIn("old", self.datadir())

    def test_a_holder_of_another_version_asks_for_the_dump(self):
        self.holder.server = "11.8.6"
        with self.assertRaises(dbcopyseed.Fallback) as caught:
            self.seed()
        self.assertIn("the holder's server is 11.8.6, this one 11.8.9",
                      str(caught.exception))
        self.assertIn("old", self.datadir())
        self.assertFalse(any(one[:2] == ("systemctl", "stop")
                             for one in self.server.ran))

    def test_a_failed_copy_on_the_holder_asks_for_the_dump(self):
        self.holder.make = lambda target, out: "mariadb-backup exited 1"
        with self.assertRaises(dbcopyseed.Fallback) as caught:
            self.seed()
        self.assertIn("exited 1", self.assert_kept(caught))

    def test_a_copy_not_ready_in_time_asks_for_the_dump(self):
        ticks = [0.0]
        self.holder.make = lambda target, out: ""

        def never(job):
            return None
        real = dbcopy.start
        with mock.patch.object(dbcopy, "start", lambda *a, **k: real(
                *a, **dict(k, spawn=never))):
            with self.assertRaises(dbcopyseed.Fallback) as caught:
                dbcopyseed.seed(
                    self.root, self.action, self.holder, VIP, AT,
                    lambda position: ("", ""), self.server,
                    clock=lambda: ticks[0],
                    sleep=lambda s: ticks.__setitem__(0, ticks[0] + s),
                    wait=12)
        self.assertIn("within 12 s", self.assert_kept(caught))

    def test_a_copy_that_differs_asks_for_the_dump(self):
        real = dbcopy.piece
        with mock.patch.object(dbcopy, "piece", lambda *a: bytes(
                len(real(*a)))):
            with self.assertRaises(dbcopyseed.Fallback) as caught:
                self.seed()
        self.assertIn("SHA-256", self.assert_kept(caught))

    def test_a_piece_that_never_comes_asks_for_the_dump(self):
        with mock.patch.object(dbcopy, "piece",
                               side_effect=dbcopy.CopyError("gone")):
            self.holder.say = self.refusing_pieces(self.holder.say)
            with self.assertRaises(dbcopyseed.Fallback) as caught:
                self.seed()
        self.assertIn("did not come", self.assert_kept(caught))

    def refusing_pieces(self, say):
        def wrapped(kind, at, body):
            if body["op"] == "piece":
                raise LinkError("refused: this node holds no such copy")
            return say(kind, at, body)
        return wrapped

    def test_no_room_asks_for_the_dump(self):
        with mock.patch.object(dbcopyseed, "MARGIN", 1 << 62):
            with self.assertRaises(dbcopyseed.Fallback) as caught:
                self.seed()
        self.assertIn("MiB", self.assert_kept(caught))

    def test_a_copy_that_cannot_be_unpacked_asks_for_the_dump(self):
        self.server.fail["mbstream"] = "mbstream: corrupt"
        with self.assertRaises(dbcopyseed.Fallback) as caught:
            self.seed()
        self.assertIn("unpacked", self.assert_kept(caught))

    def test_a_copy_that_cannot_be_prepared_asks_for_the_dump(self):
        self.server.fail["--prepare"] = "prepare failed"
        with self.assertRaises(dbcopyseed.Fallback) as caught:
            self.seed()
        self.assertIn("prepared", self.assert_kept(caught))

    def test_no_history_asks_for_the_dump(self):
        with self.assertRaises(dbcopyseed.Fallback) as caught:
            self.seed(history=lambda position: ("", "no history"))
        self.assertIn("no history", self.assert_kept(caught))

    def test_accounts_that_cannot_be_read_ask_for_the_dump(self):
        self.server.fail[dbaccounts.LIST_SQL] = "denied"
        with self.assertRaises(dbcopyseed.Fallback) as caught:
            self.seed()
        self.assertIn("accounts", self.assert_kept(caught))


class TestTheSwapIsUndone(Seed):
    def test_a_server_that_does_not_start_on_the_copy(self):
        calls = []
        real = self.server.__call__

        def runner(argv, input=None, **kwargs):
            argv = tuple(argv)
            if argv[:2] == ("systemctl", "start"):
                calls.append(argv)
                if len(calls) == 1:
                    return subprocess.CompletedProcess(argv, 1, "",
                                                       "start failed")
            return real(argv, input=input, **kwargs)
        self.server = runner
        problem = self.seed()
        self.assertIn("did not start on the copy", problem)
        self.assertIn("the old data directory is back", problem)
        self.assertIn("old", self.datadir())
        self.assertEqual(len(calls), 2)

    def test_a_server_that_does_not_stop_changes_nothing(self):
        self.server.fail["stop"] = "busy"
        problem = self.seed()
        self.assertIn("cannot stop", problem)
        self.assertIn("old", self.datadir())

    def test_replication_that_does_not_start_is_said(self):
        self.server.fail["CHANGE MASTER"] = "error 1045"
        problem = self.seed()
        self.assertIn("replication did not start", problem)
        self.assertIn("the old data directory is back", problem)
        self.assertIn("old", self.datadir())


class TestThePosition(unittest.TestCase):
    def setUp(self):
        self.fresh = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.fresh)

    def write(self, text):
        with open(os.path.join(self.fresh, dbcopyseed.INFO), "w") as fob:
            fob.write(text)

    def test_the_gtid_of_the_last_change(self):
        self.write("bin.000001\t83339\t0-2-211,1-3-4\n")
        self.assertEqual(dbcopyseed.position_of(self.fresh),
                         "0-2-211,1-3-4")

    def test_no_file_no_offset_or_a_bad_gtid(self):
        with self.assertRaises(dbcopyseed.Fallback):
            dbcopyseed.position_of(self.fresh)
        for text in ("", "bin.000001\n", "bin.000001\t4\tx-y\n"):
            self.write(text)
            with self.assertRaises(dbcopyseed.Fallback):
                dbcopyseed.position_of(self.fresh)

    def test_a_holder_that_logged_nothing_yet_names_an_empty_position(self):
        # keel#452: a new pair's holder has started its binary log and
        # logged no transaction, so mariadb-backup writes the file and
        # the offset only; every event of that log comes after the copy
        self.write("mariadb-bin.000001\t330\n")
        self.assertEqual(dbcopyseed.position_of(self.fresh), "")


class TestTheSeedChoosesItsPath(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        os.makedirs(os.path.join(self.root, dbseed.SPOOL))
        self.action = SeedReplica("fd00::2", 3306, "secret", vip=VIP)

    def test_the_physical_copy_first_then_the_dump(self):
        with mock.patch.object(dbseed.dbcopy, "available",
                               return_value=True), \
                mock.patch.object(dbseed, "_privileges", return_value=""), \
                mock.patch.object(dbseed, "_primary_accounts",
                                  return_value=({}, "")), \
                mock.patch("keel.system.dbcopyseed.seed",
                           side_effect=dbcopyseed.Fallback("old holder")), \
                mock.patch.object(dbseed, "_seed",
                                  return_value=None) as dump, \
                mock.patch.object(dbseed.dbprogress, "say") as said:
            self.assertIsNone(dbseed.seed(self.root, self.action,
                                          here=object()))
        dump.assert_called_once()
        self.assertIn("the client dump is used", said.call_args[0][0])

    def test_a_physical_seed_s_result_is_the_seed_s(self):
        with mock.patch.object(dbseed.dbcopy, "available",
                               return_value=True), \
                mock.patch.object(dbseed, "_privileges", return_value=""), \
                mock.patch.object(dbseed, "_primary_accounts",
                                  return_value=({}, "")), \
                mock.patch("keel.system.dbcopyseed.seed",
                           return_value="swap failed"), \
                mock.patch.object(dbseed, "_seed") as dump:
            self.assertEqual(dbseed.seed(self.root, self.action,
                                         here=object()), "swap failed")
        dump.assert_not_called()

    def test_a_primary_that_refuses_the_account_stops_the_seed(self):
        with mock.patch.object(dbseed.dbcopy, "available",
                               return_value=True), \
                mock.patch.object(dbseed, "_privileges",
                                  return_value="no REPLICATION"), \
                mock.patch.object(dbseed, "_seed") as dump:
            problem = dbseed.seed(self.root, self.action, here=object())
        self.assertIn("no REPLICATION", problem)
        dump.assert_not_called()

    def test_a_holder_with_roles_stops_the_seed_before_the_copy(self):
        with mock.patch.object(dbseed.dbcopy, "available",
                               return_value=True), \
                mock.patch.object(dbseed, "_privileges", return_value=""), \
                mock.patch.object(dbseed, "_primary_accounts",
                                  return_value=({}, "the primary has roles")), \
                mock.patch("keel.system.dbcopyseed.seed") as copy, \
                mock.patch.object(dbseed, "_seed") as dump:
            problem = dbseed.seed(self.root, self.action, here=object())
        self.assertIn("has roles", problem)
        copy.assert_not_called()
        dump.assert_not_called()

    def test_no_vip_or_no_tool_is_the_dump(self):
        for action, tool in ((SeedReplica("h", 1, "p"), True),
                             (self.action, False)):
            with mock.patch.object(dbseed.dbcopy, "available",
                                   return_value=tool), \
                    mock.patch("keel.system.dbcopyseed.seed") as copy, \
                    mock.patch.object(dbseed, "_seed",
                                      return_value=None) as dump:
                dbseed.seed(self.root, action, here=object())
            copy.assert_not_called()
            dump.assert_called_once()


class TestTheAccountsAfterACopy(unittest.TestCase):
    def test_nothing_to_do_when_they_match(self):
        same = {dbaccounts.Account("a", "%"):
                dbaccounts.Definition("CREATE USER `a`@`%`", ())}
        self.assertEqual(dbaccounts.kept_after_copy(same, dict(same)), "")

    def test_every_account_skips_roles_and_the_anonymous(self):
        found = dbaccounts.every_account(
            "root\tlocalhost\tN\n\tlocalhost\tN\nr\t\tY\nbad\n")
        self.assertEqual(found, [dbaccounts.Account("root", "localhost")])


if __name__ == "__main__":
    unittest.main()


class TestTheEdges(Seed):
    def test_a_holder_that_names_no_copy_asks_for_the_dump(self):
        self.holder.say = lambda kind, at, body: json.dumps(
            {"state": dbcopy.READY, "size": "big"}).encode()
        with self.assertRaises(dbcopyseed.Fallback) as caught:
            self.seed()
        self.assertIn("names no copy", str(caught.exception))

    def test_an_answer_that_is_no_object_asks_for_the_dump(self):
        self.holder.say = lambda kind, at, body: b"[]"
        with self.assertRaises(dbcopyseed.Fallback):
            self.seed()

    def test_room_on_two_filesystems(self):
        class Fs:
            def __init__(self, fsid, free):
                self.f_fsid, self.f_bavail, self.f_frsize = fsid, free, 1
        tight = {"/spool": Fs(1, 10 << 30), "/data": Fs(2, 1 << 20)}
        with mock.patch.object(dbcopyseed.os, "statvfs",
                               lambda path: tight[path]):
            self.assertIn("no room", dbcopyseed.room("/spool", "/data",
                                                     1 << 20, 1 << 30))
            tight["/data"] = Fs(2, 10 << 30)
            self.assertEqual(dbcopyseed.room("/spool", "/data", 1 << 20,
                                             1 << 30), "")
        with mock.patch.object(dbcopyseed.os, "statvfs",
                               side_effect=OSError(5, "I/O error")):
            self.assertIn("cannot read the room",
                          dbcopyseed.room("/a", "/b", 1, None))

    def test_a_tool_that_cannot_run_is_said(self):
        def runner(argv, **kwargs):
            raise FileNotFoundError(2, "No such file or directory")
        self.assertIn("cannot run sh", dbcopyseed._run(runner, ("sh",)))

    def test_the_copy_is_owned_by_the_server_s_user(self):
        tree = os.path.join(self.parent, "tree")
        os.makedirs(os.path.join(tree, "sub"))
        open(os.path.join(tree, "sub", "f"), "w").close()
        seen = []
        user = mock.Mock(pw_uid=105, pw_gid=106)
        with mock.patch.object(dbcopyseed.pwd, "getpwnam",
                               return_value=user), \
                mock.patch.object(dbcopyseed.os, "chown",
                                  lambda p, u, g: seen.append(p)), \
                mock.patch.object(dbcopyseed.os, "lchown",
                                  lambda p, u, g: seen.append(p)):
            OWNED(tree)
        self.assertEqual(len(seen), 3)
        with mock.patch.object(dbcopyseed.pwd, "getpwnam",
                               side_effect=KeyError("mysql")):
            self.assertIsNone(OWNED(tree))

    def test_a_copy_that_cannot_move_in_is_undone(self):
        real = os.rename
        calls = []

        def rename(src, dst):
            calls.append(src)
            if src.endswith(dbcopyseed.FRESH_SUFFIX):
                raise OSError(18, "Invalid cross-device link")
            return real(src, dst)
        with mock.patch.object(dbcopyseed.os, "rename", rename):
            problem = self.seed()
        self.assertIn("cannot move the copy in", problem)
        self.assertIn("old", self.datadir())

    def test_a_data_directory_that_cannot_move_aside(self):
        def rename(src, dst):
            raise OSError(16, "Device or resource busy")
        with mock.patch.object(dbcopyseed.os, "rename", rename):
            problem = self.seed()
        self.assertIn("cannot move", problem)
        self.assertIn("old", self.datadir())

    def test_accounts_unreadable_after_the_swap_are_said(self):
        real = self.server.__call__
        swapped = []

        def runner(argv, input=None, **kwargs):
            if tuple(argv)[:2] == ("systemctl", "start"):
                swapped.append(1)
            if swapped and input and input.startswith(dbaccounts.LIST_SQL):
                return subprocess.CompletedProcess(argv, 1, "", "denied")
            return real(argv, input=input, **kwargs)
        self.server = runner
        problem = self.seed()
        self.assertIn("was in place, but", problem)
        self.assertIn("old", self.datadir())

    def test_a_swap_cut_short_puts_the_old_directory_back_first(self):
        datadir = os.path.join(self.root, dbcopy.DATADIR)
        os.rename(datadir, datadir + dbcopyseed.ASIDE_SUFFIX)
        self.assertIsNone(self.seed())
        self.assertIn("copied", self.datadir())

    def test_a_copy_too_large_for_the_link_asks_for_the_dump(self):
        with mock.patch.object(dbcopyseed, "MAX_COPY", 10):
            with self.assertRaises(dbcopyseed.Fallback) as caught:
                self.seed()
        self.assertIn("the link can carry", str(caught.exception))


class TestTheFollowAsksTheHolder(unittest.TestCase):
    """keel.system.dbfollow._seed: the VIP and the node's channel go to
    the seed only when the seed's host is the holder of the pair"""

    def seeded(self, holder: str, spec: str = "/etc/keel/instance.yaml"):
        from keel.system import dbfollow, dbpair
        state = mock.Mock()
        state.credential.value = "secret"
        state.pair = dbpair.PairState(vip=VIP, own_key=None,
                                      holder_address=holder)
        found = dbfollow.Followed(lambda line: None)
        found.spec = spec
        with mock.patch.object(dbfollow, "_ask", return_value="1"), \
                mock.patch.object(dbfollow.dbtls, "options_lines",
                                  return_value=""), \
                mock.patch.object(dbfollow.dbtls, "master_options",
                                  return_value=""), \
                mock.patch.object(dbfollow, "_here",
                                  return_value="here") as here, \
                mock.patch.object(dbfollow.dbseed, "seed",
                                  return_value="stop") as seed:
            dbfollow._seed("/", AT, 3306, state, (), found, None)
        return seed.call_args, here

    def test_the_holder_s_address_gives_the_vip_and_the_channel(self):
        call, here = self.seeded(AT)
        self.assertEqual(call.args[1].vip, VIP)
        self.assertEqual(call.kwargs["here"], "here")
        here.assert_called_once_with("/", "/etc/keel/instance.yaml")

    def test_another_address_or_no_spec_is_the_dump_alone(self):
        for holder, spec in (("fd00::9", "/etc/keel/instance.yaml"),
                             (AT, "")):
            call, here = self.seeded(holder, spec)
            self.assertEqual(call.args[1].vip, "")
            self.assertIsNone(call.kwargs["here"])
