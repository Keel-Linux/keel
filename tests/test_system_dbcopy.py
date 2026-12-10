# Copyright (c) 2026 KeelLinux maintainers
"""A physical copy of a MariaDB holder, made on the holder (decision 0104)

The holder makes the copy in the background, into a directory of its
own; the other member of the pair pulls it in pieces over the members'
channel and says when it has it. Nothing is given to a member outside
the pair, or by a node that does not hold the VIP.
"""

import base64
import json
import subprocess
import os
import shutil
import socket
import stat
import tempfile
import unittest
from unittest import mock

from vip_helpers import KEYS, MESH, NOW, VIP, Pair

from keel.mesh import bridge, vipmsg, vippromote, vipserve
from keel.system import dbcopy, dbpair

DATA = bytes(range(256)) * 2000   # 512000 bytes: two pieces


def made(target: str, out: str) -> str:
    """A copy as the pipeline leaves it, without mariadb-backup"""
    with open(out, "wb") as fob:
        fob.write(DATA)
    return ""


def inline(job) -> None:
    job()


class Spool(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        os.makedirs(os.path.join(self.root, dbcopy.DATADIR))
        self.said: list[str] = []
        self.now = [1000.0]

    def start(self, make=made, spawn=inline) -> dict:
        return dbcopy.start(self.root, VIP, KEYS[1], self.said.append,
                            make=make, clock=lambda: self.now[0],
                            spawn=spawn)


class TestTheCopy(Spool):
    def test_a_copy_is_made_once_and_given_in_pieces(self):
        found = self.start()
        self.assertEqual(found["state"], dbcopy.MAKING)
        ready = dbcopy.state(self.root, VIP)
        self.assertEqual(ready["state"], dbcopy.READY)
        self.assertEqual(ready["size"], len(DATA))
        got = b""
        while len(got) < ready["size"]:
            got += dbcopy.piece(self.root, VIP, ready["id"], len(got))
        self.assertEqual(got, DATA)
        self.assertEqual(self.start()["id"], ready["id"])
        self.assertIn("is ready", "\n".join(self.said))

    def test_the_directory_is_root_s_alone(self):
        self.start()
        mode = stat.S_IMODE(os.stat(dbcopy.directory(self.root,
                                                     VIP)).st_mode)
        self.assertEqual(mode, 0o700)

    def test_done_removes_the_copy(self):
        self.start()
        copy = dbcopy.state(self.root, VIP)["id"]
        self.assertFalse(dbcopy.done(self.root, VIP, "0" * 16))
        self.assertTrue(dbcopy.done(self.root, VIP, copy))
        self.assertFalse(os.path.exists(dbcopy.directory(self.root, VIP)))

    def test_a_failed_copy_says_why_and_is_made_again(self):
        self.start(make=lambda target, out: "mariadb-backup exited 1: x")
        found = dbcopy.state(self.root, VIP)
        self.assertEqual(found["state"], dbcopy.FAILED)
        self.assertIn("exited 1", "\n".join(self.said))
        with self.assertRaises(dbcopy.CopyError):
            dbcopy.piece(self.root, VIP, found["id"], 0)
        self.assertNotEqual(self.start()["id"], found["id"])
        self.assertEqual(dbcopy.state(self.root, VIP)["state"],
                         dbcopy.READY)

    def test_a_tool_that_cannot_run_is_a_failure(self):
        def broken(target, out):
            raise FileNotFoundError(2, "No such file or directory")
        self.start(make=broken)
        self.assertIn("cannot run", dbcopy.state(self.root, VIP)["problem"])

    def test_a_copy_whose_maker_is_gone_is_made_again(self):
        found = self.start(spawn=lambda job: None)
        state = dbcopy.state(self.root, VIP)
        self.assertEqual(state["state"], dbcopy.MAKING)
        self.assertEqual(self.start(spawn=lambda job: None)["id"],
                         found["id"])
        with mock.patch.object(dbcopy, "_alive", return_value=False):
            again = self.start()
        self.assertNotEqual(again["id"], found["id"])

    def test_a_ready_copy_unused_for_an_hour_is_removed(self):
        self.start()
        first = dbcopy.state(self.root, VIP)["id"]
        path = os.path.join(dbcopy.directory(self.root, VIP), dbcopy.STATE)
        os.utime(path, (self.now[0] - 10, self.now[0] - 10))
        self.assertEqual(self.start()["id"], first)
        os.utime(path, (self.now[0] - dbcopy.EXPIRE - 1,) * 2)
        self.assertNotEqual(self.start()["id"], first)

    def test_a_piece_given_counts_as_a_use(self):
        self.start()
        found = dbcopy.state(self.root, VIP)
        path = os.path.join(dbcopy.directory(self.root, VIP), dbcopy.STATE)
        os.utime(path, (1, 1))
        dbcopy.piece(self.root, VIP, found["id"], 0)
        self.assertGreater(os.stat(path).st_mtime, 1)

    def test_an_offset_outside_the_copy_is_refused(self):
        self.start()
        found = dbcopy.state(self.root, VIP)
        with self.assertRaises(dbcopy.CopyError):
            dbcopy.piece(self.root, VIP, found["id"], len(DATA) + 1)
        with self.assertRaises(dbcopy.CopyError):
            dbcopy.piece(self.root, VIP, "other", 0)

    def test_no_room_no_copy(self):
        with mock.patch.object(dbcopy, "SPARE", 1 << 62):
            with self.assertRaises(dbcopy.CopyError) as caught:
                self.start()
        self.assertIn("MiB free", str(caught.exception))
        self.assertIsNone(dbcopy.state(self.root, VIP))

    def test_a_piece_fits_the_channel_and_the_bridge(self):
        body = json.dumps({"data": dbcopy.encoded(b"\xff"
                                                  * dbcopy.PIECE)}).encode()
        from keel.mesh.members import MAX_BODY
        self.assertLessEqual(len(body), MAX_BODY)
        line = json.dumps({"status": 200, "body":
                           base64.b64encode(body).decode()}).encode()
        self.assertLess(len(line) + 1, bridge.MAX_MESSAGE)

    def test_available_needs_both_tools(self):
        self.assertTrue(dbcopy.available(lambda name: "/usr/bin/" + name))
        self.assertFalse(dbcopy.available(
            lambda name: None if name == "zstd" else "/usr/bin/x"))


class TestTheBridgeLine(unittest.TestCase):
    def test_a_long_message_and_the_next_come_whole(self):
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        first = b"a" * 500000 + b"\n"
        right.setblocking(True)
        import threading
        sender = threading.Thread(target=lambda: right.sendall(
            first + b"b\n"))
        sender.start()
        self.assertEqual(bridge.line(left), first)
        self.assertEqual(bridge.line(left), b"b\n")
        sender.join()
        right.close()
        self.assertIsNone(bridge.line(left))


class TestTheAnswer(Pair):
    def holder(self) -> None:
        self.nodes()
        vippromote.promote(self.all[0], False, lambda line: None)
        root = self.all[0].root
        os.makedirs(os.path.join(root, dbcopy.DATADIR), exist_ok=True)
        path = os.path.join(root, dbpair.ROLE_FILE)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fob:
            fob.write(dbpair.ROLE_TEXT.format(role="primary",
                                              replicates="", vip=VIP))
        patcher = mock.patch.object(dbcopy, "available", return_value=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch.object(dbcopy, "versions",
                                    return_value=("11.8.9", ""))
        patcher.start()
        self.addCleanup(patcher.stop)
        real = dbcopy.start
        patcher = mock.patch.object(
            dbcopy, "start", lambda root, vip, asker, tell: real(
                root, vip, asker, tell, make=made, spawn=inline))
        patcher.start()
        self.addCleanup(patcher.stop)

    def ask(self, sender: int, body: dict, to: int = 0):
        return vipserve.answer(self.all[to], vipmsg.signed(
            self.all[sender].root, vipmsg.COPY, MESH.hex(), KEYS[sender],
            NOW, dict({"vip": VIP}, **body)), KEYS[sender])

    def test_the_other_member_pulls_the_copy(self):
        self.holder()
        answer = self.ask(1, {"op": "make"})
        self.assertEqual(answer.status, 200)
        found = json.loads(self.ask(1, {"op": "make"}).body)
        self.assertEqual(found["state"], dbcopy.READY)
        self.assertEqual(found["server"], "11.8.9")
        got = b""
        while len(got) < found["size"]:
            answer = self.ask(1, {"op": "piece", "id": found["id"],
                                  "offset": len(got)})
            self.assertEqual(answer.status, 200)
            got += base64.b64decode(json.loads(answer.body)["data"])
        self.assertEqual(got, DATA)
        self.assertEqual(self.ask(1, {"op": "done",
                                      "id": found["id"]}).status, 200)
        self.assertIsNone(dbcopy.state(self.all[0].root, VIP))

    def test_a_member_outside_the_pair_gets_nothing(self):
        self.holder()
        answer = self.ask(2, {"op": "make"})
        self.assertEqual(answer.status, 403)
        self.assertIsNone(dbcopy.state(self.all[0].root, VIP))

    def no(self, answer) -> str:
        """An expected no: a 200 the channel's limiter does not count"""
        self.assertEqual(answer.status, 200)
        found = json.loads(answer.body)
        self.assertEqual(found["state"], "refused")
        return found["problem"]

    def test_a_node_that_does_not_hold_the_vip_refuses(self):
        self.holder()
        self.assertIn("does not hold", self.no(self.ask(0, {"op": "make"},
                                                        to=1)))

    def test_a_holder_in_doubt_refuses(self):
        self.holder()
        with mock.patch.object(vipserve.vipstate, "unconfirmed",
                               return_value=True):
            self.assertIn("does not hold", self.no(self.ask(1, {"op":
                                                                "make"})))

    def test_a_holder_whose_role_file_says_replica_refuses(self):
        self.holder()
        with open(os.path.join(self.all[0].root, dbpair.ROLE_FILE),
                  "w") as fob:
            fob.write(dbpair.ROLE_TEXT.format(role="replica",
                                              replicates="", vip=VIP))
        self.assertIn("does not hold", self.no(self.ask(1, {"op": "make"})))

    def test_a_holder_without_the_tool_says_so(self):
        self.holder()
        with mock.patch.object(dbcopy, "available", return_value=False):
            answer = self.ask(1, {"op": "make"})
        self.assertIn("has no mariadb-backup", self.no(answer))

    def test_a_holder_whose_tool_and_server_differ_says_no(self):
        # a partial upgrade: mariadb-backup 11.8.9, the server 11.8.6
        self.holder()
        skew = ("", "mariadb-backup is 11.8.9 and the running server"
                " 11.8.6: a physical copy needs both the same")
        with mock.patch.object(dbcopy, "versions", return_value=skew):
            answer = self.ask(1, {"op": "make"})
        self.assertIn("11.8.6", self.no(answer))
        self.assertIsNone(dbcopy.state(self.all[0].root, VIP))
        self.assertFalse(os.path.exists(dbcopy.directory(self.all[0].root,
                                                         VIP)))

    def test_a_holder_without_room_says_so(self):
        self.holder()
        with mock.patch.object(dbcopy, "SPARE", 1 << 62):
            answer = self.ask(1, {"op": "make"})
        self.assertIn("MiB free", self.no(answer))

    def test_malformed_asks_are_refused(self):
        self.holder()
        self.assertEqual(self.ask(1, {"op": "drop"}).status, 400)
        self.assertEqual(self.ask(1, {"op": "piece", "id": "../x",
                                      "offset": 0}).status, 400)
        self.assertEqual(self.ask(1, {"op": "piece", "id": "ab",
                                      "offset": "0"}).status, 400)
        self.assertIn("no such copy", self.no(self.ask(
            1, {"op": "piece", "id": "ab", "offset": 0})))


if __name__ == "__main__":
    unittest.main()


class TestThePipeline(unittest.TestCase):
    """dbcopy._pipeline with stand-ins for mariadb-backup and zstd"""

    def setUp(self):
        self.where = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.where)
        self.out = os.path.join(self.where, dbcopy.FILE)

    def run_with(self, backup: str, squeeze: str) -> str:
        import sys
        with mock.patch.object(dbcopy, "BACKUP", (sys.executable, "-c",
                                                  backup)), \
                mock.patch.object(dbcopy, "COMPRESS", (sys.executable, "-c",
                                                       squeeze)):
            return dbcopy._pipeline(os.path.join(self.where, "work"),
                                    self.out)

    COPY = "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"

    def test_the_stream_lands_in_the_file(self):
        self.assertEqual(self.run_with(
            "import sys; sys.stdout.write('copy'); "
            "sys.stderr.write('[00] completed OK!\\n')", self.COPY), "")
        with open(self.out) as fob:
            self.assertEqual(fob.read(), "copy")

    def test_a_failed_backup_names_its_last_line(self):
        problem = self.run_with(
            "import sys; sys.stderr.write('Access denied\\n'); sys.exit(1)",
            self.COPY)
        self.assertIn("exited 1: Access denied", problem)

    def test_a_failed_compression_is_said(self):
        problem = self.run_with(
            "print('x')", "import sys; sys.stderr.write('no room'); "
            "sys.exit(2)")
        self.assertIn("zstd exited 2: no room", problem)

    def test_a_copy_that_never_ends_is_stopped(self):
        with mock.patch.object(dbcopy, "MAKE_WAIT", 0.5):
            problem = self.run_with("import time; time.sleep(30)",
                                    self.COPY)
        self.assertIn("did not end", problem)

    def test_no_log_is_said(self):
        self.assertEqual(dbcopy._last(self.where), "no log")


class TestTheSmallParts(Spool):
    def test_a_process_is_alive_or_not(self):
        self.assertTrue(dbcopy._alive(os.getpid()))
        self.assertFalse(dbcopy._alive(None))
        self.assertFalse(dbcopy._alive(0))
        with mock.patch.object(dbcopy.os, "kill",
                               side_effect=ProcessLookupError):
            self.assertFalse(dbcopy._alive(12345))
        with mock.patch.object(dbcopy.os, "kill",
                               side_effect=PermissionError):
            self.assertTrue(dbcopy._alive(1))

    def test_the_used_size_skips_what_vanishes(self):
        path = os.path.join(self.root, dbcopy.DATADIR, "f")
        with open(path, "wb") as fob:
            fob.write(b"x" * 10)
        self.assertEqual(dbcopy._used(os.path.join(self.root,
                                                   dbcopy.DATADIR)), 10)
        with mock.patch.object(dbcopy.os, "lstat", side_effect=OSError):
            self.assertEqual(dbcopy._used(os.path.join(
                self.root, dbcopy.DATADIR)), 0)

    def test_a_spool_that_cannot_be_read_is_said(self):
        with mock.patch.object(dbcopy.os, "statvfs",
                               side_effect=OSError(5, "I/O error")):
            self.assertIn("cannot read the room", dbcopy.room(self.root))

    def test_a_copy_replaced_while_it_was_made_is_left_alone(self):
        def make(target, out):
            dbcopy.remove(self.root, VIP)
            os.mkdir(dbcopy.directory(self.root, VIP), 0o700)
            dbcopy._write_state(self.root, VIP, {"id": "other"})
            return ""
        self.start(make=make)
        self.assertEqual(dbcopy.state(self.root, VIP), {"id": "other"})

    def test_a_directory_this_node_did_not_make_is_not_trusted(self):
        where = dbcopy.directory(self.root, VIP)
        os.makedirs(where, 0o755)
        os.chmod(where, 0o755)
        dbcopy._write_state(self.root, VIP, {"id": "x", "state": "ready",
                                             "size": 1, "sha256": "0"})
        self.assertIsNone(dbcopy.state(self.root, VIP))
        found = self.start()
        self.assertNotEqual(found["id"], "x")
        self.assertEqual(stat.S_IMODE(os.stat(where).st_mode), 0o700)

    def test_a_link_in_place_of_the_directory_is_removed(self):
        other = os.path.join(self.root, "elsewhere")
        os.mkdir(other, 0o700)
        os.makedirs(os.path.join(self.root, dbcopy.SPOOL), exist_ok=True)
        os.symlink(other, dbcopy.directory(self.root, VIP))
        self.assertIsNone(dbcopy.state(self.root, VIP))
        self.start()
        self.assertFalse(os.path.islink(dbcopy.directory(self.root, VIP)))
        self.assertEqual(os.listdir(other), [])

    def test_a_copy_without_its_state_is_stale(self):
        self.assertTrue(dbcopy._stale(self.root, VIP, {"state": "ready"},
                                      0.0))

    def test_the_copy_is_made_in_a_thread_of_its_own(self):
        import threading
        done = threading.Event()

        def make(target, out):
            done.set()
            return made(target, out)
        dbcopy.start(self.root, VIP, KEYS[1], self.said.append, make=make)
        self.assertTrue(done.wait(10))
        import time
        for _ in range(200):
            if (dbcopy.state(self.root, VIP) or {}).get("state") == \
                    dbcopy.READY:
                break
            time.sleep(0.05)
        self.assertEqual(dbcopy.state(self.root, VIP)["state"],
                         dbcopy.READY)


class TestTheVersions(unittest.TestCase):
    """mariadb-backup copies and prepares only its own server version"""

    def runner(self, tool, server, code=0):
        def run(argv, **kwargs):
            if tuple(argv) == dbcopy.TOOL_VERSION:
                out = tool
            else:
                out = server
            return subprocess.CompletedProcess(argv, code, out, "")
        return run

    TOOL = ("mariadb-backup based on MariaDB server 11.8.9-MariaDB"
            " debian-linux-gnu (x86_64)\n")

    def test_the_same_version_is_the_server_s(self):
        self.assertEqual(dbcopy.versions(self.runner(
            self.TOOL, "11.8.9-MariaDB-0+deb13u1\n")), ("11.8.9", ""))

    def test_the_tool_s_version_on_stderr_is_read(self):
        # mariadb-backup 11.8.9 writes its version line to stderr only
        # (keel#440)
        def run(argv, **kwargs):
            if tuple(argv) == dbcopy.TOOL_VERSION:
                return subprocess.CompletedProcess(argv, 0, "", self.TOOL)
            return subprocess.CompletedProcess(
                argv, 0, "11.8.9-MariaDB-0+deb13u1\n", "")
        self.assertEqual(dbcopy.versions(run), ("11.8.9", ""))

    def test_a_partial_upgrade_is_refused(self):
        server, problem = dbcopy.versions(self.runner(
            self.TOOL, "11.8.6-MariaDB-0+deb13u1\n"))
        self.assertEqual(server, "")
        self.assertIn("mariadb-backup is 11.8.9 and the running server"
                      " 11.8.6", problem)

    def test_no_version_or_a_failed_tool_is_refused(self):
        for runner in (self.runner("garbage", "11.8.9-MariaDB"),
                       self.runner(self.TOOL, "11.8.9-MariaDB", code=1)):
            server, problem = dbcopy.versions(runner)
            self.assertEqual(server, "")
            self.assertIn("no MariaDB version", problem)

    def test_a_tool_that_cannot_run_is_refused(self):
        def run(argv, **kwargs):
            raise FileNotFoundError(2, "No such file")
        server, problem = dbcopy.versions(run)
        self.assertIn("cannot run mariadb-backup", problem)
