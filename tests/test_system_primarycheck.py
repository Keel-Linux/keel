# Copyright (c) 2026 KeelLinux maintainers
"""The check address of a pair (decision 0045, section 10 A)

Each node of a pair serves https://<name>/.well-known/keel/primary. The
DNS servers check it, and give the address of a node only while it
answers 200 with the token of the pair. It answers 200 only while all
five conditions of the note are true at the time of the request; each
failure of keel itself (stopped, hung, an old result) gives 503.
"""

import os
import shutil
import socket
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

from keel.system import dbpair, pairtoken, primarycheck

VIP = "fd00:6b65:1::ffff:100"
TOKEN = "ab" * 16
SPEC = """\
version: 1
appliance:
  name: lnmp
  vip: fd00:6b65:1::ffff:100
installation:
  mode: cloud_advanced
database:
  server:
    engine: {engine}
    role: primary
"""


def pair(**changes) -> dbpair.PairState:
    found = dict(vip=VIP, own_key="k0", peer_key="k1",
                 peer_address="fd00::2", role=dbpair.PRIMARY,
                 holder_address="fd00::1")
    found.update(changes)
    return dbpair.PairState(**found)


class Done:
    def __init__(self, stdout: str = "", returncode: int = 0):
        self.stdout, self.returncode = stdout, returncode


class Node(unittest.TestCase):
    """A scratch root that is the writable primary of its pair"""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        self.spec = os.path.join(self.root, "instance.yaml")
        self.engine("mariadb")
        self.role("primary")
        pairtoken.write(self.root, TOKEN)
        self.state = pair()
        self.wg0 = f"4: wg0    inet6 {VIP}/128 scope global\n"
        self.answers = {"mariadb": "0\n", "psql": "f\n"}
        self.calls: list[list[str]] = []
        self.users: list[str | None] = []

    def engine(self, name: str) -> None:
        with open(self.spec, "w") as fob:
            fob.write(SPEC.format(engine=name))

    def role(self, role: str, replicates: str = "database",
             vip: str = VIP) -> None:
        path = os.path.join(self.root, dbpair.ROLE_FILE)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fob:
            fob.write(f"role={role}\nreplicates={replicates}\nvip={vip}\n")

    def output(self, argv):
        return self.wg0

    def runner(self, argv, **kwargs):
        self.calls.append(list(argv))
        self.users.append(kwargs.get("user"))
        self.assertLessEqual(kwargs.get("timeout", 99),
                             primarycheck.STEP_TIMEOUT)
        for word, answer in self.answers.items():
            if word in argv:
                if isinstance(answer, Exception):
                    raise answer
                return Done(answer)
        return Done("", 1)

    def examine(self) -> primarycheck.Verdict:
        with mock.patch("keel.system.dbpair.observe_pair",
                        return_value=self.state):
            return primarycheck.examine(self.root, self.spec, self.output,
                                        self.runner)


class TestTheFiveConditions(Node):
    def test_the_writable_primary_passes_with_the_token(self):
        found = self.examine()
        self.assertEqual((found.ok, found.token), (True, TOKEN), found.why)

    def test_a_role_file_that_says_replica_fails(self):
        self.role("replica")
        self.assertIn("role file", self.examine().why)

    def test_a_role_file_of_another_vip_fails(self):
        self.role("primary", vip="fd00:6b65:1::ffff:101")
        self.assertFalse(self.examine().ok)

    def test_no_role_file_fails(self):
        os.remove(os.path.join(self.root, dbpair.ROLE_FILE))
        self.assertIn("role file", self.examine().why)

    def test_the_vip_not_on_wg0_fails(self):
        self.wg0 = "4: wg0    inet6 fd00::1/64 scope global\n"
        self.assertIn("wg0", self.examine().why)

    def test_ip_that_does_not_answer_fails(self):
        self.wg0 = None
        self.assertIn("wg0", self.examine().why)

    def test_the_mark_of_the_holder_s_doubt_fails(self):
        mark = os.path.join(self.root, "var/lib/keel/vip",
                            f"{VIP}.unconfirmed")
        os.makedirs(os.path.dirname(mark), exist_ok=True)
        open(mark, "w").close()
        self.assertIn("doubt", self.examine().why)

    def test_a_fenced_node_fails(self):
        self.state = pair(fenced=True)
        self.assertIn("fenced", self.examine().why)

    def test_a_node_that_released_the_vip_fails(self):
        self.state = pair(released=True)
        self.assertIn("released", self.examine().why)

    def test_a_node_whose_claim_is_not_the_newest_fails(self):
        self.state = pair(role=dbpair.REPLICA)
        self.assertFalse(self.examine().ok)

    def test_a_node_in_no_pair_fails(self):
        self.state = None
        self.assertIn("no pair", self.examine().why)

    def test_mariadb_read_only_fails(self):
        self.answers["mariadb"] = "1\n"
        self.assertIn("read only", self.examine().why)

    def test_a_database_that_does_not_answer_fails(self):
        self.answers["mariadb"] = subprocess.TimeoutExpired("mariadb", 1)
        self.assertIn("database", self.examine().why)
        self.answers["mariadb"] = OSError("no client")
        self.assertIn("database", self.examine().why)

    def test_postgresql_in_recovery_fails(self):
        self.engine("postgresql")
        self.assertTrue(self.examine().ok)
        self.answers["psql"] = "t\n"
        self.assertIn("read only", self.examine().why)

    def test_the_database_is_never_asked_through_runuser(self):
        # runuser's PAM session writes two journal lines at each call,
        # and the check runs each second
        self.examine()
        self.engine("postgresql")
        self.examine()
        self.assertEqual([argv[0] for argv in self.calls], ["mariadb", "psql"])
        self.assertEqual(self.users, [None, "postgres"])

    def test_a_pair_of_files_only_asks_no_database(self):
        self.role("primary", replicates="files")
        self.answers["mariadb"] = "1\n"
        self.assertTrue(self.examine().ok)
        self.assertEqual(self.calls, [])

    def test_no_token_fails(self):
        os.remove(os.path.join(self.root, pairtoken.TOKEN))
        self.assertIn("token", self.examine().why)

    def test_a_spec_that_cannot_be_read_fails(self):
        with open(self.spec, "w") as fob:
            fob.write("version: [\n")
        found = primarycheck.examine(self.root, self.spec, self.output,
                                     self.runner)
        self.assertFalse(found.ok)

    def test_the_database_is_asked_only_after_the_cheap_checks(self):
        self.wg0 = ""
        self.examine()
        self.assertEqual(self.calls, [])


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


class TestTheAnswer(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.verdict = primarycheck.Verdict(True, "", TOKEN)
        self.watch = primarycheck.Watch(lambda: self.verdict, self.clock)

    def test_a_fresh_pass_is_200_with_the_token(self):
        self.watch.once()
        status, body = self.watch.answer("GET", primarycheck.PATH)
        self.assertEqual((status, body), (200, f"keel-primary {TOKEN}\n"))

    def test_a_query_string_changes_nothing(self):
        self.watch.once()
        self.assertEqual(
            self.watch.answer("GET", primarycheck.PATH + "?x=1")[0], 200)

    def test_before_the_first_result_it_is_503(self):
        status, body = self.watch.answer("GET", primarycheck.PATH)
        self.assertEqual(status, 503)
        self.assertNotIn(TOKEN, body)

    def test_a_failed_result_is_503_without_the_token(self):
        self.verdict = primarycheck.Verdict(False, "the VIP is not on wg0")
        self.watch.once()
        status, body = self.watch.answer("GET", primarycheck.PATH)
        self.assertEqual(status, 503)
        self.assertNotIn(TOKEN, body)

    def test_a_result_that_is_too_old_is_503(self):
        self.watch.once()
        self.clock.now += primarycheck.FRESH + 0.1
        self.assertEqual(self.watch.answer("GET", primarycheck.PATH)[0], 503)

    def test_an_examination_that_raises_is_a_failure(self):
        def broken():
            raise RuntimeError("boom")
        watch = primarycheck.Watch(broken, self.clock)
        watch.once()
        self.assertEqual(watch.answer("GET", primarycheck.PATH)[0], 503)

    def test_another_path_is_404_and_another_method_405(self):
        self.watch.once()
        self.assertEqual(self.watch.answer("GET", "/")[0], 404)
        self.assertEqual(self.watch.answer("POST", primarycheck.PATH)[0], 405)

    def test_head_is_answered_as_get(self):
        self.watch.once()
        self.assertEqual(self.watch.answer("HEAD", primarycheck.PATH)[0], 200)

    def test_the_loop_examines_again_until_it_is_stopped(self):
        count = []

        def examine():
            count.append(1)
            if len(count) == 3:
                stop.set()
            return self.verdict
        stop = threading.Event()
        primarycheck.Watch(examine, self.clock).loop(stop, every=0)
        self.assertEqual(len(count), 3)


class TestTheServer(unittest.TestCase):
    """The responder on a unix socket, as systemd hands it over"""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.path = os.path.join(self.dir, "check.sock")
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(self.path)
        self.listener.listen(8)
        self.verdict = primarycheck.Verdict(True, "", TOKEN)
        self.watch = primarycheck.Watch(lambda: self.verdict)
        self.watch.once()
        self.server = primarycheck.server(self.listener, self.watch)
        thread = threading.Thread(target=self.server.serve_forever,
                                  daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def get(self, method: str = "GET",
            path: str = primarycheck.PATH) -> bytes:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(5)
            client.connect(self.path)
            client.sendall(f"{method} {path} HTTP/1.0\r\nHost: x\r\n\r\n"
                           .encode())
            data = b""
            while chunk := client.recv(4096):
                data += chunk
        return data

    def test_the_primary_answers_200_no_store_with_the_token(self):
        data = self.get()
        self.assertTrue(data.startswith(b"HTTP/1.0 200"), data)
        self.assertIn(b"Cache-Control: no-store", data)
        self.assertTrue(data.endswith(f"keel-primary {TOKEN}\n".encode()))

    def test_a_node_that_is_not_the_primary_answers_503(self):
        self.verdict = primarycheck.Verdict(False, "read only")
        self.watch.once()
        data = self.get()
        self.assertTrue(data.startswith(b"HTTP/1.0 503"), data)
        self.assertNotIn(TOKEN.encode(), data)

    def test_head_has_no_body_and_post_is_refused(self):
        self.assertTrue(self.get("HEAD").rstrip().endswith(b"no-store"))
        self.assertTrue(self.get("POST").startswith(b"HTTP/1.0 405"))

    def test_the_socket_of_systemd_is_taken(self):
        with mock.patch.dict(os.environ, {"LISTEN_FDS": "1",
                                          "LISTEN_PID": str(os.getpid())}), \
                mock.patch("socket.socket", return_value="taken") as made:
            self.assertEqual(primarycheck.inherited(), "taken")
        made.assert_called_once_with(fileno=primarycheck.SD_FIRST_FD)

    def test_no_socket_of_systemd_is_none(self):
        with mock.patch.dict(os.environ, {"LISTEN_FDS": "1",
                                          "LISTEN_PID": "1"}):
            self.assertIsNone(primarycheck.inherited())
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(primarycheck.inherited())


class TestServe(unittest.TestCase):
    def test_without_the_socket_of_systemd_it_refuses(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(primarycheck.serve("/", "/x.yaml"), 2)

    def test_it_serves_the_socket_of_systemd_and_stops_its_loop(self):
        made = mock.Mock()
        made.serve_forever.side_effect = KeyboardInterrupt
        with mock.patch("keel.system.primarycheck.inherited",
                        return_value="sock"), \
                mock.patch("keel.system.primarycheck.server",
                           return_value=made) as built, \
                mock.patch("keel.system.primarycheck.examine",
                           return_value=primarycheck.Verdict(False)):
            with self.assertRaises(KeyboardInterrupt):
                primarycheck.serve("/", "/x.yaml")
        self.assertEqual(built.call_args[0][0], "sock")

    def test_the_cli_runs_it(self):
        import argparse

        from keel.mesh import vipcli
        args = argparse.Namespace(root="/", spec="/x.yaml")
        with mock.patch("keel.system.primarycheck.serve",
                        return_value=0) as served:
            self.assertEqual(vipcli.vip_serve_check(args), 0)
        served.assert_called_once_with("/", "/x.yaml")


class TestTheUnits(unittest.TestCase):
    """The socket unit listens where nginx of keel-web connects"""

    def read(self, name: str) -> str:
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(here, "debian", name)) as fob:
            return fob.read()

    def test_the_socket_is_the_one_nginx_connects_to(self):
        text = self.read("keel.keel-primary-check.socket")
        self.assertIn(f"ListenStream={primarycheck.SOCKET}\n", text)

    def test_the_service_runs_the_responder_and_starts_again(self):
        text = self.read("keel.keel-primary-check.service")
        self.assertIn("ExecStart=/usr/bin/keel vip serve-check\n", text)
        self.assertIn("Restart=always\n", text)


if __name__ == "__main__":
    unittest.main()
