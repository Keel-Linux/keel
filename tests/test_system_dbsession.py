# Copyright (c) 2026 KeelLinux maintainers
"""keel.system.dbsession: one open database client for the check address
(keel#378). A fake client stands in for psql: it reads the statements on
standard input and answers as a file in its directory says, so a test
can change the answer, make it slow, or end it."""

import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from keel.system import dbsession

FAKE = r'''
import os, sys, time
here = sys.argv[1]
def said(name, default=""):
    try:
        return open(os.path.join(here, name)).read().strip()
    except OSError:
        return default
if said("refuse"):
    sys.exit(2)
with open(os.path.join(here, "starts"), "a") as fob:
    fob.write("1\n")
for line in sys.stdin:
    line = line.strip()
    if said("die"):
        sys.exit(2)
    if line.startswith("SELECT 'keel-round-"):
        print(line.split("'")[1], flush=True)
    elif line:
        time.sleep(float(said("delay", "0") or 0))
        print(said("answer", "f"), flush=True)
'''


class Session(unittest.TestCase):
    def setUp(self):
        self.here = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.here)
        self.script = os.path.join(self.here, "fake.py")
        with open(self.script, "w") as fob:
            fob.write(FAKE)
        self.argvs = []
        self.options = []
        self.accepted = ""
        self.session = dbsession.Session(
            "postgresql", self.popen, start_timeout=2.0, query_timeout=0.5,
            accepts=lambda limit: self.accepted)
        self.addCleanup(self.session.close)

    def popen(self, argv, **options):
        self.argvs.append(argv)
        self.options.append({k: v for k, v in options.items()
                             if k in ("user", "cwd")})
        options.pop("user", None)
        options.pop("cwd", None)
        return subprocess.Popen([sys.executable, "-I", self.script,
                                 self.here], **options)

    def say(self, name, text):
        with open(os.path.join(self.here, name), "w") as fob:
            fob.write(text)

    def starts(self):
        try:
            return len(open(os.path.join(self.here, "starts")).readlines())
        except OSError:
            return 0


class TestTheOpenClient(Session):
    def test_one_client_answers_every_round(self):
        for _ in range(5):
            self.assertEqual(self.session.ask(), "")
        self.assertEqual(self.starts(), 1)

    def test_a_demotion_is_seen_on_the_same_client(self):
        self.assertEqual(self.session.ask(), "")
        self.say("answer", "t")
        self.assertEqual(self.session.ask(), "the database is read only")
        self.say("answer", "f")
        self.assertEqual(self.session.ask(), "")
        self.assertEqual(self.starts(), 1)

    def test_no_answer_in_time_is_unknown_and_the_client_goes(self):
        self.assertEqual(self.session.ask(), "")
        self.say("delay", "1.5")
        found = self.session.ask()
        self.assertTrue(found.startswith(dbsession.SLOW), found)
        self.assertIsNone(self.session.process)
        # the late answer of that round is never read: a new client
        self.say("delay", "0")
        self.say("answer", "t")
        self.assertEqual(self.session.ask(), "the database is read only")
        self.assertEqual(self.starts(), 2)

    def test_a_client_that_ended_is_started_again_in_the_same_round(self):
        self.assertEqual(self.session.ask(), "")
        self.session.process.kill()
        self.session.process.wait()
        self.assertEqual(self.session.ask(), "")
        self.assertEqual(self.starts(), 2)

    def test_a_server_that_refuses_is_a_refusal(self):
        self.say("refuse", "1")
        self.assertEqual(self.session.ask(), "the database did not answer")
        self.assertEqual(self.session.ask(), "the database did not answer")

    def test_an_open_client_whose_server_stops_is_a_refusal(self):
        self.assertEqual(self.session.ask(), "")
        self.say("die", "1")
        self.say("refuse", "1")
        self.assertEqual(self.session.ask(), "the database did not answer")

    def test_a_client_that_cannot_start(self):
        def broken(argv, **options):
            raise OSError("no psql")
        session = dbsession.Session("postgresql", broken)
        self.assertIn("could not start", session.ask())

    def test_postgresql_runs_as_its_user_and_never_through_runuser(self):
        self.session.ask()
        self.assertEqual(self.argvs[0][0], "psql")
        self.assertNotIn("runuser", self.argvs[0])
        self.assertEqual(self.options[0], {"user": "postgres", "cwd": "/"})

    def test_mariadb_asks_read_only_as_root_unbuffered(self):
        self.say("answer", "0")
        session = dbsession.Session("mariadb", self.popen)
        self.addCleanup(session.close)
        self.assertEqual(session.ask(), "")
        self.say("answer", "1")
        self.assertEqual(session.ask(), "the database is read only")
        argv = self.argvs[-1]
        self.assertEqual(argv[0], "mariadb")
        self.assertIn("--unbuffered", argv)
        self.assertEqual(self.options[-1], {})

    def test_the_sessions_keep_one_client_per_engine(self):
        made = []

        class Fake:
            def __init__(self, engine):
                made.append(engine)

            def ask(self):
                return ""
        sessions = dbsession.Sessions(Fake)
        for _ in range(3):
            self.assertEqual(sessions("postgresql"), "")
        self.assertEqual(made, ["postgresql"])


class TestNewConnections(Session):
    """PostgreSQL: the open client answers while the postmaster is stopped
    (SIGSTOP on the BR1 test VM gave no 503); each passing round also asks
    the socket for a new connection"""

    def test_a_server_that_takes_no_new_connection_is_refused(self):
        self.assertEqual(self.session.ask(), "")
        self.accepted = "the database takes no new connection: refused"
        self.assertIn("no new connection", self.session.ask())

    def test_a_read_only_answer_needs_no_connection_check(self):
        self.say("answer", "t")
        self.accepted = "never asked"
        self.assertEqual(self.session.ask(), "the database is read only")

    def test_the_socket_is_the_one_the_server_names(self):
        """psql finds the cluster through pg_wrapper, whose port can be
        another than 5432: the SSLRequest goes where the server listens"""
        self.say("answer", "f\t5433\t/run/pg")
        asked = []
        session = dbsession.Session("postgresql", self.popen)
        self.addCleanup(session.close)
        with mock.patch.object(dbsession, "pg_accepts",
                               side_effect=lambda path, limit:
                               asked.append(path) or ""):
            self.assertEqual(session.ask(), "")
        self.assertEqual(asked, ["/run/pg/.s.PGSQL.5433"])

    def test_mariadb_has_no_connection_check(self):
        self.assertIsNone(dbsession.Session("mariadb").accepts)
        self.assertIsNotNone(dbsession.Session("postgresql").accepts)


class Socket(unittest.TestCase):
    def setUp(self):
        import socket
        self.here = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.here)
        self.path = os.path.join(self.here, ".s.PGSQL.5432")
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(self.path)
        self.server.listen(4)
        self.addCleanup(self.server.close)


class TestPgAccepts(Socket):
    def answer(self, reply):
        import threading

        def serve():
            conn, _ = self.server.accept()
            data = conn.recv(8)
            if data == dbsession.SSL_REQUEST and reply:
                conn.sendall(reply)
            conn.close()
        threading.Thread(target=serve, daemon=True).start()

    def test_a_backend_that_answers_n_or_s_takes_connections(self):
        for reply in (b"N", b"S"):
            self.answer(reply)
            self.assertEqual(dbsession.pg_accepts(self.path, 1.0), "")

    def test_a_postmaster_that_does_not_accept_is_unknown(self):
        # listening, never accepted: as a stopped postmaster
        found = dbsession.pg_accepts(self.path, 0.3)
        self.assertTrue(found.startswith(dbsession.SLOW), found)

    def test_no_socket_is_a_refusal(self):
        found = dbsession.pg_accepts(os.path.join(self.here, "none"), 0.3)
        self.assertIn("takes no new connection", found)
        self.assertFalse(found.startswith(dbsession.SLOW))

    def test_a_closed_connection_is_a_refusal(self):
        self.answer(b"")
        found = dbsession.pg_accepts(self.path, 1.0)
        self.assertEqual(found, "the database takes no new connection")


class TestTheLimits(unittest.TestCase):
    def test_one_round_with_no_answer_is_absorbed(self):
        """a pass, a round that waits QUERY_TIMEOUT for nothing, and the
        next round of an open client land within FRESH"""
        from keel.system import primarycheck
        self.assertLessEqual(primarycheck.EVERY + dbsession.QUERY_TIMEOUT
                             + primarycheck.EVERY, primarycheck.FRESH)
        self.assertLess(dbsession.START_TIMEOUT, primarycheck.FRESH)


if __name__ == "__main__":
    unittest.main()
