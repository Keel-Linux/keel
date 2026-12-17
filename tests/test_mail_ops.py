# Copyright (c) 2026 KeelLinux maintainers
"""keel mail test, check, flush and adopt (0092, amendment 2026-12-16)

The SMTP client, journalctl, postqueue and the clock are replaced, so no
test sends a message; adopt runs on a scratch root.
"""

import io
import json
import os
import shutil
import smtplib
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace

from helpers import spec  # noqa: F401

from keel import commands, mailconf
from keel.cli import build_parser
from keel.system import mailops
from keel.system.actions import RemoveFile, WriteFile


class FakeSmtp:
    replies = {"mail": (250, b"ok"), "rcpt": (250, b"ok"),
               "data": (250, b"2.0.0 Ok: queued as 4F2A1623EB")}
    sent: list = []

    def __init__(self, host, port, timeout):
        self.address = (host, port)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def ehlo(self):
        return 250, b"hi"

    def mail(self, sender):
        return self.replies["mail"]

    def rcpt(self, to):
        return self.replies["rcpt"]

    def data(self, body):
        FakeSmtp.sent.append(body)
        return self.replies["data"]


def smtp_with(**replies):
    return type("Smtp", (FakeSmtp,), {
        "replies": {**FakeSmtp.replies, **replies}})


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def journal(*batches):
    """Each read returns the next batch of lines, then the last again"""
    calls = list(batches)

    def read(since):
        return calls.pop(0) if len(calls) > 1 else calls[0]
    return read


SENT = ("4F2A1623EB: to=<a@example.org>, relay=10.0.0.1[10.0.0.1]:587,"
        " delay=0.2, dsn=2.0.0, status=sent (250 2.0.0 Ok: queued as X)")
DEFERRED = ("4F2A1623EB: to=<a@example.org>, relay=none, delay=20,"
            " dsn=4.4.1, status=deferred (connect timed out)")
BOUNCED = ("4F2A1623EB: to=<a@example.org>, relay=h[1.2.3.4]:587,"
           " dsn=5.7.1, status=bounced (host said: 553 5.7.1 not owned)")


class TestSend(unittest.TestCase):
    def run_test(self, smtp=FakeSmtp, read=journal([SENT]), wait=10):
        clock = Clock()
        return mailops.test("a@example.org", "root", "node.example.org",
                            wait, smtp, read, clock, clock.sleep,
                            lambda: 1000.0)

    def test_sent_shows_the_status_line(self):
        result = self.run_test()
        self.assertEqual(result.code, mailops.OK)
        self.assertEqual(result.lines, (
            "queued as 4F2A1623EB, to a@example.org", SENT))
        self.assertIn(b"Subject: keel mail test from node.example.org",
                      FakeSmtp.sent[-1])

    def test_the_line_comes_after_some_polls(self):
        result = self.run_test(read=journal([], ["other"], [SENT]))
        self.assertEqual(result.code, mailops.OK)

    def test_deferred_and_bounced_fail_with_the_reason(self):
        for line in (DEFERRED, BOUNCED):
            result = self.run_test(read=journal([line]))
            self.assertEqual(result.code, mailops.FAILED)
            self.assertEqual(result.lines[-1], line)

    def test_a_later_sent_line_wins(self):
        result = self.run_test(read=journal([DEFERRED, SENT]))
        self.assertEqual(result.code, mailops.OK)

    def test_no_line_in_time(self):
        result = self.run_test(read=journal([]), wait=3)
        self.assertEqual(result.code, mailops.NO_RESULT)
        self.assertIn("no result after 3 s", result.lines[-1])

    def test_refusals_of_the_local_postfix(self):
        for replies in ({"mail": (553, b"no")}, {"rcpt": (554, b"no")},
                        {"data": (451, b"later")},
                        {"data": (250, b"ok, no id")}):
            result = self.run_test(smtp=smtp_with(**replies))
            self.assertEqual(result.code, mailops.FAILED, replies)
            self.assertIn("did not take the message", result.lines[0])

    def test_no_postfix_at_all(self):
        def refused(*args, **kwargs):
            raise ConnectionRefusedError("refused")
        result = self.run_test(smtp=refused)
        self.assertEqual(result.code, mailops.FAILED)

    def test_a_reply_as_text(self):
        result = self.run_test(smtp=smtp_with(
            data=(250, "2.0.0 Ok: queued as 4F2A1623EB")))
        self.assertEqual(result.code, mailops.OK)

    def test_journal_since_asks_journalctl(self):
        seen = []

        def run(argv, **kwargs):
            seen.append(argv)
            return SimpleNamespace(stdout="a\nb\n", returncode=0)
        self.assertEqual(mailops.journal_since(12.7, run), ["a", "b"])
        self.assertEqual(seen[0][-2:], ("--since", "@12"))


def queue(*entries):
    return "\n".join(json.dumps(one) for one in entries) + "\nnot json\n"


def postqueue(text, code=0, stderr=""):
    def run(argv, **kwargs):
        return SimpleNamespace(stdout=text, returncode=code, stderr=stderr)
    return run


class TestCheck(unittest.TestCase):
    NOW = 100000.0
    LATE = {"queue_name": "deferred", "arrival_time": NOW - 3600,
            "recipients": [{"address": "a@x", "delay_reason":
                            "SASL authentication failed"}]}
    NEW = {"queue_name": "deferred", "arrival_time": NOW - 60,
           "recipients": [{"address": "a@x"}]}
    ACTIVE = {"queue_name": "active", "arrival_time": NOW - 60}
    OTHER = {"queue_name": "corrupt", "arrival_time": NOW - 9999}

    def check(self, text, older=15, code=0):
        return mailops.check(older, postqueue(text, code, "no"),
                             lambda: self.NOW)

    def test_nothing_late(self):
        result = self.check(queue(self.NEW, self.ACTIVE, self.OTHER))
        self.assertEqual(result.code, mailops.OK)
        self.assertEqual(result.lines, (
            "mail queue: 2 waiting, none for 15 minutes or more",))

    def test_an_active_message_held_long_counts(self):
        held = {**self.ACTIVE, "arrival_time": self.NOW - 1200}
        self.assertEqual(self.check(queue(held)).code, mailops.FAILED)

    def test_a_late_message_fails_with_its_reason(self):
        result = self.check(queue(self.LATE, self.NEW))
        self.assertEqual(result.code, mailops.FAILED)
        self.assertEqual(result.lines[0],
                         "mail queue: 1 message(s) waiting for 15 minutes"
                         " or more; the oldest for 60 minutes: SASL"
                         " authentication failed")

    def test_zero_minutes_counts_any_and_no_reason(self):
        result = self.check(queue(self.NEW), older=0)
        self.assertEqual(result.code, mailops.FAILED)
        self.assertTrue(result.lines[0].endswith("no reason given"))

    def test_postqueue_fails(self):
        result = self.check("", code=1)
        self.assertEqual(result.code, mailops.FAILED)
        self.assertEqual(result.lines, ("postqueue -j failed: no",))

    def test_flush_requeues_then_flushes(self):
        seen = []

        def run(argv, **kwargs):
            seen.append(argv)
            return SimpleNamespace(stdout="", returncode=0, stderr="")
        self.assertEqual(mailops.flush(run).code, mailops.OK)
        self.assertEqual(seen, [mailops.REQUEUE, mailops.FLUSH])
        result = mailops.flush(postqueue("", 1, "fatal"))
        self.assertEqual(result, mailops.Result(
            mailops.FAILED, ("postsuper -r ALL failed: fatal",)))


OLD_MAIN = (
    "myhostname = node\nmyorigin = $myhostname\n"
    "relayhost = [mail.example.net]:465\n"
    "smtp_sasl_auth_enable = yes\n"
    "smtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd\n"
    "smtp_sasl_security_options = noanonymous\n"
    "smtp_tls_security_level = may\n"
)


class TestAdopt(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.postfix = os.path.join(self.root, "etc/postfix")
        os.makedirs(self.postfix)
        self.write("main.cf", OLD_MAIN)
        self.write("sasl_passwd", "[mail.example.net]:465 me@example.org:p w\n")
        self.write("sasl_passwd.db", "db")

    def tearDown(self):
        shutil.rmtree(self.root)

    def write(self, name, text):
        with open(os.path.join(self.postfix, name), "w") as fob:
            fob.write(text)

    def read(self, name):
        with open(os.path.join(self.postfix, name)) as fob:
            return fob.read()

    def test_the_old_relay_and_its_password(self):
        relay, password = mailops.old_relay(self.root)
        self.assertEqual(relay, {
            "host": "mail.example.net", "port": 465, "user": "me@example.org",
            "password": {}, "tls": "encrypt", "send_as": "me@example.org"})
        self.assertEqual(password, "p w")

    def test_a_login_that_is_not_an_address_sets_no_send_as(self):
        self.write("sasl_passwd", "[mail.example.net]:465 apikey:pw\n")
        relay, _ = mailops.old_relay(self.root)
        self.assertNotIn("send_as", relay)

    def test_no_old_relay(self):
        os.remove(os.path.join(self.postfix, "sasl_passwd"))
        self.assertIsNone(mailops.old_relay(self.root))
        self.assertIsNone(mailops.adopt(self.root, False, frozenset(), {}))

    def test_a_spec_with_a_mail_section_is_not_touched(self):
        self.assertIsNone(mailops.adopt(self.root, False, frozenset(),
                                        {"mail": {"relay": "skip"}}))

    def test_the_plan(self):
        doc = {"instance": {"fqdn": "node.example.org"}}
        plan = mailops.adopt(self.root, False, frozenset(), doc)
        [step] = plan.steps
        [table] = [a for a in step.actions if isinstance(a, WriteFile)
                   and a.path == mailconf.PASSWD_MAP]
        self.assertEqual(table.content,
                         "[mail.example.net]:465 me@example.org:p w\n")
        removed = [a.path for a in step.actions if isinstance(a, RemoveFile)]
        self.assertEqual(removed, ["etc/postfix/sasl_passwd",
                                   "etc/postfix/sasl_passwd.db"])

    def test_the_command_on_a_scratch_root(self):
        args = build_parser().parse_args(
            ["mail", "adopt", "--root", self.root,
             "--spec", os.path.join(self.root, "none.yaml")])
        out = io.StringIO()
        with redirect_stdout(out):
            code = commands.mail_adopt(args)
        self.assertEqual(code, 0, out.getvalue())
        main = self.read("main.cf")
        self.assertIn("smtp_tls_wrappermode = yes\n", main)
        self.assertIn("smtp_tls_security_level = encrypt\n", main)
        self.assertIn("smtp_sasl_password_maps ="
                      " hash:/etc/postfix/keel_relay_passwd\n", main)
        self.assertEqual(self.read("keel_relay_passwd"),
                         "[mail.example.net]:465 me@example.org:p w\n")
        self.assertEqual(os.stat(os.path.join(
            self.postfix, "keel_relay_passwd")).st_mode & 0o777, 0o600)
        self.assertFalse(os.path.exists(os.path.join(self.postfix,
                                                     "sasl_passwd")))
        self.assertNotIn("p w", out.getvalue())
        # once: the second run finds no old relay
        with redirect_stdout(io.StringIO()) as again:
            self.assertEqual(commands.mail_adopt(args), 0)
        self.assertIn("nothing to do", again.getvalue())


    def test_on_the_live_system_the_queue_goes_out_again(self):
        from unittest import mock
        args = build_parser().parse_args(
            ["mail", "adopt", "--root", self.root,
             "--spec", os.path.join(self.root, "none.yaml")])
        flushed = mailops.Result(0, ("flushed",))
        with mock.patch.object(commands, "ROOT_DEFAULT",
                               os.path.abspath(self.root)), \
                mock.patch.object(mailops, "flush", return_value=flushed), \
                mock.patch("keel.system.effects.Effects.apply",
                           return_value=None), \
                redirect_stdout(io.StringIO()) as out:
            self.assertEqual(commands.mail_adopt(args), 0)
        self.assertIn("mail adopt: flushed", out.getvalue())


class TestCommands(unittest.TestCase):
    def parse(self, *argv):
        return build_parser().parse_args(["mail", *argv])

    def spec_file(self, text):
        fd, path = tempfile.mkstemp(suffix=".yaml")
        with os.fdopen(fd, "w") as fob:
            fob.write(text)
        self.addCleanup(os.remove, path)
        return path

    def test_mail_test_takes_the_alerts_address(self):
        path = self.spec_file("version: 1\nsecurity:\n  alerts: skip\n"
                              "app:\n  email: owner@example.org\n")
        seen = {}

        def fake(to, sender, host, wait):
            seen.update(to=to, wait=wait)
            return mailops.Result(0, ("queued", SENT))
        original = mailops.test
        mailops.test = fake
        try:
            with redirect_stdout(io.StringIO()) as out:
                code = commands.mail_test(self.parse(
                    "test", "--spec", path, "--wait", "5"))
        finally:
            mailops.test = original
        self.assertEqual((code, seen), (0, {"to": "owner@example.org",
                                            "wait": 5.0}))
        self.assertIn(SENT, out.getvalue())

    def test_mail_test_without_an_address(self):
        args = self.parse("test", "--spec", "/nonexistent/spec.yaml")
        with redirect_stderr(io.StringIO()) as err:
            self.assertEqual(commands.mail_test(args), 1)
        self.assertIn("no address to send to", err.getvalue())

    def test_check_and_flush_print_their_lines(self):
        for name, action in (("check", "mail_check"),
                             ("flush", "mail_flush")):
            for code in (0, 1):
                original = getattr(mailops, name)
                setattr(mailops, name, lambda *a, c=code:
                        mailops.Result(c, ("line",)))
                try:
                    with redirect_stdout(io.StringIO()), \
                            redirect_stderr(io.StringIO()) as err:
                        found = getattr(commands, action)(
                            self.parse(name))
                finally:
                    setattr(mailops, name, original)
                self.assertEqual(found, code)
                self.assertEqual("Error: line" in err.getvalue(), code == 1)

    def test_loaded_ignores_a_broken_spec(self):
        path = self.spec_file("- a list\n")
        self.assertEqual(commands.loaded(path), {})
        path = self.spec_file("version: [\n")
        self.assertEqual(commands.loaded(path), {})


if __name__ == "__main__":
    unittest.main()


class TestApplyThenDiff(unittest.TestCase):
    """apply --system-only writes the relay; diff sees it as the same,
    and sees a hand edit of main.cf as drift (0092, amendment 5.6)"""

    def setUp(self):
        from test_mail import DEBIAN_MAIN
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.root = os.path.join(self.tmp, "root")
        os.makedirs(os.path.join(self.root, "etc/postfix"))
        with open(os.path.join(self.root, "etc/postfix/main.cf"), "w") as f:
            f.write(DEBIAN_MAIN)
        secret = os.path.join(self.tmp, "mail_relay_password")
        fd = os.open(secret, os.O_WRONLY | os.O_CREAT, 0o600)
        with os.fdopen(fd, "w") as fob:
            fob.write("pw-123\n")
        self.spec = os.path.join(self.tmp, "instance.yaml")
        with open(self.spec, "w") as fob:
            fob.write(
                "version: 1\ninstance:\n  hostname: blog\n"
                "  fqdn: blog.example.org\nmail:\n  relay:\n"
                "    host: smtp.example.org\n    port: 465\n"
                "    user: me@example.org\n"
                f"    password: {{file: {secret}}}\n"
                "    tls: encrypt\n    send_as: me@example.org\n")

    def cli(self, *argv):
        from keel.cli import main
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def mail_fields(self):
        _, out, _ = self.cli("diff", "--spec", self.spec, "--root",
                             self.root, "--format", "json")
        return {f["field"]: f["status"] for f in json.loads(out)["fields"]
                if f["field"].startswith("mail.")}

    def test_round_trip(self):
        code, out, err = self.cli(
            "spec", "apply", "--spec", self.spec, "--conf",
            os.path.join(self.tmp, "conf"), "--system-only", "--root",
            self.root)
        self.assertEqual(code, 0, out + err)
        self.assertNotIn("pw-123", out + err)
        with open(os.path.join(self.root, "etc/postfix/main.cf")) as fob:
            main_cf = fob.read()
        self.assertIn("smtp_tls_wrappermode = yes\n", main_cf)
        self.assertIn("myhostname = blog.example.org\n", main_cf)
        fields = self.mail_fields()
        self.assertEqual(fields, {
            "mail.relay.host": "same", "mail.relay.port": "same",
            "mail.relay.user": "same", "mail.relay.password.file":
            "not compared", "mail.relay.tls": "same",
            "mail.relay.send_as": "same"})
        with open(os.path.join(self.root, "etc/postfix/main.cf"), "a") as f:
            f.write("smtp_tls_security_level = may\n")
        self.assertEqual(self.mail_fields()["mail.relay.tls"], "drift")


class TestReviewFixes(unittest.TestCase):
    def test_a_broken_queue_line_is_skipped(self):
        text = "\n".join(["[1]", json.dumps({"queue_name": "deferred",
                                              "arrival_time": "x"}),
                          json.dumps({"queue_name": "deferred",
                                      "arrival_time": 0,
                                      "recipients": ["x"]})])
        self.assertEqual(mailops.deferred(text, 600.0), [(10.0, "")])

    def test_the_journal_lines_come_from_postfix_only(self):
        seen = []

        def run(argv, **kwargs):
            seen.append(argv)
            return SimpleNamespace(stdout="", returncode=0)
        mailops.journal_since(5, run, lambda: 107)
        self.assertIn("_UID=107", seen[0])
        mailops.journal_since(5, run, lambda: None)
        self.assertFalse(any(a.startswith("_UID") for a in seen[1]))
        self.assertIsInstance(mailops.postfix_uid(), (int, type(None)))

    def test_a_to_with_a_line_break_is_refused(self):
        args = build_parser().parse_args(
            ["mail", "test", "--to", "a@example.org\r\nRCPT TO:<x@y.org>",
             "--spec", "/nonexistent"])
        with redirect_stderr(io.StringIO()) as err:
            self.assertEqual(commands.mail_test(args), 1)
        self.assertIn("one plain email address", err.getvalue())

    def test_adopt_sets_no_send_as_from_an_unsafe_login(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root)
        os.makedirs(os.path.join(root, "etc/postfix"))
        with open(os.path.join(root, "etc/postfix/main.cf"), "w") as fob:
            fob.write("relayhost = [h.example]:587\n")
        with open(os.path.join(root, "etc/postfix/sasl_passwd"), "w") as f:
            f.write("[h.example]:587 a$1@example.org:pw\n")
        relay, _ = mailops.old_relay(root)
        self.assertNotIn("send_as", relay)


class TestRefresh(unittest.TestCase):
    """keel mail refresh (keel#463): the upgrade of keel writes the mail
    section's Postfix settings and tables again, so a node of 0.23.176 or
    0.23.177 with a relay and send_as stops the loop without an apply"""

    OLD_TABLE = ("# keel: written by keel spec apply from the mail section"
                 " (0092)\n/^.+$/ me@example.org\n")
    SPEC = ("version: 1\ninstance: {fqdn: node.example.org}\n"
            "mail:\n  relay:\n    host: mail.example.net\n    port: 25\n"
            "    tls: may\n    send_as: me@example.org\n")

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        self.postfix = os.path.join(self.root, "etc/postfix")
        os.makedirs(self.postfix)
        self.write("main.cf", "myhostname = node.example.org\n"
                   "relayhost = [mail.example.net]:25\n"
                   "notify_classes = bounce, resource, software\n")
        self.write("keel_sender_canonical", self.OLD_TABLE)
        self.spec = os.path.join(self.root, "instance.yaml")
        with open(self.spec, "w") as fob:
            fob.write(self.SPEC)

    def write(self, name, text):
        with open(os.path.join(self.postfix, name), "w") as fob:
            fob.write(text)

    def read(self, name):
        with open(os.path.join(self.postfix, name)) as fob:
            return fob.read()

    def run_refresh(self, spec_path=None):
        args = build_parser().parse_args(
            ["mail", "refresh", "--root", self.root,
             "--spec", spec_path or self.spec])
        out = io.StringIO()
        with redirect_stdout(out):
            code = commands.mail_refresh(args)
        return code, out.getvalue()

    def test_the_old_table_and_notify_classes_are_written_again(self):
        code, out = self.run_refresh()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.read("keel_sender_canonical"),
                         mailconf.sender_table("me@example.org"))
        self.assertIn("notify_classes = resource, software\n",
                      self.read("main.cf"))
        # the second run changes nothing
        code, out = self.run_refresh()
        self.assertEqual(code, 0)
        self.assertIn("unchanged", out)

    def test_no_mail_section_does_nothing(self):
        path = os.path.join(self.root, "none.yaml")
        code, out = self.run_refresh(path)
        self.assertEqual(code, 0)
        self.assertIn("no mail section", out)
        self.assertEqual(self.read("keel_sender_canonical"), self.OLD_TABLE)
