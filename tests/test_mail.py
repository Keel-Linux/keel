# Copyright (c) 2026 KeelLinux maintainers
"""The mail section (handbook 0092, amendment of 2026-12-16)

Validation, the Postfix values and tables of keel.mailconf, the plan of
keel.system.mail, and inspect of keel.inspect.mail. The forms of From:
the header table rewrites are those tested on BR1 (CT 9710 to 9711).
"""

import os
import re
import tempfile
import unittest
import unittest.mock

from helpers import spec  # noqa: F401

from keel import mailconf
from keel.inspect.mail import SECRET_FILE, probe_mail
from keel.inspect.tree import NOT_PRESENT, File
from keel.spec.validate_mail import is_skip, relay_of, validate_mail
from keel.system.actions import Note, Refuse, RemoveFile, Run, WriteFile
from keel.system.mail import MailState, observe_mail, plan_mail

ABSENT = File("/x/absent", problem=NOT_PRESENT)
DEBIAN_MAIN = (
    "# See /usr/share/postfix/main.cf.dist\n"
    "smtpd_banner = $myhostname ESMTP $mail_name (Debian/GNU)\n"
    "myhostname = m-wp-a\n"
    "myorigin = $myhostname\n"
    "mydestination = $myhostname, localdomain, localhost,\n"
    "    localhost.localdomain\n"
    "relayhost =\n"
    "inet_interfaces = localhost\n"
)
OLD_SCREEN_MAIN = DEBIAN_MAIN.replace("relayhost =\n", "") + (
    "relayhost = [mail.example.net]:465\n"
    "smtp_sasl_auth_enable = yes\n"
    "smtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd\n"
    "smtp_sasl_security_options = noanonymous\n"
    "smtp_tls_security_level = may\n"
    "header_size_limit = 4096000\n"
)
RELAY = {"host": "smtp.example.org", "port": 587, "user": "me@example.org",
         "password": {"file": "/etc/keel/secrets/mail_relay_password"},
         "tls": "verify"}
DOC = {"instance": {"hostname": "m-wp-a", "fqdn": "m-wp-a.example.org"},
       "mail": {"relay": RELAY}}


def with_relay(**changes) -> dict:
    relay = {**RELAY, **changes}
    return {**DOC, "mail": {"relay": relay}}


def mail_state(main=DEBIAN_MAIN, password="s3cret pass", **overrides):
    values = dict(
        main_cf=File("/x/etc/postfix/main.cf", main) if main is not None
        else ABSENT, passwd_map=ABSENT,
        passwd_db=False, sender_map=ABSENT, from_checks=ABSENT,
        old_map=False, old_db=False, password=password)
    values.update(overrides)
    return MailState(**values)


def actions(doc, state, live=False, available=frozenset()):
    [step] = plan_mail(doc, state, live, available)
    return list(step.actions)


def written(found, path):
    return [a for a in found if isinstance(a, WriteFile) and a.path == path]


class TestValidate(unittest.TestCase):
    def check(self, relay, files=False):
        return validate_mail({"relay": relay}, files)

    def test_absent_or_empty_is_valid(self):
        self.assertEqual(validate_mail(None), [])
        self.assertEqual(validate_mail({}), [])

    def test_not_a_mapping(self):
        self.assertEqual(validate_mail("on"), ["mail: must be a mapping"])

    def test_relay_is_required_and_keys_are_known(self):
        self.assertEqual(validate_mail({"queue": 1}), [
            "mail.queue: unknown key",
            "mail.relay: required: skip, or the relay"])

    def test_skip_in_any_case(self):
        self.assertEqual(self.check("skip"), [])
        self.assertEqual(self.check("SKIP"), [])
        self.assertTrue(is_skip(" Skip "))
        self.assertEqual(self.check("direct"),
                         ["mail.relay: must be skip or a mapping"])

    def test_the_amendment_example_is_valid(self):
        self.assertEqual(self.check({**RELAY, "send_as": "me@example.org"}),
                         [])

    def test_host_is_required_and_a_name_for_verify(self):
        self.assertIn("mail.relay.host: required", self.check({}))
        self.assertIn("mail.relay.host: domain \"bad_host\" is invalid",
                      self.check({"host": "bad_host"}))
        self.assertEqual(self.check({"host": "192.0.2.1"}), [
            "mail.relay.host: tls verify needs a name, because a"
            " certificate does not name an IP address; use encrypt"])
        self.assertEqual(self.check({"host": "2001:db8::25",
                                     "tls": "encrypt"}), [])

    def test_unknown_key_tls_and_port(self):
        found = self.check({"host": "h.example.org", "tls": "none",
                            "port": 70000, "mx": 1})
        self.assertIn("mail.relay.mx: unknown key", found)
        self.assertIn("mail.relay.tls: must be one of verify, encrypt, may",
                      found)
        self.assertIn("mail.relay.port: must be a port number between 1 and"
                      " 65535", found)

    def test_may_is_refused_with_a_password_and_with_465(self):
        found = self.check({**RELAY, "tls": "may"})
        self.assertTrue(any("may is refused with a password" in one
                            for one in found))
        found = self.check({"host": "h.example.org", "port": 465,
                            "tls": "may"})
        self.assertTrue(any("may is refused with port 465" in one
                            for one in found))
        self.assertEqual(self.check({"host": "h.example.org",
                                     "tls": "may"}), [])

    def test_user_and_password_come_together(self):
        self.assertEqual(
            self.check({"host": "h.example.org", "user": "me"}),
            ["mail.relay.user, mail.relay.password: give both or neither"])

    def test_user_that_cannot_go_in_a_table_is_refused(self):
        for user in ("me you", "me$x", "", 5, "a#b"):
            found = self.check({**RELAY, "user": user})
            self.assertTrue(any(one.startswith("mail.relay.user: must be")
                                for one in found), user)

    def test_password_is_a_file_reference(self):
        self.assertIn("mail.relay.password: must be a mapping",
                      self.check({**RELAY, "password": "clear"}))
        found = self.check({**RELAY, "password": {"generate": True}})
        self.assertIn("mail.relay.password: must be a file: the relay gives"
                      " the password", found)

    def test_the_secret_file_is_checked_when_asked(self):
        found = self.check({**RELAY, "password": {"file": "/nonexistent"}},
                           files=True)
        self.assertTrue(any(one.startswith("mail.relay.password:")
                            for one in found))

    def test_send_as_is_a_plain_address(self):
        for value in ("nobody", "a b@example.org", "x$1@example.org",
                      "<me@example.org>", "a/b@example.org"):
            self.assertTrue(self.check({**RELAY, "send_as": value}), value)

    def test_the_spec_knows_the_key(self):
        from keel.spec.validate import validate
        found = validate({"version": 1, "mail": {"relay": "skip"}},
                         check_secret_files=False)
        self.assertEqual(found, [])

    def test_relay_of(self):
        self.assertIsNone(relay_of({}))
        self.assertIsNone(relay_of({"mail": "x"}))
        self.assertEqual(relay_of({"mail": {"relay": "skip"}}), "skip")


class TestConf(unittest.TestCase):
    def test_values_join_continuations_and_last_one_wins(self):
        values = mailconf.values_of(DEBIAN_MAIN + "relayhost = [a]:25\n")
        self.assertEqual(values["mydestination"],
                         "$myhostname, localdomain, localhost,"
                         " localhost.localdomain")
        self.assertEqual(values["relayhost"], "[a]:25")
        self.assertEqual(mailconf.values_of(None), {})

    def test_with_values_sets_in_place_appends_and_removes(self):
        text = DEBIAN_MAIN + "relayhost = [old]:25\n"
        out = mailconf.with_values(text, {
            "relayhost": "[new]:587", "mydestination": None,
            "notify_classes": "bounce"})
        self.assertIn("# See /usr/share/postfix/main.cf.dist\n", out)
        self.assertEqual(out.count("relayhost"), 1)
        self.assertIn("relayhost = [new]:587\ninet_interfaces", out)
        self.assertNotIn("mydestination", out)
        self.assertNotIn("localhost.localdomain", out)
        self.assertTrue(out.endswith("notify_classes = bounce\n"))
        self.assertIn("smtpd_banner = $myhostname ESMTP", out)

    def test_a_comment_that_names_a_key_stays(self):
        text = "# relayhost = [x]:25\n  \nrelayhost = [x]:25\n"
        out = mailconf.with_values(text, {"relayhost": None})
        self.assertEqual(out, "# relayhost = [x]:25\n  \n")

    def test_changes_count_an_empty_value_as_absent(self):
        self.assertEqual(mailconf.changes({"relayhost": ""},
                                          {"relayhost": None}), {})
        self.assertEqual(mailconf.changes({}, {"a": "1"}), {"a": "1"})

    def test_origin(self):
        self.assertEqual(mailconf.origin(DOC), "m-wp-a.example.org")
        self.assertEqual(mailconf.origin({"app": {"domain": "b.example.org."}}),
                         "b.example.org")
        self.assertIsNone(mailconf.origin({"app": {"domain": "localhost"}}))
        self.assertIsNone(mailconf.origin({}))

    def test_wanted_for_a_relay_with_a_password_on_587(self):
        values = mailconf.wanted(RELAY, DOC)
        self.assertEqual(values["relayhost"], "[smtp.example.org]:587")
        self.assertEqual(values["smtp_tls_security_level"], "secure")
        self.assertEqual(values["smtp_tls_CAfile"], mailconf.CA_FILE)
        self.assertIsNone(values["smtp_tls_wrappermode"])
        self.assertEqual(values["smtp_sasl_password_maps"],
                         "hash:/etc/postfix/keel_relay_passwd")
        self.assertEqual(values["myhostname"], "m-wp-a.example.org")
        self.assertEqual(values["myorigin"], "$myhostname")
        self.assertIsNone(values["sender_canonical_maps"])

    def test_port_465_is_wrapper_mode_and_encrypt(self):
        values = mailconf.wanted({**RELAY, "port": 465, "tls": "encrypt"},
                                 DOC)
        self.assertEqual(values["smtp_tls_wrappermode"], "yes")
        self.assertEqual(values["smtp_tls_security_level"], "encrypt")
        self.assertIsNone(values["smtp_tls_CAfile"])

    def test_send_as_writes_the_two_tables(self):
        values = mailconf.wanted({**RELAY, "send_as": "me@example.org"}, {})
        self.assertEqual(values["sender_canonical_classes"],
                         "envelope_sender")
        self.assertEqual(values["smtp_header_checks"],
                         "regexp:/etc/postfix/keel_from_header")
        self.assertNotIn("myhostname", values)

    def test_skip_is_direct_delivery_with_opportunistic_tls(self):
        values = mailconf.wanted("skip", DOC)
        self.assertIsNone(values["relayhost"])
        self.assertEqual(values["smtp_tls_security_level"], "may")
        self.assertEqual(values["notify_classes"], mailconf.NOTIFY_CLASSES)
        self.assertIn("bounce", values["notify_classes"].split(", "))

    def test_a_relay_sends_no_copy_of_each_bounce(self):
        # keel#463: the copy goes to postmaster, root, security.alerts: a
        # relay that refuses that address makes a new bounce of each one
        for relay in (RELAY, {**RELAY, "send_as": "me@example.org"}):
            values = mailconf.wanted(relay, DOC)
            self.assertEqual(values["notify_classes"], "resource, software")

    def test_relay_of_values(self):
        self.assertEqual(mailconf.relay_of_values({"relayhost": "[h]:465"}),
                         ("h", 465))
        self.assertEqual(mailconf.relay_of_values({"relayhost": "h.example"}),
                         ("h.example", 25))
        self.assertEqual(mailconf.relay_of_values({"relayhost": "h:2525"}),
                         ("h", 2525))
        self.assertIsNone(mailconf.relay_of_values({"relayhost": " "}))
        self.assertIsNone(mailconf.relay_of_values({"relayhost": "[a]b:c"}))

    def test_login_of_a_table(self):
        self.assertEqual(
            mailconf.login_of("# c\n\n[h]:587 me@x.org:p:w d\n"),
            ("me@x.org", "p:w d"))
        self.assertIsNone(mailconf.login_of("[h]:587 nologin\n"))
        self.assertIsNone(mailconf.login_of(None))

    def test_send_as_of(self):
        self.assertEqual(mailconf.send_as_of(mailconf.sender_table("a@b.c")),
                         "a@b.c")
        self.assertIsNone(mailconf.send_as_of("x\n"))

    def test_posix_escape(self):
        self.assertEqual(mailconf.posix_escape("a.b+c@d"), r"a\.b\+c@d")


def canonical(table: str, address: str) -> str:
    """Look ADDRESS up in a Postfix regexp canonical table as Postfix
    does: the first pattern that matches gives the result, ${N} its
    group; no match keeps the address"""
    for line in table.splitlines():
        if line.startswith("#"):
            continue
        pattern, result = re.fullmatch(r"/(.*)/ (\S+)", line).groups()
        found = re.search(pattern, address, re.IGNORECASE)
        if found:
            return re.sub(r"\$\{(\d)\}",
                          lambda m: found.group(int(m.group(1))), result)
    return address


def rewrite(table: str, header: str) -> str:
    """Apply a Postfix regexp header table as Postfix does: the first
    rule that matches decides; DUNNO keeps the header"""
    for line in table.splitlines():
        if line.startswith("#"):
            continue
        match = re.fullmatch(r"/(.*)/ (DUNNO|REPLACE (.*))", line)
        pattern = match.group(1).replace("[:space:]", r"\s")
        found = re.search(pattern, header, re.IGNORECASE)
        if not found:
            continue
        if match.group(2) == "DUNNO":
            return header
        return re.sub(r"\$\{(\d)\}", lambda m: found.group(int(m.group(1))),
                      match.group(3))
    return header


class TestFromTable(unittest.TestCase):
    TABLE = mailconf.from_table("me@example.org")

    def test_each_tested_form(self):
        cases = {
            'From: "Word Press" <wordpress@d.example>':
                'From: "Word Press (wordpress@d.example)" <me@example.org>',
            "From: WordPress <wordpress@d.example>":
                'From: "WordPress (wordpress@d.example)" <me@example.org>',
            "From: W <wordpress@d.example>":
                'From: "W (wordpress@d.example)" <me@example.org>',
            "From: =?UTF-8?B?V29yZA==?= <wordpress@d.example>":
                'From: =?UTF-8?B?V29yZA==?= "(wordpress@d.example)"'
                " <me@example.org>",
            "From: wordpress@d.example":
                'From: "wordpress@d.example" <me@example.org>',
            "From: <wordpress@d.example>":
                'From: "wordpress@d.example" <me@example.org>',
            "From: x (y) <z@d.example>": "From: <me@example.org>",
        }
        for header, expected in cases.items():
            self.assertEqual(rewrite(self.TABLE, header), expected, header)

    def test_send_as_itself_is_kept(self):
        for header in ("From: root <me@example.org>", "From: me@example.org"):
            self.assertEqual(rewrite(self.TABLE, header), header)

    def test_the_sender_table(self):
        self.assertEqual(mailconf.sender_table("me@example.org").splitlines()[-1],
                         "/^.+$/ me@example.org")

    def test_postfix_keeps_its_own_senders(self):
        # keel#463: a notice from double-bounce@ that fails is discarded,
        # which stops a loop; rewritten to send_as it makes new bounces.
        # DUNNO is not a result of a canonical table: an identity capture
        table = mailconf.sender_table("me@example.org")
        self.assertNotIn("DUNNO", table)
        cases = {
            # the null sender of a bounce: Postfix looks it up quoted, ""
            # (seen with cleanup -v on a real node), and /^.+$/ matched it
            '""': '""',
            "double-bounce@node.example.org": "double-bounce@node.example.org",
            "Double-Bounce@node.example.org": "Double-Bounce@node.example.org",
            "double-bounce": "double-bounce",
            "MAILER-DAEMON@node.example.org": "MAILER-DAEMON@node.example.org",
            "mailer-daemon": "mailer-daemon",
            "wordpress@node.example.org": "me@example.org",
            "root@node.example.org": "me@example.org",
            "xdouble-bounce@node.example.org": "me@example.org",
        }
        for sender, expected in cases.items():
            self.assertEqual(canonical(table, sender), expected, sender)
        self.assertEqual(mailconf.send_as_of(table), "me@example.org")

    def test_a_notice_of_postfix_keeps_its_from(self):
        for header in ("From: MAILER-DAEMON@node.example.org (Mail Delivery"
                       " System)",
                       "From: Mail Delivery System"
                       " <MAILER-DAEMON@node.example.org>",
                       "From: double-bounce@node.example.org"):
            self.assertEqual(rewrite(self.TABLE, header), header)
        # only the address of the header counts, not a name or a tag
        for header in ("From: WordPress <wordpress+mailer-daemon@node>",
                       'From: "John mailer-daemon@evil" <wordpress@node>'):
            self.assertIn("<me@example.org>", rewrite(self.TABLE, header))


class TestPlan(unittest.TestCase):
    def test_no_section_plans_nothing(self):
        self.assertEqual(plan_mail({}, None, True, frozenset()), [])
        self.assertEqual(plan_mail({}, mail_state(), True, frozenset()), [])

    def test_unreadable_main_cf_is_refused(self):
        [refusal] = actions(DOC, mail_state(main_cf=ABSENT))
        self.assertIsInstance(refusal, Refuse)
        self.assertIn("is postfix installed?", refusal.describe())

    def test_unreadable_or_bad_password_is_refused(self):
        found = actions(DOC, mail_state(password=None,
                                        password_problem="not 0600"))
        self.assertEqual(found[0].describe(), "the relay password: not 0600")
        for bad in ("", "a\nb"):
            [refusal] = actions(DOC, mail_state(password=bad))
            self.assertIn("must be one line", refusal.describe())

    def test_a_relay_on_the_live_system(self):
        found = actions(DOC, mail_state(), live=True,
                        available=frozenset({"postmap", "systemctl"}))
        [table] = written(found, mailconf.PASSWD_MAP)
        self.assertEqual(table.mode, 0o600)
        self.assertEqual(table.content,
                         "[smtp.example.org]:587 me@example.org:s3cret pass\n")
        self.assertNotIn("s3cret", table.describe())
        [main] = written(found, mailconf.MAIN_CF)
        self.assertIn("relayhost = [smtp.example.org]:587\n", main.content)
        self.assertIn("myhostname = m-wp-a.example.org\n", main.content)
        self.assertNotIn("s3cret", main.content)
        runs = [a.argv for a in found if isinstance(a, Run)]
        self.assertEqual(runs, [
            ("postmap", "hash:/etc/postfix/keel_relay_passwd"),
            ("systemctl", "try-reload-or-restart", "postfix.service")])

    def test_unchanged_relay_is_a_note(self):
        main = mailconf.with_values(
            DEBIAN_MAIN, mailconf.wanted(RELAY, DOC))
        state = mail_state(main=main, passwd_db=True, passwd_map=File(
            "/x/p", "[smtp.example.org]:587 me@example.org:s3cret pass\n"))
        self.assertEqual(
            [a.describe() for a in actions(DOC, state)],
            ["unchanged (relay [smtp.example.org]:587)"])

    def test_a_missing_db_is_made_again(self):
        main = mailconf.with_values(
            DEBIAN_MAIN, mailconf.wanted(RELAY, DOC))
        state = mail_state(main=main, passwd_map=File(
            "/x/p", "[smtp.example.org]:587 me@example.org:s3cret pass\n"))
        found = actions(DOC, state, live=True,
                        available=frozenset({"postmap"}))
        self.assertEqual([a.describe() for a in found], [
            "postmap /etc/postfix/keel_relay_passwd (postmap"
            " hash:/etc/postfix/keel_relay_passwd)",
            "postfix not reloaded: systemctl not found"])

    def test_off_the_live_system_nothing_runs(self):
        found = actions(DOC, mail_state())
        notes = [a.describe() for a in found if isinstance(a, Note)]
        self.assertEqual(notes, ["postmap not run: not the live system",
                                 "postfix not reloaded: not the live system"])
        found = actions(DOC, mail_state(), live=True)
        self.assertIn("postmap not run: postmap not found",
                      [a.describe() for a in found])

    def test_the_old_screen_is_replaced_and_its_tables_removed(self):
        doc = with_relay(port=465, tls="encrypt", send_as="me@example.org")
        state = mail_state(main=OLD_SCREEN_MAIN, old_map=True, old_db=True)
        found = actions(doc, state, live=True,
                        available=frozenset({"postmap", "systemctl"}))
        [main] = written(found, mailconf.MAIN_CF)
        for line in ("smtp_tls_wrappermode = yes",
                     "smtp_tls_security_level = encrypt",
                     "relayhost = [smtp.example.org]:465",
                     "sender_canonical_classes = envelope_sender",
                     "header_size_limit = 4096000"):
            self.assertIn(line + "\n", main.content)
        self.assertNotIn("sasl_passwd", main.content)
        self.assertNotIn("= may", main.content)
        self.assertEqual(len(written(found, mailconf.SENDER_MAP)), 1)
        self.assertEqual(len(written(found, mailconf.FROM_CHECKS)), 1)
        # the old tables go after the reload, when Postfix no longer
        # reads them
        kinds = [type(a).__name__ for a in found]
        self.assertEqual(kinds[-3:], ["Run", "RemoveFile", "RemoveFile"])
        self.assertEqual([a.path for a in found if isinstance(a, RemoveFile)],
                         ["etc/postfix/sasl_passwd",
                          "etc/postfix/sasl_passwd.db"])

    def test_skip_removes_the_relay_and_keel_tables(self):
        main = mailconf.with_values(
            DEBIAN_MAIN, mailconf.wanted({**RELAY, "send_as": "a@b.org"},
                                         DOC))
        state = mail_state(
            main=main, passwd_map=File("/x/p", "x"), passwd_db=True,
            sender_map=File("/x/s", "x"), from_checks=File("/x/f", "x"),
            password=None)
        doc = {**DOC, "mail": {"relay": "skip"}}
        found = actions(doc, state)
        [main_cf] = written(found, mailconf.MAIN_CF)
        self.assertNotIn("relayhost", main_cf.content)
        self.assertNotIn("smtp_sasl", main_cf.content)
        self.assertIn("smtp_tls_security_level = may\n", main_cf.content)
        self.assertEqual(
            sorted(a.path for a in found if isinstance(a, RemoveFile)),
            sorted([mailconf.PASSWD_MAP, mailconf.PASSWD_MAP + ".db",
                    mailconf.SENDER_MAP, mailconf.FROM_CHECKS]))

    def test_unchanged_skip_and_send_as_tables_are_notes(self):
        main = mailconf.with_values(DEBIAN_MAIN, mailconf.wanted("skip", DOC))
        doc = {**DOC, "mail": {"relay": "skip"}}
        self.assertEqual([a.describe() for a in actions(doc, mail_state(
            main=main, password=None))], ["unchanged (direct delivery)"])
        relay = {"host": "relay.internal", "tls": "encrypt",
                 "send_as": "a@b.org"}
        doc = {"mail": {"relay": relay}}
        main = mailconf.with_values(DEBIAN_MAIN, mailconf.wanted(relay, doc))
        state = mail_state(
            main=main, password=None,
            sender_map=File("/x/s", mailconf.sender_table("a@b.org")),
            from_checks=File("/x/f", mailconf.from_table("a@b.org")))
        self.assertEqual([a.describe() for a in actions(doc, state)],
                         ["unchanged (relay [relay.internal]:587)"])

    def test_a_relay_with_no_login(self):
        relay = {"host": "relay.internal", "tls": "may"}
        found = actions({"mail": {"relay": relay}}, mail_state(password=None))
        [main] = written(found, mailconf.MAIN_CF)
        self.assertIn("relayhost = [relay.internal]:587\n", main.content)
        self.assertNotIn("smtp_sasl_auth_enable", main.content)
        self.assertEqual(written(found, mailconf.PASSWD_MAP), [])


class TestObserve(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.root, "etc/postfix"))
        with open(os.path.join(self.root, "etc/postfix/main.cf"), "w") as f:
            f.write(DEBIAN_MAIN)
        self.secret = os.path.join(self.root, "secret")
        fd = os.open(self.secret, os.O_WRONLY | os.O_CREAT, 0o600)
        with os.fdopen(fd, "w") as fob:
            fob.write("pw\n")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.root)

    def test_no_section_observes_nothing(self):
        self.assertIsNone(observe_mail(self.root, {}))

    def test_the_password_is_read_from_its_file(self):
        doc = with_relay(password={"file": self.secret})
        found = observe_mail(self.root, doc)
        self.assertEqual(found.password, "pw")
        self.assertTrue(found.main_cf.readable)
        self.assertNotIn("pw", repr(found).replace("passwd", ""))

    def test_a_missing_password_file_is_a_problem(self):
        doc = with_relay(password={"file": self.secret + ".none"})
        found = observe_mail(self.root, doc)
        self.assertIsNone(found.password)
        self.assertTrue(found.password_problem)

    def test_skip_reads_no_password(self):
        found = observe_mail(self.root, {"mail": {"relay": "skip"}})
        self.assertIsNone(found.password)
        self.assertFalse(found.old_map)


class TestInspect(unittest.TestCase):
    def test_no_main_cf_no_section(self):
        self.assertEqual(probe_mail(ABSENT, ABSENT, ABSENT, ABSENT),
                         (None, []))

    def test_no_relayhost_is_skip(self):
        section, _ = probe_mail(File("/x/main.cf", DEBIAN_MAIN), ABSENT,
                                ABSENT, ABSENT)
        self.assertEqual(section, {"relay": "skip"})

    def test_the_old_screen_relay(self):
        section, findings = probe_mail(
            File("/x/main.cf", OLD_SCREEN_MAIN), ABSENT,
            File("/x/sasl_passwd", "[mail.example.net]:465 me@x.org:pw\n"),
            ABSENT)
        self.assertEqual(section, {"relay": {
            "host": "mail.example.net", "port": 465, "tls": "may",
            "user": "me@x.org", "password": {"file": SECRET_FILE}}})
        self.assertFalse(any("pw" in f.line() for f in findings))

    def test_keel_relay_with_send_as(self):
        main = mailconf.with_values(DEBIAN_MAIN, mailconf.wanted(
            {**RELAY, "send_as": "me@example.org"}, DOC))
        section, _ = probe_mail(
            File("/x/main.cf", main),
            File("/x/p", "[smtp.example.org]:587 me@example.org:pw\n"),
            ABSENT, File("/x/s", mailconf.sender_table("me@example.org")))
        self.assertEqual(section["relay"]["tls"], "verify")
        self.assertEqual(section["relay"]["send_as"], "me@example.org")

    def test_a_relay_with_no_tls_level_reads_none(self):
        section, _ = probe_mail(
            File("/x/main.cf", "relayhost = [h]:25\n"), ABSENT, ABSENT,
            ABSENT)
        self.assertEqual(section["relay"], {"host": "h", "port": 25,
                                            "tls": "none"})


if __name__ == "__main__":
    unittest.main()


class TestSecurityReview(unittest.TestCase):
    """What the security review of 2026-12-16 found, now refused"""

    def test_a_host_cannot_add_lines_to_main_cf(self):
        for host in ("fe80::1%x\nalways_bcc = spy@evil.example\nz",
                     "smtp\n.example.com", " smtp.example.org",
                     "fe80::1%eth0", "a$b.example.org"):
            found = validate_mail({"relay": {"host": host,
                                             "tls": "encrypt"}}, False)
            self.assertTrue(found, repr(host))

    def test_an_ipv6_relay_is_bracketed_for_postfix(self):
        relay = {**RELAY, "host": "2001:db8::25", "tls": "encrypt"}
        self.assertEqual(mailconf.wanted(relay, {})["relayhost"],
                         "[ipv6:2001:db8::25]:587")
        self.assertTrue(mailconf.passwd_line(relay, "p").startswith(
            "[ipv6:2001:db8::25]:587 "))
        self.assertEqual(mailconf.relay_of_values(
            {"relayhost": "[ipv6:2001:db8::25]:587"}), ("2001:db8::25", 587))

    def test_a_policy_table_is_removed_with_a_relay(self):
        self.assertIsNone(mailconf.wanted(RELAY, {})["smtp_tls_policy_maps"])

    def test_from_cannot_hide_behind_send_as_or_break_quotes(self):
        table = mailconf.from_table("me@example.org")
        self.assertEqual(
            rewrite(table, "From: ceo@bank.example, <me@example.org>"),
            "From: <me@example.org>")
        self.assertEqual(rewrite(table, "From: a\\"), "From: <me@example.org>")
        self.assertEqual(
            rewrite(table, "From: =?UTF-8?B?a,b:c?= <x@d.example>"),
            "From: <me@example.org>")

    def test_the_table_content_is_never_in_a_repr(self):
        self.assertNotIn("s3cret", repr(WriteFile("p", "s3cret", 0o600, None,
                                                  "x")))

    def test_an_existing_wider_file_gets_the_mode_first(self):
        from keel.system.effects import Effects
        root = tempfile.mkdtemp()
        path = os.path.join(root, "t")
        with open(path, "w") as fob:
            fob.write("old")
        os.chmod(path, 0o644)
        seen = []
        real = os.fchmod

        def spy(fd, mode):
            seen.append(os.fstat(fd).st_size)
            real(fd, mode)
        with unittest.mock.patch("os.fchmod", side_effect=spy):
            Effects(root).write(WriteFile("t", "new", 0o600, None, "w"))
        self.assertEqual(seen, [0])
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        import shutil
        shutil.rmtree(root)


class TestNoRecipientRewrite(unittest.TestCase):
    """smtp_generic_maps also rewrites the recipients: a catch-all sent a
    password reset for a Gmail address to the send_as mailbox (field
    report of 2026-12-16). keel never writes it, and removes one set by
    hand, with a relay and with direct delivery."""

    STOPGAP = DEBIAN_MAIN + (
        "smtp_generic_maps = regexp:/etc/postfix/generic_relay\n")

    def test_a_stopgap_generic_map_is_removed(self):
        for doc in (with_relay(send_as="me@example.org"), DOC,
                    {**DOC, "mail": {"relay": "skip"}}):
            [main] = written(actions(doc, mail_state(main=self.STOPGAP)),
                             mailconf.MAIN_CF)
            self.assertNotIn("smtp_generic_maps", main.content)
            self.assertIn("myhostname", main.content)

    def test_the_rewrite_names_only_the_sender(self):
        values = mailconf.wanted(
            {**RELAY, "send_as": "me@example.org"}, DOC)
        self.assertIsNone(values["smtp_generic_maps"])
        self.assertEqual(values["sender_canonical_classes"],
                         "envelope_sender")
        self.assertNotIn("recipient", " ".join(
            str(v) for v in values.values() if v))
