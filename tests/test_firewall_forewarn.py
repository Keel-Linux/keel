# Copyright (c) 2026 KeelLinux maintainers
"""The first close is said before anything is changed (handbook 0106)

A node that a person moves to enforce for the first time, as rule B of
decision 0097 does on an existing simple node whose spec now names its
appliance, can lose public ports a person uses: IPv4 22 (decision 0098,
answer 6) and Webmin on 12321. keel spec apply says them in one line
before its first action, and the dry run says the same line. A node that
is already in enforce, with the same ports closed, is not told again.
"""

import contextlib
import io
from unittest import mock

from test_access_ssh_person import SshCase, declared
from test_system_firewall import SSHD, WEBMIN_UDP
from test_system_firewall import doc as fwdoc

from keel import commands, exits
from keel.inspect.tree import File
from keel.system.actions import Note, Plan, Step
from keel.system.firewall import FIELD, Forewarn, forewarned


def warned(found) -> list[str]:
    return [one.summary for one in found if isinstance(one, Forewarn)]


class TestForewarn(SshCase):
    def first(self, spec=None, **fields):
        return self.actions(spec=spec or declared(), state=self.state(
            listeners=(SSHD, WEBMIN_UDP), listeners_source="ss", **fields))

    def test_the_first_enforce_says_each_public_port_it_closes(self):
        said = warned(self.first(spec=fwdoc(enabled=None)))
        self.assertEqual(len(said), 1)
        self.assertIn("udp 0.0.0.0:12321 of webmin.service (miniserv.pl)",
                      said[0])
        self.assertIn("tcp 22 on IPv4", said[0])
        self.assertIn("--dry-run", said[0])
        self.assertIn("firewall.allow", said[0])

    def test_a_forewarning_is_a_note_and_counts_no_change(self):
        found = self.first(spec=fwdoc(enabled=None))
        one = next(one for one in found if isinstance(one, Forewarn))
        self.assertIsInstance(one, Note)
        self.assertEqual(Step(FIELD, (one,)).changes, 0)

    def test_a_node_already_in_enforce_is_not_told_again(self):
        text = self.narrowed_file()
        found = self.actions(spec=declared(), state=self.state(
            file=File("/r/x", text), recorded="enforce",
            listeners=(SSHD, WEBMIN_UDP), listeners_source="ss"))
        self.assertEqual(warned(found), [])

    def test_report_closes_nothing_and_says_nothing(self):
        found = self.first(spec=fwdoc(enabled=None, state="report"))
        self.assertEqual(warned(found), [])

    def test_the_first_boot_run_keeps_ipv4_22_and_does_not_name_it(self):
        said = warned(self.first(spec=fwdoc(enabled=None), boot_run=True))
        self.assertEqual(len(said), 1)
        self.assertNotIn("tcp 22 on IPv4", said[0])

    def test_unread_sockets_are_said_as_every_undeclared_port(self):
        found = self.actions(spec=fwdoc(enabled=None, state="enforce"),
                             state=self.state(listeners=None,
                                              listeners_source="ss failed"))
        said = warned(found)
        self.assertEqual(len(said), 1)
        self.assertIn("could not be read: ss failed", said[0])

    def test_under_a_root_unread_sockets_are_not_said(self):
        found = self.actions(spec=fwdoc(enabled=None, state="enforce"),
                             live=False, state=self.state(
                                 listeners=None,
                                 listeners_source="not the live system"))
        self.assertFalse(any("could not be read" in line
                             for line in warned(found)))

    def test_forewarned_gathers_them_from_the_plan(self):
        plan = Plan((Step("x", (Note("a"),)),
                     Step(FIELD, (Note("b"), Forewarn("c")))))
        self.assertEqual(forewarned(plan), ["c"])


class TestApplySaysItFirst(SshCase):
    def run_apply(self, dry_run):
        plan = Plan((Step("users.admin", (Note("first"),)),
                     Step(FIELD, (Forewarn("closes tcp 22 on IPv4"),))))
        seen = []

        def execute(plan, effects, dry, label):
            seen.append("execute")
            return mock.Mock(lines=["users.admin: first"], failed=0,
                             summary=lambda: "done")

        out = io.StringIO()
        with mock.patch("keel.commands.manifest_facts", return_value=None), \
                mock.patch("keel.system.filesync.undeclared_problem",
                           return_value=None), \
                mock.patch("keel.system.observe"), \
                mock.patch("keel.system.plan", return_value=plan), \
                mock.patch("keel.system.execute", side_effect=execute), \
                mock.patch("keel.commands.record_overlays"), \
                contextlib.redirect_stdout(out):
            code = commands.apply_system({"version": 1}, self.root,
                                         dry_run, label="apply --system",
                                         attended=True)
        return code, out.getvalue().splitlines()

    def test_the_apply_says_it_before_its_first_action(self):
        code, lines = self.run_apply(False)
        self.assertEqual(code, exits.OK)
        self.assertEqual(lines[0], "apply --system: before any change:"
                         " closes tcp 22 on IPv4")
        self.assertEqual(lines[1], "users.admin: first")

    def test_the_dry_run_says_the_same(self):
        _, lines = self.run_apply(True)
        self.assertEqual(lines[0], "apply --system: before any change:"
                         " closes tcp 22 on IPv4")
