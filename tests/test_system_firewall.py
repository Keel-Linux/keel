# Copyright (c) 2026 KeelLinux maintainers
"""apply --system: the firewall derived from the manifests (0041)

Optional and for cloud advanced only (the maintainer, 2026-09-30). The
planner is pure over a FirewallState; the lockout guards are each a
test: the SSH port must be in what the ruleset opens, nothing moves
while a network change waits for its confirmation (0018), nft checks the
file before it is loaded, and a file keel did not write is never
replaced.
"""

import dataclasses
import os
import stat
import subprocess
from os.path import join
from unittest import mock

from manifest_helpers import ManifestCase

from keel.inspect.tree import File, Tree
from keel.manifest.facts import gather
from keel.manifest.firewall import HEADER, PATH, render
from keel.system.actions import (
    Attempt,
    KeepCopy,
    RecordState,
    InstallRuleset,
    Note,
    Refuse,
    RemoveFile,
    WriteFile,
)
from keel.system.actions import Plan
from keel.system.effects import Effects
from keel.system.execute import execute
from keel.system.firewall import PROMOTED, plan_firewall, waiting_notice
from keel.system.listeners import Listener
from keel.system.fwrecord import ruleset_hash
from keel.system.fwstate import (
    RECORD,
    FirewallState,
    observe_firewall,
    ssh_ports,
)

LIVE = frozenset(("nft", "systemctl"))
STATES = {"installer": "enabled", "wireguard": "enabled",
          "etcd": "enabled", "crowdsec": "enabled"}
WG = {"address": "fd00:1::1/64", "private_key": {"file": "/etc/k"}}
ABSENT = File("/r/" + PATH, problem="not present")


def doc(enabled=True, wireguard=WG, mode="cloud_advanced",
        state=None, allow=None) -> dict:
    found = {"version": 1, "appliance": {"name": "core"},
             "installation": {"mode": mode}, "overlays": STATES}
    if enabled is not None:
        found["firewall"] = {"enabled": enabled}
    if state is not None:
        found["firewall"] = {"state": state}
    if allow is not None:
        found.setdefault("firewall", {})["allow"] = allow
    if wireguard is not None:
        found["network"] = {"overlay": {"wireguard": wireguard}}
    return found


class Answers:
    """subprocess.run answering by command name; OSError for the rest"""

    def __init__(self, table: dict):
        self.table = table
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append(tuple(argv))
        if argv[0] not in self.table:
            raise OSError(2, "No such file or directory")
        code, out = self.table[argv[0]]
        return subprocess.CompletedProcess(argv, code, out, "")


class FirewallCase(ManifestCase):
    def setUp(self):
        super().setUp()
        self.resolved = gather(self.root, "core").resolved
        # keel's state directory is root's on a node; the test's, the
        # user's (tests/test_firewall_record.py)
        owner = mock.patch("keel.system.fwrecord.ROOT_UID", os.getuid())
        owner.start()
        self.addCleanup(owner.stop)

    def state(self, **fields) -> FirewallState:
        # recorded: what keel last wrote (none on a node in the field)
        base = FirewallState(file=ABSENT, loaded=None, ssh_ports=(22,),
                             ssh_source="/r/etc/ssh/sshd_config",
                             pending=False, bridges=())
        # an established node: its record names the copy it keeps
        if fields.get("copy") and fields.get("recorded") and \
                "recorded_digest" not in fields:
            fields["recorded_digest"] = ruleset_hash(fields["copy"])
        return dataclasses.replace(base, **fields)

    def rendered(self):
        return render(self.resolved, STATES, WG)

    def actions(self, spec=None, state=None, live=True, available=LIVE,
                attended=True):
        steps = plan_firewall(spec if spec is not None else doc(),
                              self.resolved, state or self.state(), live,
                              available, attended)
        return [action for step in steps for action in step.actions]


class TestEnabled(FirewallCase):
    def test_checked_as_a_copy_put_in_place_then_loaded(self):
        """a file nft refuses never reaches the path the boot unit loads"""
        found = self.actions(state=self.state(recorded="enforce",
                                             copy=self.rendered().text))
        self.assertIsInstance(found[0], InstallRuleset)
        self.assertEqual(found[0].path, PATH)
        self.assertEqual(found[0].content, self.rendered().text)
        self.assertEqual(found[0].describe(), (
            f"write /{PATH} (enforce): public tcp 22, 12320, 12321 and udp"
            " 51820,"
            " mesh tcp 2379, 2380 on wg0; checked by nft -c as a copy"
            " first, so a file nft refuses is never put in place (mode"
            " 0600)"))
        self.assertEqual([a.argv for a in found[1:]], [
            ("nft", "-f", f"/{PATH}")])

    def test_the_ssh_ports_unknown_is_refused_and_never_guessed(self):
        found = self.actions(state=self.state(
            ssh_ports=(), ssh_source="sshd -T failed and /r/etc/ssh/"
            "sshd_config cannot be read"))
        self.assertEqual([type(a) for a in found], [Refuse])
        self.assertEqual(found[0].describe(), (
            "the ports sshd listens on cannot be determined (sshd -T failed"
            " and /r/etc/ssh/sshd_config cannot be read): no firewall is"
            " applied, since one could close SSH; nothing is written or"
            " loaded"))

    def test_the_host_s_bridges_are_in_the_ruleset(self):
        found = self.actions(state=self.state(bridges=("lxcbr0",),
                                              listeners=()))
        self.assertIn('iifname "lxcbr0" udp dport { 53, 67, 547 } accept',
                      found[0].content)

    def test_the_same_file_loaded_is_unchanged(self):
        ruleset = self.rendered()
        found = self.actions(state=self.state(
            file=File("/r/x", ruleset.text), loaded=ruleset.digest, recorded="enforce",
            copy=ruleset.text))
        self.assertEqual([a.describe() for a in found], [
            f"unchanged (/{PATH}, loaded as table inet keel)"])

    def test_a_table_that_is_not_the_file_s_is_loaded_again(self):
        ruleset = self.rendered()
        found = self.actions(state=self.state(
            file=File("/r/x", ruleset.text), loaded=None, recorded="enforce",
            copy=ruleset.text))
        self.assertEqual([a.argv for a in found],
                         [("nft", "-c", "-f", f"/{PATH}"),
                          ("nft", "-f", f"/{PATH}")])

    def test_under_a_root_it_is_written_and_loaded_at_boot(self):
        found = [a for a in self.actions(live=False, available=frozenset())
                 if not isinstance(a, (KeepCopy, RecordState))]
        self.assertIsInstance(found[0], WriteFile)
        self.assertEqual((found[0].path, found[0].mode), (PATH, 0o600))
        self.assertEqual(found[1].describe(), (
            "not loaded: not the live system; keel-firewall.service loads"
            " it at boot"))

    def test_every_port_sshd_listens_on_is_opened_not_refused(self):
        """decision 0097, section 3: sshd on a second port set by hand
        is added to the ruleset and named, never a refusal"""
        found = self.actions(state=self.state(
            ssh_ports=(22, 2222), ssh_source="sshd -T"))
        self.assertIsInstance(found[0], Note)
        self.assertEqual(found[0].describe(), (
            "SSH stays open: tcp 22, 2222, the ports sshd listens on"
            " (sshd -T)"))
        ruleset = next(a for a in found if isinstance(a, InstallRuleset))
        self.assertIn("tcp dport { 22, 2222, 12320, 12321 } accept",
                      ruleset.content)

    def test_nothing_moves_while_a_network_change_waits(self):
        found = self.actions(state=self.state(pending=True))
        self.assertEqual([type(a) for a in found], [Note])
        self.assertIn("keel network confirm", found[0].describe())

    def test_live_without_nft_is_refused(self):
        found = self.actions(available=frozenset(("systemctl",)))
        self.assertEqual([type(a) for a in found], [Refuse])
        self.assertIn("apt install nftables", found[0].describe())

    def test_a_file_keel_did_not_write_is_not_replaced(self):
        found = self.actions(state=self.state(
            file=File("/r/x", "table inet mine {}\n")))
        self.assertEqual([type(a) for a in found], [Refuse])
        self.assertIn("keel did not write it", found[0].describe())

    def test_the_renderer_s_notes_are_said(self):
        found = self.actions(doc(wireguard=None))
        self.assertIn("2379/tcp, 2380/tcp of etcd not opened: they are mesh"
                      " ports, and the spec declares no"
                      " network.overlay.wireguard",
                      [a.describe() for a in found])


class TestOff(FirewallCase):
    def test_off_removes_keel_s_file_and_table_and_warns(self):
        found = self.actions(doc(enabled=None, state="off"), self.state(
            file=File("/r/x", HEADER + "\n"), loaded="abc", recorded="off"))
        self.assertEqual(found[0].describe(), (
            "off in the spec: no inbound rule of keel's protects this"
            " node; `firewall.state: enforce` closes it"))
        self.assertIsInstance(found[1], RemoveFile)
        self.assertEqual(found[1].path, PATH)
        self.assertEqual(found[2].argv, ("nft", "delete", "table", "inet",
                                         "keel"))

    def test_off_with_nothing_of_keel_s_is_unchanged(self):
        found = self.actions(doc(enabled=None, state="off", mode="simple"),
                             self.state(file=File("/r/x",
                                                  "table inet mine {}\n"),
                                        recorded="off"))
        self.assertEqual([a.describe() for a in found][1:],
                         ["unchanged (off)"])

    def test_off_under_a_root_removes_the_file_only(self):
        found = self.actions(doc(enabled=None, state="off"), self.state(
            file=File("/r/x", HEADER + "\n"), loaded=None, recorded="off"),
            live=False,
            available=frozenset())
        self.assertEqual([type(a) for a in found], [Note, RemoveFile])

    def test_enabled_false_is_no_longer_off(self):
        """decision 0097: `false` records no choice (inspect wrote it
        where it found no file), so it reads as report"""
        found = self.actions(doc(enabled=False), self.state(
            listeners=(), listeners_source="ss"))
        self.assertNotIn(RemoveFile, [type(a) for a in found])
        self.assertIn("policy drop", found[1].content)

    def test_no_appliance_state_under_a_root_is_no_step(self):
        self.assertEqual(plan_firewall(doc(), None, None, False, LIVE), [])


SSHD = Listener("tcp", "0.0.0.0", None, 22, (1,), ("sshd",),
                ("ssh.service",))
WEBMIN_UDP = Listener("udp", "0.0.0.0", None, 12321, (2,), ("miniserv.pl",),
                      ("webmin.service",))
STRANGER = Listener("tcp", "::", None, 9999, (3,), ("nc",),
                    ("session-3.scope",))


class TestTransition(FirewallCase):
    """Decision 0097, section 5, the maintainer's answer B: with no
    `firewall.state` in the spec, a node in report goes to enforce by
    itself only in an apply a person runs, and only when each socket on
    an address that is not a loopback belongs to a unit of the
    manifests; keel mesh never begins enforcement"""

    def implicit(self, **fields):
        return self.actions(doc(enabled=None), self.state(**fields))

    def ruleset(self, found):
        return next(a for a in found if isinstance(a, InstallRuleset))

    def test_every_socket_declared_goes_to_enforce(self):
        found = self.implicit(listeners=(SSHD, WEBMIN_UDP),
                              listeners_source="ss")
        self.assertEqual(found[0].describe(), (
            "enforce: each socket on an address that is not a loopback"
            " belongs to a unit of the manifests (decision 0097, B)"))
        self.assertEqual(found[1].describe(), (
            "closes udp 0.0.0.0:12321 of webmin.service (miniserv.pl): the"
            " manifests declare its process, not this port"))
        self.assertIn("policy drop", self.ruleset(found).content)

    def test_an_undeclared_socket_keeps_report_and_tells(self):
        found = self.implicit(listeners=(SSHD, STRANGER),
                              listeners_source="ss")
        self.assertEqual(found[0].describe(), waiting_notice(
            ["tcp [::]:9999 of session-3.scope (nc)"]))
        self.assertEqual(found[0].describe(), (
            "report: enforce waits, because these sockets belong to no"
            " unit of the manifests: tcp [::]:9999 of session-3.scope (nc)."
            " Declare each in firewall.allow, or stop it, or set"
            " firewall.state: enforce; then run keel spec apply --system"))
        ruleset = self.ruleset(found)
        self.assertIn("policy accept", ruleset.content)
        self.assertIn("(report)", ruleset.describe())

    def test_sockets_that_cannot_be_listed_keep_report(self):
        found = self.implicit(listeners=None,
                              listeners_source="ss cannot run: x")
        self.assertEqual(found[0].describe(), (
            "report: the sockets cannot be listed (ss cannot run: x), so"
            " enforce waits; `firewall.state: enforce` enforces anyway"))
        self.assertIn("policy accept", self.ruleset(found).content)

    def test_keel_mesh_never_begins_enforcement(self):
        found = self.actions(doc(enabled=None), self.state(
            listeners=(SSHD,), listeners_source="ss"), attended=False)
        self.assertEqual(found[0].describe(), (
            "report: only an apply a person runs (keel spec apply"
            " --system) moves this node to enforce"))
        self.assertIn("policy accept", self.ruleset(found).content)

    def test_keel_mesh_waits_even_where_the_spec_says_enforce(self):
        found = self.actions(doc(enabled=None, state="enforce"),
                             self.state(), attended=False)
        self.assertEqual(found[0].describe(), (
            "report until an apply a person runs: the spec says enforce,"
            " and keel mesh never begins enforcement (decision 0097)"))
        self.assertIn("policy accept", self.ruleset(found).content)

    def test_enforce_once_begun_stays_through_keel_mesh(self):
        """the file keel wrote is the record: mesh sync never demotes"""
        enforcing = render(self.resolved, STATES, WG)
        for spec in (doc(enabled=None), doc(enabled=None, state="enforce")):
            found = self.actions(spec, self.state(
                file=File("/r/x", enforcing.text), loaded=enforcing.digest, recorded="enforce",
                copy=enforcing.text),
                attended=False)
            self.assertEqual(found[-1].describe(), (
                f"unchanged (/{PATH}, loaded as table inet keel)"))

    def test_a_hand_listener_on_an_enforcing_node_is_named(self):
        """the second real test: enforce closed it with no word; the
        plan names it, and enforce still closes it"""
        enforcing = render(self.resolved, STATES, WG)
        found = self.implicit(file=File("/r/x", enforcing.text),
                              loaded=enforcing.digest,
                              listeners=(SSHD, STRANGER),
                              listeners_source="ss", recorded="enforce",
                              copy=enforcing.text)
        self.assertIn("tcp [::]:9999 of session-3.scope (nc): listens, not"
                      " declared, closed by the firewall",
                      [a.describe() for a in found])
        self.assertEqual(found[-1].describe(), (
            f"unchanged (/{PATH}, loaded as table inet keel)"))

    def test_an_enforcing_node_stays_enforce_without_a_word(self):
        enforcing = render(self.resolved, STATES, WG)
        found = self.implicit(file=File("/r/x", enforcing.text),
                              loaded=enforcing.digest,
                              listeners=(SSHD, STRANGER),
                              listeners_source="ss")
        self.assertEqual(found[0].describe(), (
            "enforce, as keel's file already says; `firewall.state:"
            " report` goes back"))

    def test_report_declared_stays_report(self):
        found = self.actions(doc(enabled=None, state="report"), self.state(
            listeners=(SSHD,), listeners_source="ss"))
        self.assertIn("policy accept", self.ruleset(found).content)

    def test_report_on_a_node_in_the_field_names_what_enforce_closes(self):
        """keel diff lists them too; the plan says them where it waits"""
        found = self.actions(doc(enabled=None, state="report"), self.state(
            listeners=(SSHD, STRANGER), listeners_source="ss"))
        self.assertIn("enforce would close tcp [::]:9999 of"
                      " session-3.scope (nc)",
                      [a.describe() for a in found])

    def test_allow_declares_a_socket_and_opens_its_port(self):
        found = self.actions(doc(enabled=None, allow=[
            {"port": 9999, "protocol": "tcp", "from": ["2001:db8::/32"]}]),
            self.state(listeners=(SSHD, STRANGER), listeners_source="ss"))
        ruleset = self.ruleset(found)
        self.assertIn("policy drop", ruleset.content)
        self.assertIn("ip6 saddr 2001:db8::/32 tcp dport 9999 accept",
                      ruleset.content)

    def test_the_fence_ports_follow_the_state(self):
        found = self.actions(state=self.state(fence=(60080, 60443)))
        self.assertIn("ct status dnat tcp dport { 60080, 60443 } accept",
                      self.ruleset(found).content)

    def test_a_running_fence_does_not_keep_report(self):
        fence = tuple(Listener("tcp", "*", None, port, (5,),
                               ("simplehttpd.py",),
                               ("turnkey-init-fence.service",))
                      for port in (60080, 60443))
        found = self.implicit(listeners=(SSHD,) + fence,
                              listeners_source="ss", fence=(60080, 60443))
        self.assertEqual(found[0].describe(), PROMOTED)
        reported = self.actions(doc(enabled=None, state="report"),
                                self.state(listeners=(SSHD,) + fence,
                                           listeners_source="ss",
                                           fence=(60080, 60443)))
        self.assertFalse([a for a in reported
                          if "60080" in a.describe()
                          and "would close" in a.describe()])

    def test_a_fence_whose_ports_cannot_be_read_is_said(self):
        found = self.actions(state=self.state(
            fence_note="the init fence is enabled, and /r/etc/default/"
            "turnkey-init-fence names no fence port: its page will not"
            " answer under enforce"))
        self.assertIn("names no fence port", found[0].describe())


class TestUndecided(FirewallCase):
    """The review of 86370ed: a firewall that cannot be decided must not
    fail the rest of the apply (and so the mesh apply, which puts the
    spec back) on a node that never chose enforce. It degrades, loudly;
    only an explicit enforce makes it a failure."""

    def test_unknown_ssh_ports_without_a_word_are_a_loud_note(self):
        found = self.actions(doc(enabled=None), self.state(
            ssh_ports=(), ssh_source="/r/etc/ssh/sshd_config says Include"
            " /opt/x.conf, which keel does not follow"))
        self.assertEqual([type(a) for a in found], [Note])
        self.assertTrue(found[0].describe().startswith(
            "NOT APPLIED, the node keeps the firewall it has: the ports"
            " sshd listens on cannot be determined"))
        self.assertIn("`firewall.state: enforce` makes this an error",
                      found[0].describe())

    def test_a_file_keel_did_not_write_without_a_word_is_a_note(self):
        found = self.actions(doc(enabled=None), self.state(
            file=File("/r/x", "table inet mine {}\n")))
        self.assertEqual([type(a) for a in found], [Note])
        self.assertIn("keel did not write it", found[0].describe())

    def test_an_explicit_enforce_still_refuses(self):
        for spec in (doc(), doc(enabled=None, state="enforce")):
            found = self.actions(spec, self.state(ssh_ports=(),
                                                  ssh_source="x"))
            self.assertEqual([type(a) for a in found], [Refuse])

    def test_a_ruleset_that_cannot_be_written_fails_the_apply(self):
        """keel#309: a full disk; the apply said `not done` and exited 0.
        The rest of the apply still runs (only this step stops), and the
        exit says the failure"""
        steps = plan_firewall(doc(enabled=None), self.resolved,
                              self.state(listeners=(SSHD,),
                                         listeners_source="ss"),
                              True, LIVE, True)

        def nft(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 1, "",
                                               "Operation not permitted")
        with mock.patch("keel.system.fwinstall.subprocess.run", nft), \
                mock.patch("keel.system.effects.subprocess.run", nft):
            outcome = execute(Plan(tuple(steps)), Effects(self.root))
        self.assertEqual(outcome.failed, 1)
        text = "\n".join(outcome.lines)
        self.assertIn("not done: nft -c refused the ruleset", text)
        self.assertIn("skipped: load it", text)

    def test_no_appliance_on_the_live_system_is_said(self):
        found = plan_firewall(doc(), None, None, True, LIVE)
        self.assertEqual(found[0].actions[0].describe(), (
            "no appliance manifest is resolved: keel writes no firewall,"
            " and no inbound rule of keel's protects this node"))
        self.assertEqual(plan_firewall(doc(), None, None, False, LIVE), [])


class TestMeshExposed(FirewallCase):
    def test_a_mesh_port_on_every_address_holds_report(self):
        wide = Listener("tcp", "::", None, 2379, (8,), ("etcd",),
                        ("etcd.service",))
        found = self.implicit(listeners=(SSHD, wide),
                              listeners_source="ss")
        self.assertIn("report: enforce waits", found[0].describe())
        self.assertIn("tcp [::]:2379 of etcd.service (etcd): enforce opens"
                      " this port on wg0 only, and a client outside the mesh"
                      " would be cut", found[0].describe())

    def implicit(self, **fields):
        return self.actions(doc(enabled=None), self.state(**fields))


class TestCutFile(FirewallCase):
    """The second real test: an empty or cut file at keel's path was
    refused as "keel did not write it", while keel firewall check said
    the apply writes it again. A file that is empty, cut inside keel's
    header, or that carries keel's header, is keel's to write again;
    only a non-empty file with no mark of keel's is foreign."""

    def test_an_empty_or_cut_file_is_written_again(self):
        for text in ("", "\n", HEADER[:12], HEADER + "\n# state: enf"):
            with self.subTest(text=text):
                found = self.actions(doc(enabled=None), self.state(
                    file=File("/r/x", text), listeners=(SSHD,),
                    listeners_source="ss"))
                self.assertTrue([a for a in found
                                 if isinstance(a, InstallRuleset)], found)

    def test_a_cut_file_of_an_enforcing_node_is_written_in_enforce(self):
        """the third real test: an empty file, a node in enforce and an
        undeclared listener running; the repair wrote report. The state
        the node was in comes from keel's record, which a broken file
        does not touch; rule B is for the first move only"""
        for text in ("", HEADER[:20]):
            with self.subTest(text=text):
                found = self.actions(doc(enabled=None), self.state(
                    file=File("/r/x", text), recorded="enforce",
                    listeners=(SSHD, STRANGER), listeners_source="ss"))
                ruleset = next(a for a in found
                               if isinstance(a, InstallRuleset))
                self.assertIn("policy drop", ruleset.content)
                self.assertIn("tcp [::]:9999 of session-3.scope (nc):"
                              " listens, not declared, closed by the"
                              " firewall", [a.describe() for a in found])

    def test_the_record_follows_what_is_written(self):
        found = self.actions(state=self.state(recorded=None))
        records = [a for a in found if isinstance(a, RecordState)]
        self.assertEqual([(a.state, a.digest) for a in records], [
            ("enforce", ruleset_hash(self.rendered().text))])
        kinds = [type(a) for a in found]
        self.assertLess(kinds.index(KeepCopy), kinds.index(RecordState))

    def test_a_record_of_another_ruleset_is_written_again(self):
        ruleset = self.rendered()
        found = self.actions(state=self.state(
            file=File("/r/x", ruleset.text), loaded=ruleset.digest,
            recorded="enforce", recorded_digest="0" * 64,
            copy=ruleset.text))
        self.assertEqual([a.digest for a in found
                          if isinstance(a, RecordState)],
                         [ruleset_hash(ruleset.text)])
        same = self.actions(state=self.state(
            file=File("/r/x", ruleset.text), loaded=ruleset.digest,
            recorded="enforce", copy=ruleset.text))
        self.assertFalse([a for a in same if isinstance(a, RecordState)])

    def test_a_loaded_drop_table_is_evidence_of_enforce(self):
        """the fourth real test: file and record both lost, the table
        still loaded with policy drop; the apply wrote report and opened
        the node. The table is evidence: enforce, and the record again"""
        found = self.actions(doc(enabled=None), self.state(
            file=ABSENT, recorded=None, loaded_policy="drop",
            listeners=(SSHD, STRANGER), listeners_source="ss"))
        self.assertEqual(found[0].describe(), (
            "enforce, as the loaded table inet keel says (policy drop): its"
            " file and keel's record are gone; `firewall.state: report`"
            " goes back"))
        ruleset = next(a for a in found if isinstance(a, InstallRuleset))
        self.assertIn("policy drop", ruleset.content)
        self.assertIn("enforce", [a.state for a in found
                                  if isinstance(a, RecordState)])

    def test_the_record_s_source_is_said(self):
        found = self.actions(doc(enabled=None), self.state(
            file=File("/r/x", ""), recorded="enforce",
            listeners=(SSHD,), listeners_source="ss"))
        self.assertEqual(found[0].describe(), (
            "enforce, as keel's record says (/var/lib/keel/firewall/state):"
            " the file is empty, cut or missing; `firewall.state: report`"
            " goes back"))

    def test_an_untrusted_record_is_said(self):
        found = self.actions(doc(enabled=None), self.state(
            recorded=None, recorded_warning="/var/lib/keel/firewall/state is"
            " not trusted (root does not own it): it counts as no record;"
            " the next apply writes it again",
            listeners=(SSHD,), listeners_source="ss"))
        self.assertIn("root does not own it", " ".join(
            a.describe() for a in found))

    def test_the_spec_s_report_wins_over_the_record(self):
        found = self.actions(doc(enabled=None, state="report"), self.state(
            file=File("/r/x", ""), recorded="enforce"))
        ruleset = next(a for a in found if isinstance(a, InstallRuleset))
        self.assertIn("policy accept", ruleset.content)

    def test_off_is_recorded(self):
        """the fifth real test: the watch's shell matched `state: off`
        anywhere in the spec, a comment too; the record says off now,
        and the shell reads that one file of keel's"""
        found = self.actions(doc(enabled=None, state="off"), self.state(
            file=File("/r/x", HEADER + "\n"), recorded="enforce"))
        self.assertEqual([a.state for a in found
                          if isinstance(a, RecordState)], ["off"])
        self.assertNotIn(RECORD, [a.path for a in found
                                  if isinstance(a, RemoveFile)])

    def test_a_record_of_off_is_no_evidence_of_a_state(self):
        found = self.actions(doc(enabled=None), self.state(
            recorded="off", listeners=(SSHD, STRANGER),
            listeners_source="ss"))
        self.assertIn("report: enforce waits", found[0].describe())

    def test_an_untrusted_record_and_a_broken_file_write_nothing_unattended(
            self):
        """the fifth real test: at boot, an untrusted record and an
        empty file moved a node in enforce to report with no word"""
        found = self.actions(doc(enabled=None), self.state(
            file=File("/r/x", ""), recorded=None,
            recorded_warning="/var/lib/keel/firewall/state is not trusted"
            " (its directory is not trusted: root does not own it)",
            listeners=(SSHD, STRANGER), listeners_source="ss"),
            attended=False)
        self.assertFalse([a for a in found
                          if isinstance(a, (InstallRuleset, WriteFile))])
        self.assertTrue(found[0].describe().startswith(
            "NOT APPLIED, the node keeps the firewall it has: keel's record"
            " is not trusted"))

    def test_the_last_good_copy_follows_what_is_loaded(self):
        found = self.actions(state=self.state(recorded="enforce"))
        copies = [a for a in found if isinstance(a, KeepCopy)]
        self.assertEqual([a.content for a in copies],
                         [self.rendered().text])
        ruleset = self.rendered()
        same = self.actions(state=self.state(
            file=File("/r/x", ruleset.text), loaded=ruleset.digest,
            recorded="enforce", copy=ruleset.text))
        self.assertFalse([a for a in same if isinstance(a, KeepCopy)])

    def test_a_failed_watch_is_cleared_by_the_apply_at_once(self):
        """the sixth real test: degraded for 20 to 30 s after the apply,
        until the watch's next run"""
        ruleset = self.rendered()
        found = self.actions(state=self.state(
            file=File("/r/x", ruleset.text), loaded=ruleset.digest,
            recorded="enforce", copy=ruleset.text, watch_failed=True))
        self.assertEqual(found[-1].argv, ("systemctl", "reset-failed",
                                          "keel-firewall-watch.service"))
        self.assertIsInstance(found[-1], Attempt)

    def test_a_failed_boot_unit_is_restarted_by_the_apply(self):
        """the fifth real test: after a boot in the fallback, the apply
        succeeded and keel-firewall.service stayed failed"""
        ruleset = self.rendered()
        found = self.actions(state=self.state(
            file=File("/r/x", ruleset.text), loaded=ruleset.digest,
            recorded="enforce", copy=ruleset.text, boot_failed=True))
        self.assertEqual(found[-1].argv, ("systemctl", "restart",
                                          "keel-firewall.service"))
        self.assertIsInstance(found[-1], Attempt)
        none = self.actions(state=self.state(
            file=File("/r/x", ruleset.text), loaded=ruleset.digest,
            recorded="enforce", copy=ruleset.text, boot_failed=False))
        self.assertFalse([a for a in none
                          if "keel-firewall.service" in a.describe()])

    def test_a_foreign_file_is_still_not_replaced(self):
        found = self.actions(doc(enabled=None), self.state(
            file=File("/r/x", "table inet mine {}\n")))
        self.assertIn("keel did not write it", found[0].describe())


class TestWatch(FirewallCase):
    """keel-firewall-watch.timer loads a lost table again whatever the
    spec says (the real test of PR 307: no published spec enables the
    monitor). The package does not start it (0073); the apply that
    writes the firewall on the live system does."""

    def test_an_apply_starts_the_timer_that_is_not_running(self):
        ruleset = self.rendered()
        found = self.actions(state=self.state(
            file=File("/r/x", ruleset.text), loaded=ruleset.digest,
            watch=False))
        self.assertIsInstance(found[-1], Attempt)
        self.assertEqual(found[-1].argv, ("systemctl", "start",
                                          "keel-firewall-watch.timer"))
        self.assertIn("within about 35 s", found[-1].describe())
        self.assertIn("a lost table comes back only by the drop-in of"
                      " nftables.service", found[-1].otherwise)

    def test_a_masked_or_disabled_timer_is_left_alone_and_said(self):
        """the second review: a plain systemctl start of a masked timer
        failed every apply"""
        for enabled in ("masked", "disabled"):
            found = self.actions(state=self.state(watch=False,
                                                  watch_enabled=enabled))
            self.assertFalse([a for a in found if isinstance(a, Attempt)])
            self.assertIn(f"keel-firewall-watch.timer is {enabled}: left"
                          " alone", found[-1].describe())

    def test_a_running_timer_or_a_root_is_left_alone(self):
        for state, live in ((self.state(watch=True), True),
                            (self.state(watch=None), True),
                            (self.state(watch=False), False)):
            found = self.actions(state=state, live=live,
                                 available=LIVE if live else frozenset())
            self.assertFalse([a for a in found
                              if "keel-firewall-watch" in a.describe()])

    def test_the_timer_is_asked_on_the_live_system_only(self):
        def run(argv, **kwargs):
            if argv[:2] == ["systemctl", "is-active"]:
                return subprocess.CompletedProcess(argv, 0, "", "")
            if argv[:2] == ["systemctl", "is-enabled"]:
                return subprocess.CompletedProcess(argv, 1, "masked\n", "")
            return subprocess.CompletedProcess(argv, 1, "", "")
        with mock.patch("keel.system.fwstate.subprocess.run", run):
            found = observe_firewall(Tree(self.root), True)
        self.assertTrue(found.watch)
        self.assertEqual(found.watch_enabled, "masked")
        self.assertIsNone(observe_firewall(Tree(self.root), False).watch)


class TestStateBeforeLoad(FirewallCase):
    """keel#308: with a read-only state directory, an apply loaded a new
    ruleset and could not write the copy or the record; after a later
    loss of the ruleset file, the repair restored the older copy, and a
    removed port answered again. The copy and the record are now written
    before the ruleset file and its load: where they cannot be written,
    the step stops, and the node stays on the ruleset of its last
    complete apply, which the copy and the record still name"""

    def test_the_copy_and_the_record_come_before_the_file_and_the_load(self):
        found = self.actions(state=self.state(recorded=None))
        kinds = [type(a) for a in found]
        self.assertLess(kinds.index(KeepCopy), kinds.index(InstallRuleset))
        self.assertLess(kinds.index(RecordState), kinds.index(InstallRuleset))
        loads = [i for i, a in enumerate(found)
                 if getattr(a, "argv", ())[:2] == ("nft", "-f")]
        self.assertLess(kinds.index(RecordState), loads[0])

    def test_a_read_only_state_directory_changes_no_rule(self):
        steps = plan_firewall(doc(), self.resolved, self.state(recorded=None),
                              True, LIVE, True)
        ran = []

        def nft(argv, **kwargs):
            ran.append(tuple(argv))
            return subprocess.CompletedProcess(argv, 0, "", "")
        with mock.patch("keel.system.fwrecord.write_copy",
                        return_value="the last good copy cannot be written:"
                        " Read-only file system"), \
                mock.patch("keel.system.fwinstall.subprocess.run", nft), \
                mock.patch("keel.system.effects.subprocess.run", nft):
            outcome = execute(Plan(tuple(steps)), Effects(self.root))
        self.assertEqual(outcome.failed, 1)
        self.assertEqual(ran, [])
        self.assertFalse(os.path.exists(join(self.root, PATH)))
        self.assertIn("Read-only file system", "\n".join(outcome.lines))


class TestFailedLoad(FirewallCase):
    """A ruleset nft refuses, or a load that fails, leaves the table the
    kernel holds as it was, and nothing after it runs"""

    def run_plan(self, nft):
        steps = plan_firewall(doc(), self.resolved, self.state(recorded="enforce",
                                         copy=self.rendered().text), True,
                              LIVE, True)
        with mock.patch("keel.system.fwinstall.subprocess.run", nft), \
                mock.patch("keel.system.effects.subprocess.run", nft):
            return execute(Plan(tuple(steps)), Effects(self.root))

    def test_a_refused_copy_never_reaches_the_load(self):
        calls = []

        def nft(argv, **kwargs):
            calls.append(tuple(argv))
            return subprocess.CompletedProcess(argv, 1, "", "Error: x")
        outcome = self.run_plan(nft)
        self.assertTrue(outcome.failed)
        self.assertEqual([call[:3] for call in calls], [("nft", "-c", "-f")])
        self.assertIn("skipped: load it in one transaction", "\n".join(
            outcome.lines))
        self.assertFalse(os.path.exists(join(self.root, PATH)))

    def test_a_failed_load_fails_the_apply(self):
        def nft(argv, **kwargs):
            code = 0 if "-c" in argv else 1
            return subprocess.CompletedProcess(argv, code, "",
                                               "Operation not permitted")
        outcome = self.run_plan(nft)
        self.assertTrue(outcome.failed)
        self.assertIn("failed", outcome.lines[-1])


class TestInstall(FirewallCase):
    """The copy nft checks, and what is left on disk either way"""

    def install(self, code: int, err: str = "") -> tuple:
        target = join(self.root, PATH)
        calls = []

        def nft(argv, **kwargs):
            calls.append(tuple(argv))
            return subprocess.CompletedProcess(argv, code, "", err)
        with mock.patch("keel.system.fwinstall.subprocess.run", nft):
            problem = Effects(self.root).apply(
                InstallRuleset(PATH, "table inet keel {}\n", "x"))
        return problem, target, calls

    def test_a_checked_copy_is_put_in_place(self):
        problem, target, calls = self.install(0)
        self.assertIsNone(problem)
        with open(target) as fob:
            self.assertEqual(fob.read(), "table inet keel {}\n")
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o600)
        self.assertEqual(calls, [("nft", "-c", "-f",
                                  target + ".keel-check")])
        self.assertEqual(os.listdir(os.path.dirname(target)),
                         ["keel-manifest.nft"])

    def test_the_copy_and_its_directory_reach_the_disk(self):
        """the review of 86370ed: no fsync, so a power loss could leave
        an empty file that nft -f loads as no table"""
        synced = []
        real = os.fsync

        def fsync(fd):
            synced.append(os.path.realpath(f"/proc/self/fd/{fd}"))
            real(fd)
        with mock.patch("keel.system.fwinstall.os.fsync", fsync):
            problem, target, _ = self.install(0)
        self.assertIsNone(problem)
        self.assertEqual(synced, [target + ".keel-check",
                                  os.path.dirname(target)])

    def test_a_refused_copy_is_removed_and_the_old_file_kept(self):
        os.makedirs(os.path.dirname(join(self.root, PATH)))
        with open(join(self.root, PATH), "w") as fob:
            fob.write("old\n")
        problem, target, _ = self.install(1, "Error: syntax error\n")
        self.assertEqual(problem, "nft -c refused the ruleset, which is"
                                  " not put in place: Error: syntax error")
        with open(target) as fob:
            self.assertEqual(fob.read(), "old\n")
        self.assertEqual(os.listdir(os.path.dirname(target)),
                         ["keel-manifest.nft"])

    def test_no_nft(self):
        def missing(argv, **kwargs):
            raise OSError(2, "No such file or directory")
        with mock.patch("keel.system.fwinstall.subprocess.run", missing):
            problem = Effects(self.root).apply(
                InstallRuleset(PATH, "x\n", "x"))
        self.assertEqual(problem, "cannot run nft: No such file or"
                                  " directory")
        self.assertFalse(os.path.exists(join(self.root, PATH)))


class TestBootUnit(FirewallCase):
    def test_the_shipped_unit_loads_the_file_apply_writes(self):
        unit = join(os.path.dirname(os.path.dirname(os.path.abspath(
            __file__))), "debian", "keel.keel-firewall.service")
        with open(unit) as fob:
            lines = fob.read().splitlines()
        # the fourth real test: the boot repairs an empty, cut or
        # missing file of a node in enforce before its load
        # the sixth real test: a condition on the spec skipped the unit
        # with the table lost; the program decides, from evidence
        self.assertFalse([line for line in lines
                          if line.startswith("ConditionPathExists=")])
        self.assertIn("ExecStartPre=/usr/bin/keel firewall repair --boot", lines)
        self.assertIn(f"ExecStart=/bin/sh -c '[ ! -e /{PATH} ] || exec"
                      f" /usr/sbin/nft -f /{PATH}'", lines)
        self.assertIn("After=local-fs.target nftables.service", lines)
        self.assertIn("RequiresMountsFor=/etc/keel /var/lib/keel", lines)
        self.assertIn("Before=network-pre.target shutdown.target", lines)
        self.assertIn("ExecStartPost=/usr/lib/keel/firewall-loaded", lines)

    def test_an_upgrade_starts_restarts_and_applies_nothing(self):
        """decision 0073 and 0097, section 5: the package never loads a
        ruleset; the next apply a person runs does"""
        debian = join(os.path.dirname(os.path.dirname(os.path.abspath(
            __file__))), "debian")
        # the units' scripts: tests/test_firewall_check.py,
        # TestMaintainerScripts, reads what dh_installsystemd generates
        with open(join(debian, "keel.postinst")) as fob:
            # the commands, not the comments or a message it echoes
            run = [line.split("||")[0] for line in fob.read().splitlines()
                   if not line.lstrip().startswith("#")]
        for word in ("spec apply", "nft", "keel-firewall"):
            self.assertFalse([line for line in run if word in line], word)


class TestObserve(FirewallCase):
    def write(self, path: str, text: str) -> None:
        full = join(self.root, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as fob:
            fob.write(text)

    def test_no_config_is_unknown_never_22(self):
        ports, why = ssh_ports(Tree(self.root), False)
        self.assertEqual(ports, ())
        self.assertIn("sshd_config not present", why)

    def test_a_config_that_sets_no_port_is_sshd_s_default(self):
        self.write("etc/ssh/sshd_config", "PermitRootLogin yes\n")
        ports, source = ssh_ports(Tree(self.root), False)
        self.assertEqual(ports, (22,))
        self.assertIn("sets no Port: sshd's default", source)

    def test_every_spelling_sshd_reads(self):
        self.write("etc/ssh/sshd_config",
                   "Include /etc/ssh/sshd_config.d/*.conf\n#Port 99\n"
                   "Port=2222\nPort = 2223\n\tport\t2224\n"
                   "ListenAddress [2001:db8::1]:2200 rdomain vrf1\n"
                   "ListenAddress=192.0.2.1:2201\nListenAddress ::1\n")
        self.write("etc/ssh/sshd_config.d/10-keel.conf", "port 2225\n")
        ports, _ = ssh_ports(Tree(self.root), False)
        self.assertEqual(ports, (2200, 2201, 2222, 2223, 2224, 2225))

    def test_an_include_it_cannot_follow_is_unknown(self):
        self.write("etc/ssh/sshd_config", "Include /opt/ssh/*.conf\n")
        ports, why = ssh_ports(Tree(self.root), False)
        self.assertEqual(ports, ())
        self.assertIn("Include /opt/ssh/*.conf", why)

    def test_live_asks_sshd_and_the_socket(self):
        run = Answers({
            "sshd": (0, "port 22\nlistenaddress [::]:2222 rdomain x\n"
                        "listenaddress 0.0.0.0:22\naddressfamily any\n"),
            "systemctl": (0, "ActiveState=active\n"
                             "Listen=[::]:2230 (Stream) 0.0.0.0:22 (Stream)"
                             "\n"),
        })
        ports, source = ssh_ports(Tree(self.root), True, run)
        self.assertEqual(ports, (22, 2222, 2230))
        self.assertEqual(source, "sshd -T, ssh.socket")
        self.assertEqual(run.calls[:2], [
            ("sshd", "-T"),
            ("systemctl", "show", "ssh.socket", "-p", "ActiveState",
             "-p", "Listen")])

    def test_an_inactive_socket_adds_nothing(self):
        run = Answers({"sshd": (0, "port 22\n"),
                       "systemctl": (0, "ActiveState=inactive\n"
                                        "Listen=[::]:2230 (Stream)\n")})
        self.assertEqual(ssh_ports(Tree(self.root), True, run),
                         ((22,), "sshd -T"))

    def test_an_active_socket_without_a_stream_adds_nothing(self):
        run = Answers({"sshd": (0, "port 22\n"),
                       "systemctl": (0, "ActiveState=active\nListen=\n")})
        self.assertEqual(ssh_ports(Tree(self.root), True, run),
                         ((22,), "sshd -T"))

    def test_live_without_sshd_t_falls_back_to_the_files(self):
        self.write("etc/ssh/sshd_config", "Port 2222\n")
        run = Answers({"systemctl": (1, "")})
        ports, source = ssh_ports(Tree(self.root), True, run)
        self.assertEqual(ports, (2222,))
        self.assertIn("sshd_config", source)

    def test_the_host_s_bridges(self):
        for name in ("lxcbr0", "docker0"):
            os.makedirs(join(self.root, "sys/class/net", name, "bridge"))
        os.makedirs(join(self.root, "sys/class/net/eth0"))
        self.assertEqual(observe_firewall(Tree(self.root), False).bridges,
                         ("docker0", "lxcbr0"))

    def port(self, bridge: str, name: str, device: bool = False,
             devtype: str | None = None, tap: bool = False) -> None:
        """An interface enslaved to BRIDGE, as /sys/class/net shows it"""
        os.makedirs(join(self.root, "sys/class/net", bridge, "bridge"),
                    exist_ok=True)
        os.makedirs(join(self.root, "sys/class/net", bridge, "brif", name))
        self.write(f"sys/class/net/{name}/uevent",
                   f"INTERFACE={name}\n"
                   + (f"DEVTYPE={devtype}\n" if devtype else ""))
        if device:
            os.symlink("../../../0000:01:00.0",
                       join(self.root, "sys/class/net", name, "device"))
        if tap:
            self.write(f"sys/class/net/{name}/tun_flags", "0x1002\n")

    def test_an_uplink_bridge_is_never_exempt(self):
        """a Proxmox vmbr0 with a physical port reaches the internet:
        opening 53, 67 and 547 on it would open them to everybody"""
        self.port("vmbr0", "enp1s0", device=True)
        self.port("vmbr0", "tap100i0", tap=True)
        self.port("br1", "eno1.10", devtype="vlan")
        self.port("br2", "bond0", devtype="bond")
        self.assertEqual(observe_firewall(Tree(self.root), False).bridges,
                         ())

    def test_a_nat_bridge_of_veths_and_taps_is_exempt(self):
        self.port("lxcbr0", "vethAbC123")
        self.port("virbr0", "vnet0", tap=True)
        os.makedirs(join(self.root, "sys/class/net/docker0/bridge"))
        self.assertEqual(observe_firewall(Tree(self.root), False).bridges,
                         ("docker0", "lxcbr0", "virbr0"))

    def test_a_bridge_that_holds_a_default_route_is_not_exempt(self):
        self.port("lxcbr0", "vethAbC123")
        self.port("br6", "vethDeF456")
        self.port("br7", "vethGhI789")
        self.write("proc/net/route",
                   "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric"
                   "\tMask\tMTU\tWindow\tIRTT\n"
                   "br7\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\t0\t0"
                   "\t0\n"
                   "lxcbr0\t0003000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0"
                   "\t0\t0\n")
        self.write("proc/net/ipv6_route",
                   "00000000000000000000000000000000 00 "
                   "00000000000000000000000000000000 00 "
                   "fe800000000000000000000000000001 00000400 00000001"
                   " 00000000 00000003 br6\n"
                   "00000000000000000000000000000000 00 "
                   "00000000000000000000000000000000 00 "
                   "00000000000000000000000000000000 ffffffff 00000001"
                   " 00000000 00200200 lo\n"
                   "fd420000000000b20000000000000001 40 "
                   "00000000000000000000000000000000 00 "
                   "00000000000000000000000000000000 00000100 00000001"
                   " 00000000 00000001 lxcbr0\n")
        self.assertEqual(observe_firewall(Tree(self.root), False).bridges,
                         ("lxcbr0",))

    def test_the_live_table_s_digest(self):
        listing = 'table inet keel {\n\tcomment "keel-manifest 0123"\n'

        def run(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 0, listing, "")
        with mock.patch("keel.system.fwstate.subprocess.run", run):
            found = observe_firewall(Tree(self.root), True)
        self.assertEqual(found.loaded, "0123")

    def test_no_table_or_no_nft_is_none(self):
        def absent(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 1, "", "No such file")

        def missing(argv, **kwargs):
            raise OSError(2, "No such file or directory")
        for run in (absent, missing):
            with mock.patch("keel.system.fwstate.subprocess.run", run):
                self.assertIsNone(observe_firewall(Tree(self.root),
                                                   True).loaded)
        self.assertIsNone(observe_firewall(Tree(self.root), False).loaded)

    def test_the_record_of_the_state(self):
        self.assertIsNone(observe_firewall(Tree(self.root), False).recorded)
        self.write(RECORD, "enforce\n")
        os.chmod(join(self.root, RECORD), 0o644)
        os.chmod(os.path.dirname(join(self.root, RECORD)), 0o755)
        with mock.patch("keel.system.fwrecord.ROOT_UID", os.getuid()):
            self.assertEqual(observe_firewall(Tree(self.root),
                                              False).recorded, "enforce")
            self.write(RECORD, "garbage\n")
            found = observe_firewall(Tree(self.root), False)
        self.assertIsNone(found.recorded)
        self.assertIn("not a state keel writes", found.recorded_warning)

    def test_the_loaded_policy_on_the_live_system(self):
        listing = ('table inet keel {\n\tcomment "keel-manifest 0123"\n'
                   "\tchain input {\n\t\ttype filter hook input priority"
                   " filter; policy drop;\n")

        def run(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 0, listing, "")
        with mock.patch("keel.system.fwstate.subprocess.run", run):
            found = observe_firewall(Tree(self.root), True)
        self.assertEqual((found.loaded, found.loaded_policy),
                         ("0123", "drop"))

    def test_a_pending_network_change(self):
        self.write("var/lib/keel/network/pending.json", "{}\n")
        self.assertTrue(observe_firewall(Tree(self.root), False).pending)

    def test_the_init_fence_s_ports_while_it_is_enabled(self):
        link = "etc/systemd/system/multi-user.target.wants/" \
            "turnkey-init-fence.service"
        self.assertEqual(observe_firewall(Tree(self.root), False).fence, ())
        os.makedirs(join(self.root, os.path.dirname(link)))
        os.symlink("/usr/lib/systemd/system/turnkey-init-fence.service",
                   join(self.root, link))
        found = observe_firewall(Tree(self.root), False)
        self.assertEqual(found.fence, ())
        self.assertIn("names no fence port", found.fence_note)
        self.write("etc/default/turnkey-init-fence",
                   "HTTP_PORTS=(80)\nHTTP_FENCE_PORT=60080\n"
                   "HTTPS_FENCE_PORT=60443\n")
        found = observe_firewall(Tree(self.root), False)
        self.assertEqual((found.fence, found.fence_note),
                         ((60080, 60443), ""))

    def test_the_listeners_under_a_root_are_unknown(self):
        found = observe_firewall(Tree(self.root), False)
        self.assertIsNone(found.listeners)
        self.assertIn("not the live system", found.listeners_source)

