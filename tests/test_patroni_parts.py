# Copyright (c) 2026 KeelLinux maintainers
"""The parts of the Patroni path that keel issue 391 lists: the etcd
voter of each centre, the allowlist of Patroni's REST API, the firewall
between the copies, Patroni's etcd user and client certificate, and the
switchover through Patroni's API (decision 0101)"""

import copy
import os
import subprocess
import tempfile
import types
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import yaml
from test_manifest_firewall import FirewallCase

from keel.manifest.catalog import Catalog
from keel.manifest.constants import APPLIANCE
from keel.manifest.firewall import Patroni, render
from keel.manifest.resolve import resolve
from keel.mesh import etcdauth, etcdpki, etcdserve, etcdstate, observer, vipnet
from keel.mesh import etcdclient
from keel.mesh.etcdclient import Client, Tls
from keel.mesh.etcdserve import Refusal
from keel.mesh.etcdstate import StateError
from keel.system import firewall as fw
from keel.system.listeners import Listener, belongs, classify, declared_units
from keel.spec import validate_patroni as vp
from keel.system import (
    dbpatroni,
    patronicert,
    patroniconf,
    patronirole,
    patroniswitch,
    primarycheck,
)
from keel.system.actions import EnsurePatroniCert, Refuse
from tests.test_patroni import A1, A2, B1, VIP, doc_with, patroni_mapping

C1 = "fd71:8::83"
OUTSIDE = "fd71:8::99"


def mapping(name: str = "a1") -> dict:
    """The layout of the real test: a1 and a2 in centre a, b1 in centre
    b; the etcd voters are a2, b1 and the tie-breaker c1"""
    found = patroni_mapping()
    found["name"] = name
    return found


def node(name: str = "a1", etcd: str | None = None) -> dict:
    doc = doc_with(mapping(name))
    doc["installation"] = {"mode": "cloud_advanced"}
    if etcd is not None:
        doc["overlays"] = {"etcd": etcd}
    return doc


def rendered(name: str = "a1") -> dict:
    text = patroniconf.render(mapping(name), "rep", "etc", True, [A1])
    return yaml.safe_load(text)


class TestOneVoterPerCentre(unittest.TestCase):
    """0101, point 3: the voters are one copy in each centre and the
    tie-breaker. A second copy in the same centre is no voter: with two
    voters in the primary centre, its loss leaves no majority"""

    def test_a_copy_is_a_voter_only_when_etcd_hosts_names_it(self):
        self.assertFalse(vp.etcd_voter(mapping("a1")))
        self.assertTrue(vp.etcd_voter(mapping("a2")))
        self.assertTrue(vp.etcd_voter(mapping("b1")))

    def test_two_voters_in_one_centre_are_refused(self):
        patroni = mapping()
        patroni["etcd"]["hosts"] = [A1, A2, B1]
        found = vp.validate_patroni(patroni, False)
        self.assertTrue(any("one etcd voter per centre" in one
                            for one in found), found)

    def test_one_gateway_only_is_refused(self):
        patroni = mapping()
        patroni["etcd"]["hosts"] = [B1]
        found = vp.validate_patroni(patroni, False)
        self.assertTrue(any("at least 2" in one for one in found), found)

    def test_the_layout_of_the_real_test_is_valid(self):
        self.assertEqual(vp.validate_patroni(mapping(), False), [])

    def test_the_second_copy_of_a_centre_declares_no_etcd(self):
        self.assertEqual(vp.validate_voter(node("a1", "disabled")), [])
        found = vp.validate_voter(node("a1", "enabled"))
        self.assertTrue(any("overlays.etcd must be disabled" in one
                            for one in found), found)

    def test_the_voter_of_a_centre_declares_etcd(self):
        self.assertEqual(vp.validate_voter(node("a2", "enabled")), [])
        found = vp.validate_voter(node("a2", "disabled"))
        self.assertTrue(any("overlays.etcd must be enabled" in one
                            for one in found), found)

    def test_no_rule_without_patroni_or_without_the_overlay(self):
        self.assertEqual(vp.validate_voter({}), [])
        self.assertEqual(vp.validate_voter(node("a1")), [])

    def test_the_second_copy_never_joins_etcd_as_a_voter(self):
        with tempfile.TemporaryDirectory() as root:
            # no observer mark, no cluster: before keel issue 391 this
            # node joined as a fourth voter
            self.assertTrue(observer.client_only(root, node("a1",
                                                            "disabled")))
            self.assertFalse(observer.client_only(root, node("a2",
                                                             "enabled")))
            self.assertFalse(observer.client_only(root, {}))
            self.assertFalse(observer.client_only(root))

    def test_the_second_copy_reaches_a_gateway_when_its_voter_is_down(self):
        hosts = rendered("a1")["etcd3"]["hosts"]
        down = f"[{A2}]:{patroniconf.GATEWAY_PORT}"
        self.assertIn(down, hosts)
        left = [one for one in hosts if one != down]
        self.assertIn(f"[{B1}]:{patroniconf.GATEWAY_PORT}", left)
        self.assertIn(f"[{C1}]:{patroniconf.GATEWAY_PORT}", left)


class TestTheFirstGatewayIsTheNearest(unittest.TestCase):
    """Patroni 4.0.7 reads etcd's version from the first host only when
    it starts, and exits when that host does not answer. In the real
    test of 2026-12-07, b1 started alone after the loss of centre A with
    a2's gateway first: Patroni restarted each 11 s and never ran, while
    b1 and c held etcd's majority"""

    def gateway(self, address: str) -> str:
        return f"[{address}]:{patroniconf.GATEWAY_PORT}"

    def test_a_voter_names_its_own_gateway_first(self):
        hosts = rendered("b1")["etcd3"]["hosts"]
        self.assertEqual(hosts[0], self.gateway(B1))
        self.assertEqual(sorted(hosts), sorted(
            self.gateway(one) for one in (A2, B1, C1)))

    def test_a_copy_that_is_no_voter_names_its_centre_s_voter_first(self):
        found = mapping("a1")
        found["etcd"]["hosts"] = [B1, C1, A2]
        text = patroniconf.render(found, "rep", "etc", True, [A1])
        hosts = yaml.safe_load(text)["etcd3"]["hosts"]
        self.assertEqual(hosts, [self.gateway(one) for one in (A2, B1, C1)])

    def test_the_tie_breaker_keeps_its_place_after_the_copies(self):
        found = mapping("b1")
        found["etcd"]["hosts"] = [C1, A2, B1]
        text = patroniconf.render(found, "rep", "etc", True, [B1])
        hosts = yaml.safe_load(text)["etcd3"]["hosts"]
        self.assertEqual(hosts, [self.gateway(one) for one in (B1, C1, A2)])


class TestRestAllowlist(unittest.TestCase):
    """Issue 391, item 1: a mesh peer that is not a copy may not PATCH
    the configuration, switch over or restart"""

    def test_the_allowlist_holds_the_copies_and_the_loopback(self):
        rest = rendered()["restapi"]
        self.assertEqual(rest["allowlist"],
                         [f"{A1}/128", f"{A2}/128", f"{B1}/128", "::1/128"])
        self.assertTrue(rest["allowlist_include_members"])

    def test_a_node_that_is_not_a_copy_is_refused(self):
        rest = rendered()["restapi"]
        for address in (C1, OUTSIDE, VIP, "fd71:8::1"):
            self.assertTrue(patroniconf.rest_refused(rest, address, [A1]),
                            address)

    def test_the_copies_and_the_loopback_are_let_in(self):
        rest = rendered()["restapi"]
        for address in (A1, A2, B1, "::1"):
            self.assertFalse(patroniconf.rest_refused(rest, address, []),
                             address)

    def test_a_refused_member_address_needs_the_include_rule(self):
        rest = dict(rendered()["restapi"])
        self.assertFalse(patroniconf.rest_refused(rest, OUTSIDE, [OUTSIDE]))
        rest["allowlist_include_members"] = False
        self.assertTrue(patroniconf.rest_refused(rest, OUTSIDE, [OUTSIDE]))

    def test_keel_calls_patroni_from_an_address_in_the_allowlist(self):
        """keel on a copy calls its own copy's address, so the source is
        that address; the REST API does not listen on ::1"""
        patroni = mapping()
        url = patronirole._url(patroni, "switchover")
        self.assertEqual(url, f"http://[{A1}]:{patroniconf.REST_PORT}"
                         "/switchover")
        rest = rendered()["restapi"]
        self.assertEqual(rest["listen"], f"[{A1}]:{patroniconf.REST_PORT}")
        self.assertFalse(patroniconf.rest_refused(rest, A1, []))

    def test_each_copy_renders_the_same_allowlist(self):
        lists = {tuple(rendered(name)["restapi"]["allowlist"])
                 for name in ("a1", "a2", "b1")}
        self.assertEqual(len(lists), 1)

    def test_the_mapping_is_not_changed(self):
        patroni = mapping()
        before = copy.deepcopy(patroni)
        patroniconf.render(patroni, "rep", "etc", True, [A1])
        self.assertEqual(patroni, before)


ADVANCED = {"installer": "enabled", "wireguard": "enabled",
            "etcd": "enabled", "crowdsec": "enabled"}
WG = {"address": f"{A1}/64", "interface": "wg0", "listen_port": 51820}
COPIES = f"{{ {A1}, {A2}, {B1} }}"


class TestFirewallBetweenCopies(FirewallCase):
    """Issue 391, item 4 (decision 0097): 8008, 5432 and 2378 open
    between the copies only. A blocked 8008 stops Patroni's election
    with no alert"""

    def ruleset(self, patroni):
        catalog = Catalog(self.root)
        resolved, errors = resolve(catalog, catalog.read(APPLIANCE, "core"))
        self.assertEqual(errors, [])
        return render(resolved, ADVANCED, WG, patroni=patroni)

    def test_patroni_of_a_spec(self):
        found = fw.patroni_of(node("a2", "enabled"))
        self.assertEqual(found, Patroni((A1, A2, B1), (), True))
        self.assertEqual(fw.patroni_of(node("a1", "disabled")).gateway,
                         False)
        self.assertIsNone(fw.patroni_of({}))

    def test_the_copies_reach_5432_and_8008_on_wg0_only(self):
        text = self.ruleset(Patroni((A1, A2, B1), (), False)).text
        self.assertIn(f'iifname "wg0" ip6 saddr {COPIES} tcp dport'
                      " { 5432, 8008 } accept", text)
        self.assertNotIn("2378", text)

    def test_the_voter_opens_its_gateway_to_the_copies_only(self):
        text = self.ruleset(Patroni((A1, A2, B1), (), True)).text
        self.assertIn(f'iifname "wg0" ip6 saddr {COPIES} tcp dport 2378'
                      " accept", text)

    def test_nft_accepts_each_ruleset(self):
        for patroni in (Patroni((A1, A2, B1), (), False),
                        Patroni((A1, A2, B1), ("fd71:9::/64",
                                               "192.0.2.0/24"), True)):
            self.assertNftAccepts(self.ruleset(patroni).text)

    def test_the_clients_reach_5432(self):
        found = self.ruleset(Patroni((A1, A2, B1),
                                     ("fd71:9::/64", "192.0.2.0/24"), False))
        self.assertIn("ip6 saddr fd71:9::/64 tcp dport 5432 accept",
                      found.text)
        self.assertIn("ip saddr 192.0.2.0/24 tcp dport 5432 accept",
                      found.text)

    def test_the_ports_count_as_opened_for_rule_b(self):
        ruleset = self.ruleset(Patroni((A1, A2, B1), (), True))
        opened = fw.opened_ports(ruleset, node("a2", "enabled"))
        for port in (5432, 8008, 2378):
            self.assertIn((port, "tcp"), opened)

    def test_a_mesh_port_5432_opens_to_the_copies_only(self):
        """The postgresql manifest declares 5432 a mesh port: with
        Patroni, no rule opens it to each mesh peer"""
        self.edit("overlays", "etcd", "port: 2379", "port: 5432")
        text = self.ruleset(Patroni((A1, A2, B1), (), False)).text
        wg = [line for line in text.splitlines()
              if "5432" in line and 'iifname "wg0"' in line]
        self.assertTrue(wg)
        self.assertTrue(all("saddr" in line for line in wg), wg)
        self.assertIn("5432", next(line for line in self.ruleset(
            None).text.splitlines() if 'iifname "wg0" tcp dport' in line))

    def test_the_server_on_the_vip_belongs_to_the_overlay(self):
        """Patroni's server listens on the VIP too: rule B takes it as
        an overlay address"""
        doc = node("a1")
        doc["network"]["overlay"]["wireguard"]["address"] = f"{A1}/64"
        _, addresses = fw.mesh_context(doc, self.resolved())
        self.assertIn(VIP, addresses)
        self.assertIn(A1, addresses)

    def test_rule_b_takes_patroni_s_sockets_as_declared_and_opened(self):
        self.edit("overlays", "etcd", "port: 2379", "port: 5432")
        doc = node("a2", "enabled")
        doc["network"]["overlay"]["wireguard"].update(
            {"address": f"{A2}/64", "interface": "wg0"})
        resolved = self.resolved()
        ruleset = render(resolved, ADVANCED, WG,
                         patroni=fw.patroni_of(doc))
        mesh, addresses = fw.mesh_context(doc, resolved)
        listeners = tuple(
            Listener("tcp", address, None, port, (7,), (), (unit,))
            for address in (A2, VIP)
            for port, unit in ((5432, "patroni@main.service"),
                               (8008, "patroni@main.service"),
                               (2378, "etcd.service")))
        found = classify(
            listeners, fw.units_of(doc, declared_units(resolved, ADVANCED)),
            ssh=(), allow=frozenset(), opened=fw.opened_ports(ruleset, doc),
            overlay=("wg0", 51820), mesh=mesh, overlay_addresses=addresses)
        self.assertEqual(found.undeclared, ())
        self.assertEqual(found.closed, ())

    def resolved(self):
        catalog = Catalog(self.root)
        return resolve(catalog, catalog.read(APPLIANCE, "core"))[0]

    def test_no_patroni_no_rule(self):
        self.assertNotIn("8008", self.ruleset(None).text)

    def test_patroni_and_its_server_belong_to_the_manifests(self):
        units = fw.units_of(node("a1"), frozenset({"postgresql.service"}))
        self.assertTrue(belongs("patroni@main.service", units))
        self.assertFalse(belongs("patroni@main.service",
                                 fw.units_of({}, frozenset())))

    def test_the_leader_never_speaks_from_the_vip(self):
        """The VIP is a deprecated address (preferred_lft 0), which the
        kernel does not choose as a source: the copies' addresses alone
        are in the sets"""
        said = []
        vipnet.carry("wg0", VIP, lambda argv: said.append(argv))
        self.assertIn("preferred_lft", said[0])
        self.assertEqual(said[0][said[0].index("preferred_lft") + 1], "0")
        self.assertNotIn(VIP, self.ruleset(
            Patroni((A1, A2, B1), (), True)).text)


if __name__ == "__main__":
    unittest.main()


# ---- issue 391, item 2: Patroni's etcd user and client certificate ----

MESH = "ab" * 16
HOLDER = "fd71:8::1"


class FakeEtcd:
    """The calls of etcdauth.converge and of the Patroni user, kept"""

    def __init__(self, auth: bool = True):
        self.auth = auth
        self.users_ = {"root": {"root"}}
        self.roles_ = {"root": set()}
        self.passwords = {}

    def roles(self):
        return list(self.roles_)

    def role_add(self, role):
        self.roles_[role] = set()

    def role_delete(self, role):
        del self.roles_[role]

    def permissions(self, role):
        return set(self.roles_[role])

    def permit(self, role, kind, key):
        self.roles_[role].add((kind, key, etcdclient.range_end(key)))

    def unpermit(self, role, key):
        self.roles_[role] = {one for one in self.roles_[role]
                             if one[1] != key}

    def users(self):
        return list(self.users_)

    def user_add(self, user):
        self.users_[user] = set()

    def user_roles(self, user):
        return list(self.users_[user])

    def grant_role(self, user, role):
        self.users_[user].add(role)

    def revoke_role(self, user, role):
        self.users_[user].discard(role)

    def user_add_password(self, user, password):
        self.users_[user] = set()
        self.passwords[user] = password

    def user_passwd(self, user, password):
        self.passwords[user] = password

    def auth_enabled(self):
        return self.auth


def subject_of(certificate: str) -> str:
    return subprocess.run(["openssl", "x509", "-noout", "-subject",
                           "-nameopt", "RFC2253"], input=certificate,
                          capture_output=True, text=True,
                          check=True).stdout.strip()


class TestPatroniEtcdUser(unittest.TestCase):
    def test_the_role_holds_only_its_cluster_s_prefix(self):
        want = etcdauth.wanted(MESH, (A2, B1), {}, (), {"main": (A1, A2, B1)})
        self.assertEqual(want.roles["keel-patroni-main"],
                         frozenset({("readwrite", "/keel-patroni/main/")}))
        self.assertEqual(want.users["keel-patroni-main"],
                         frozenset({"keel-patroni-main"}))
        self.assertIn("keel-patroni-main", want.secret_users)

    def test_converge_keeps_the_role_and_never_adds_the_user_without_a_password(
            self):
        etcd = FakeEtcd()
        want = etcdauth.wanted(MESH, (A2,), {}, (), {"main": (A1, A2, B1)})
        etcdauth.converge(etcd, want)
        self.assertNotIn("keel-patroni-main", etcd.users_)
        self.assertIn("keel-patroni-main", etcd.roles_)
        etcdauth.patroni_user(etcd, "main", "s3cret")
        etcdauth.converge(etcd, want)
        self.assertEqual(etcd.users_["keel-patroni-main"],
                         {"keel-patroni-main"})
        self.assertEqual(etcd.passwords["keel-patroni-main"], "s3cret")
        # the next tend keeps it: the role comes from the holder's record
        etcdauth.converge(etcd, want)
        self.assertIn("keel-patroni-main", etcd.roles_)

    def test_a_known_user_gets_the_new_password(self):
        etcd = FakeEtcd()
        etcdauth.patroni_user(etcd, "main", "one")
        etcdauth.patroni_user(etcd, "main", "two")
        self.assertEqual(etcd.passwords["keel-patroni-main"], "two")

    def test_the_password_goes_on_standard_input_only(self):
        calls = []

        def run(argv, **kwargs):
            calls.append((argv, kwargs.get("input")))
            return subprocess.CompletedProcess(argv, 0, "{}", "")
        client = Client(("https://[::1]:2379",), Tls("ca", "c", "k"),
                        run=run)
        client.user_add_password("keel-patroni-main", "s3cret")
        client.user_passwd("keel-patroni-main", "s3cret")
        for argv, stdin in calls:
            self.assertFalse(any("s3cret" in one for one in argv), argv)
            self.assertEqual(stdin, "s3cret\n")
            self.assertIn("--interactive=false", argv)

    def test_a_password_with_white_space_is_refused(self):
        for bad in ("", "two words", "tab\there"):
            with self.assertRaises(StateError):
                etcdauth.patroni_user(FakeEtcd(), "main", bad)

    def test_the_first_request_binds_the_scope_to_its_copies(self):
        with tempfile.TemporaryDirectory() as root:
            etcdauth.keep_patroni(root, "main", A1, (A1, A2, B1))
            etcdauth.keep_patroni(root, "main", B1, (B1, A2, A1))
            self.assertEqual(etcdauth.patroni_scopes(root),
                             {"main": (A1, A2, B1)})
            with self.assertRaises(StateError):
                etcdauth.keep_patroni(root, "main", A1, (A1, A2, OUTSIDE))
            with self.assertRaises(StateError):
                etcdauth.keep_patroni(root, "other", OUTSIDE, (A1, A2, B1))
            with self.assertRaises(StateError):
                etcdauth.keep_patroni(root, "Bad!", A1, (A1, A2, B1))


class TestPatroniCertificate(unittest.TestCase):
    def setUp(self):
        self.holder = tempfile.mkdtemp()
        self.addCleanup(subprocess.run, ["rm", "-rf", self.holder])
        etcdstate.make_root(self.holder, MESH, HOLDER)
        self.node = tempfile.mkdtemp()
        self.addCleanup(subprocess.run, ["rm", "-rf", self.node])

    def sign(self, csr, address, scope):
        return etcdstate.patroni_grant(self.holder, csr, address, scope)

    def test_the_certificate_has_no_common_name(self):
        """etcd's gateway refuses a client certificate with a CN"""
        key = os.path.join(self.node, "k")
        with open(key, "w") as fob:
            fob.write(etcdpki.new_key())
        grant = self.sign(etcdpki.request(key), A1, "main")
        subject = subject_of(grant.certificate)
        self.assertNotIn("CN=", subject)
        self.assertIn("O=keel-patroni-main", subject)
        self.assertEqual(etcdpki.addresses(grant.certificate), (A1,))
        self.assertTrue(etcdpki.verified(grant.certificate, [], grant.root))
        kinds = [one[3] for one in etcdstate.issued(self.holder)[A1]]
        self.assertEqual(kinds, [etcdstate.PATRONI_LEAF])

    def test_only_the_holder_signs(self):
        key = os.path.join(self.node, "k")
        with open(key, "w") as fob:
            fob.write(etcdpki.new_key())
        with self.assertRaises(StateError):
            etcdstate.patroni_grant(self.node, etcdpki.request(key), A1,
                                    "main")

    def ensure(self, password="s3cret", now=None):
        return patronicert.ensure(
            self.node, mapping("a1"), password,
            now or datetime.now(timezone.utc),
            lambda csr, address, copies, scope, pw: self.sign(
                csr, address, scope), owner=lambda *paths: None)

    def test_ensure_writes_the_files_patroni_reads(self):
        said = self.ensure()
        self.assertIn("main", said)
        for one in (patroniconf.client_cert("main"),
                    patroniconf.client_key("main"), patroniconf.ETCD_CA):
            self.assertTrue(os.path.exists(self.node + one), one)
        self.assertEqual(oct(os.stat(self.node + patroniconf.client_key(
            "main")).st_mode & 0o777), "0o600")
        self.assertFalse(patronicert.due(self.node, mapping("a1"), "s3cret",
                                         datetime.now(timezone.utc)))
        self.assertIsNone(self.ensure())

    def test_a_new_password_or_a_near_end_makes_it_due(self):
        self.ensure()
        now = datetime.now(timezone.utc)
        self.assertTrue(patronicert.due(self.node, mapping("a1"), "other",
                                        now))
        self.assertTrue(patronicert.due(self.node, mapping("a1"), "s3cret",
                                        now + timedelta(days=25)))
        self.assertNotIn("s3cret", open(self.node + "/" + patronicert.sent_path(
            "main")).read())

    def test_a_grant_for_another_key_is_refused(self):
        other = os.path.join(self.node, "other")
        with open(other, "w") as fob:
            fob.write(etcdpki.new_key())
        with self.assertRaises(StateError):
            patronicert.ensure(
                self.node, mapping("a1"), "s3cret",
                datetime.now(timezone.utc),
                lambda *args: self.sign(etcdpki.request(other), A1, "main"),
                owner=lambda *paths: None)

    def test_a_grant_that_is_not_this_copy_s_is_refused(self):
        def ensure(sign):
            return patronicert.ensure(
                self.node, mapping("a1"), "s3cret",
                datetime.now(timezone.utc), sign, owner=lambda *paths: None)
        with self.assertRaisesRegex(StateError, "does not name this copy"):
            ensure(lambda csr, *args: self.sign(csr, B1, "main"))
        with self.assertRaisesRegex(StateError, "common name"):
            ensure(lambda csr, *args: etcdstate.observer_grant(
                self.holder, csr, A1))
        other = tempfile.mkdtemp()
        self.addCleanup(subprocess.run, ["rm", "-rf", other])
        etcdstate.make_root(other, MESH, HOLDER)
        with self.assertRaisesRegex(StateError, "root signed"):
            ensure(lambda csr, *args: etcdstate.Grant(
                etcdstate.patroni_grant(other, csr, A1, "main").certificate,
                (), etcdstate.read(self.holder, etcdstate.ROOT_CERT)))

    def test_postgres_owns_the_files_where_it_exists(self):
        import pwd
        with mock.patch.object(pwd, "getpwnam", side_effect=KeyError), \
                mock.patch("os.chown") as chown:
            patronicert._postgres("/x")
        chown.assert_not_called()
        with mock.patch.object(pwd, "getpwnam",
                               return_value=mock.Mock(pw_uid=5, pw_gid=6)), \
                mock.patch("os.chown") as chown:
            patronicert._postgres("/x", "/y")
        self.assertEqual(chown.call_count, 2)

    def test_patroni_reads_the_root_beside_its_certificate(self):
        conf = rendered()["etcd3"]
        self.assertEqual(conf["cacert"], f"/{patroniconf.CLIENT_DIR}/ca.crt")


class TestPatroniPlanAsksTheCertificate(unittest.TestCase):
    def test_a_missing_certificate_is_asked_not_refused(self):
        base = dbpatroni.PatroniState(
            patroni=mapping("a1"), listen=(A1,), installed=True,
            container=True, current=None, drop_in=None, main_start=None,
            enabled=False, cert_present=False,
            replication_password="r", etcd_password="e",
            # a copy that is no voter needs haproxy (keel issue 410)
            haproxy=True)
        steps = dbpatroni.plan_patroni(base, "/spec.yaml")
        actions = steps[0].actions
        self.assertFalse(any(isinstance(one, Refuse) for one in actions))
        asked = [one for one in actions
                 if isinstance(one, EnsurePatroniCert)]
        self.assertEqual(asked, [EnsurePatroniCert("main", "/spec.yaml")])
        # before the file of Patroni, which names the certificate
        self.assertLess(actions.index(asked[0]), next(
            index for index, one in enumerate(actions)
            if "patroni/main.yml" in getattr(one, "path", "")))


class TestTheHolderSignsForACopy(unittest.TestCase):
    KEY = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
    OTHER = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="

    def message(self, **body):
        found = {"csr": None, "scope": "main", "copies": [A1, A2, B1],
                 "password": "s3cret"}
        found.update(body)
        return mock.Mock(body=found, sender=self.KEY)

    def issued(self, message, key=None):
        with mock.patch.object(etcdserve, "claimed",
                               return_value=self.KEY), \
                mock.patch.object(etcdserve.etcdmsg, "csr",
                                  return_value="CSR"), \
                mock.patch.object(etcdserve, "patroni_signed",
                                  return_value=mock.sentinel.grant) as sign, \
                mock.patch.object(etcdserve.etcdmsg, "grant_data",
                                  return_value={}):
            return etcdserve.patroni_issued(mock.Mock(), message, A1,
                                            key or self.KEY), sign

    def test_the_copy_itself_asks(self):
        with self.assertRaises(Refusal) as found:
            self.issued(self.message(), key=self.OTHER)
        self.assertEqual(found.exception.status, 403)

    def test_a_request_without_a_password_is_malformed(self):
        with self.assertRaises(Refusal) as found:
            self.issued(self.message(password=None))
        self.assertEqual(found.exception.status, 400)

    def test_a_good_request_is_signed(self):
        answer, sign = self.issued(self.message())
        self.assertEqual(answer.status, 200)
        sign.assert_called_once()
        self.assertEqual(sign.call_args.args[4:],
                         ("main", (A1, A2, B1), "s3cret"))

    def test_the_holder_sets_the_password_then_signs(self):
        holder = tempfile.mkdtemp()
        self.addCleanup(subprocess.run, ["rm", "-rf", holder])
        etcdstate.make_root(holder, MESH, HOLDER)
        etcd = FakeEtcd()
        said = []
        member = mock.Mock(root=holder, admin=lambda: etcd,
                           err=said.append)
        key = os.path.join(holder, "k")
        with open(key, "w") as fob:
            fob.write(etcdpki.new_key())
        with mock.patch.object(etcdstate, "cluster", return_value=object()), \
                mock.patch.object(etcdauth, "reconcile", return_value=[]):
            grant = etcdserve.patroni_signed(
                member, etcdpki.request(key), A1, self.KEY, "main",
                (A1, A2, B1), "s3cret")
        self.assertEqual(etcd.passwords["keel-patroni-main"], "s3cret")
        self.assertEqual(etcdpki.subject(grant.certificate), "")
        self.assertFalse(any("s3cret" in line for line in said), said)
        self.assertEqual(etcdauth.patroni_scopes(holder),
                         {"main": (A1, A2, B1)})

    def test_with_etcds_auth_off_the_holder_signs_nothing_and_says_why(self):
        # real test of 2026-12-07: auth off, Patroni logged "waiting on
        # etcd" with no error until keel mesh etcd reissue turned it on
        holder = tempfile.mkdtemp()
        self.addCleanup(subprocess.run, ["rm", "-rf", holder])
        etcdstate.make_root(holder, MESH, HOLDER)
        etcd = FakeEtcd(auth=False)
        member = mock.Mock(root=holder, admin=lambda: etcd, err=[].append)
        key = os.path.join(holder, "k")
        with open(key, "w") as fob:
            fob.write(etcdpki.new_key())
        with mock.patch.object(etcdstate, "cluster", return_value=object()), \
                mock.patch.object(etcdauth, "reconcile", return_value=[]), \
                mock.patch.object(etcdstate, "patroni_grant") as grant:
            with self.assertRaises(StateError) as found:
                etcdserve.patroni_signed(
                    member, etcdpki.request(key), A1, self.KEY, "main",
                    (A1, A2, B1), "s3cret")
        self.assertIn("keel mesh etcd reissue", str(found.exception))
        grant.assert_not_called()


# ---- issue 391, item 5: the moves go through Patroni's API ----



def cluster(leader: str = "a1") -> dict:
    return {"members": [
        {"name": name, "role": "leader" if name == leader else
         "sync_standby", "host": address}
        for name, address in (("a1", A1), ("a2", A2), ("b1", B1))]}


class TestSwitchoverThroughPatroni(unittest.TestCase):
    def setUp(self):
        self.posted = []

    def post(self, url, body):
        self.posted.append((url, body))
        return 200, "Successfully switched over"

    def test_promote_on_a_replica_switches_over_to_it(self):
        found = patroniswitch.promote(mapping("a2"), False,
                                      lambda url: cluster("a1"), self.post)
        self.assertIsNone(found)
        self.assertEqual(self.posted, [(
            f"http://[{A2}]:{patroniconf.REST_PORT}/switchover",
            {"leader": "a1", "candidate": "a2"})])

    def test_old_primary_gone_is_a_failover(self):
        found = patroniswitch.promote(mapping("b1"), True,
                                      lambda url: cluster("nobody"),
                                      self.post)
        self.assertIsNone(found)
        self.assertEqual(self.posted, [(
            f"http://[{B1}]:{patroniconf.REST_PORT}/failover",
            {"candidate": "b1"})])

    def test_no_failover_to_a_copy_that_is_not_synchronous(self):
        found = cluster("nobody")
        found["members"][2]["role"] = "replica"
        said = patroniswitch.promote(mapping("b1"), True, lambda url: found,
                                     self.post)
        self.assertIn("not a synchronous standby", said)
        self.assertEqual(self.posted, [])

    def test_no_switchover_to_the_leader_or_without_a_leader(self):
        self.assertIn("leads already", patroniswitch.promote(
            mapping("a1"), False, lambda url: cluster("a1"), self.post))
        self.assertIn("no leader", patroniswitch.promote(
            mapping("a2"), False, lambda url: cluster("nobody"), self.post))
        self.assertIn("does not answer", patroniswitch.promote(
            mapping("a2"), False, lambda url: None, self.post))
        self.assertEqual(self.posted, [])

    def test_a_refusal_of_patroni_is_said(self):
        found = patroniswitch.promote(
            mapping("a2"), False, lambda url: cluster("a1"),
            lambda url, body: (412, "candidate is not healthy"))
        self.assertIn("412", found)
        self.assertIn("not healthy", found)

    def test_the_command_takes_the_patroni_path(self):
        from keel import commands
        args = types.SimpleNamespace(spec="/s.yaml", root="/",
                                     dry_run=False, old_primary_gone=False)
        with mock.patch.object(commands, "read_spec",
                               return_value=(node("a2"), 0)), \
                mock.patch("keel.system.needs_root", return_value=None), \
                mock.patch.object(patroniswitch, "promote",
                                  return_value=None) as promote, \
                mock.patch.object(commands, "promote_vip") as pair:
            self.assertEqual(commands.database_promote(args), 0)
        promote.assert_called_once()
        pair.assert_not_called()


class TestCheckAddressOfACopy(unittest.TestCase):
    """The check address (0045, section 10 A) of a Patroni copy: 200
    only on the leader that carries the VIP and takes writes"""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(subprocess.run, ["rm", "-rf", self.root])
        path = os.path.join(self.root, "var/lib/keel")
        os.makedirs(path)
        with open(os.path.join(path, "role"), "w") as fob:
            fob.write(f"role=primary\nvip={VIP}\nreplicates=database\n")

    def examine(self, role="leader", carried=True, writable=""):
        return patroniswitch.examine(
            self.root, node("a1"), lambda url: {"role": role},
            lambda argv: (f"3: wg0    inet6 {VIP}/128 scope global"
                          if carried else ""),
            lambda engine: writable)

    def test_the_leader_answers_with_the_token_of_its_cluster(self):
        found = self.examine()
        self.assertTrue(found.ok, found.why)
        self.assertEqual(found.token, patroniswitch.token(mapping("b1")))
        self.assertRegex(found.token, "^[0-9a-f]{32}$")

    def test_a_replica_without_the_vip_or_read_only_is_refused(self):
        self.assertFalse(self.examine(role="replica").ok)
        self.assertFalse(self.examine(carried=False).ok)
        self.assertFalse(self.examine(writable="read only").ok)
        self.assertFalse(patroniswitch.examine(
            self.root, node("a1"), lambda url: None, lambda argv: "",
            lambda engine: "").ok)

    def test_primarycheck_asks_patroni_on_a_copy(self):
        with mock.patch("keel.system.primarycheck.Node") as made, \
                mock.patch.object(patroniswitch, "examine",
                                  return_value=primarycheck.Verdict(
                                      True, "", "t")) as asked:
            made.return_value.document.return_value = node("a1")
            found = primarycheck.examine(self.root, "/s.yaml")
        self.assertTrue(found.ok)
        asked.assert_called_once()


class TestTheEdges(unittest.TestCase):
    """The paths that reach the network or the members' channel, with
    those faked"""

    def test_post_sends_json_and_reads_a_refusal(self):
        import io
        import urllib.error
        sent = []

        class Answer(io.BytesIO):
            status = 200

        def urlopen(request, timeout):
            sent.append((request.full_url, request.data, request.method))
            return Answer(b"Successfully switched over")
        with mock.patch("urllib.request.urlopen", urlopen):
            self.assertEqual(patroniswitch.post(
                f"http://[{A1}]:8008/switchover", {"leader": "a1"}),
                (200, "Successfully switched over"))
        self.assertEqual(sent, [(f"http://[{A1}]:8008/switchover",
                                 b'{"leader": "a1"}', "POST")])

        def refused(request, timeout):
            raise urllib.error.HTTPError(request.full_url, 412, "no", {},
                                         io.BytesIO(b"not healthy"))
        with mock.patch("urllib.request.urlopen", refused):
            self.assertEqual(patroniswitch.post(
                f"http://[{A1}]:8008/failover", {}), (412, "not healthy"))
        with mock.patch("urllib.request.urlopen",
                        side_effect=OSError("refused")):
            self.assertEqual(patroniswitch.post(
                f"http://[{A1}]:8008/failover", {})[0], 0)
        self.assertEqual(patroniswitch.post("file:///etc/passwd", {})[0], 0)

    def test_a_copy_asks_the_holder_over_the_members_channel(self):
        from keel.mesh import etcd as etcd_
        member = mock.Mock(root=tempfile.mkdtemp())
        self.addCleanup(subprocess.run, ["rm", "-rf", member.root])
        with mock.patch.object(etcd_, "own_key", return_value="K"), \
                mock.patch.object(etcdstate, "holder",
                                  return_value=HOLDER), \
                mock.patch.object(etcd_, "said",
                                  return_value=b"{}") as said, \
                mock.patch("keel.mesh.etcdmsg.loaded",
                           return_value={"grant": {}}), \
                mock.patch("keel.mesh.etcdmsg.grant",
                           return_value=mock.sentinel.grant):
            found = patronicert.asked(member, "CSR", A1, (A1, A2, B1),
                                      "main", "s3cret")
        self.assertIs(found, mock.sentinel.grant)
        body = said.call_args.args[3]
        self.assertEqual(said.call_args.args[2], HOLDER)
        self.assertEqual((body["kind"], body["scope"], body["copies"],
                          body["password"]),
                         ("patroni", "main", [A1, A2, B1], "s3cret"))
        with mock.patch.object(etcd_, "own_key", return_value="K"), \
                mock.patch.object(etcdstate, "holder", return_value=None), \
                mock.patch("keel.system.dbtls._learned", return_value=None):
            with self.assertRaises(StateError):
                patronicert.asked(member, "CSR", A1, (A1,), "main", "x")

    def test_the_holder_s_refusals(self):
        from keel.mesh.etcdclient import EtcdError
        message = mock.Mock(body={"csr": None, "scope": "main",
                                  "copies": [A1], "password": "p"},
                            sender=TestTheHolderSignsForACopy.KEY)
        for error, status in ((StateError("bound"), 403),
                              (EtcdError("down"), 503)):
            with mock.patch.object(etcdserve, "claimed",
                                   return_value=message.sender), \
                    mock.patch.object(etcdserve.etcdmsg, "csr",
                                      return_value="CSR"), \
                    mock.patch.object(etcdserve, "patroni_signed",
                                      side_effect=error):
                with self.assertRaises(Refusal) as found:
                    etcdserve.patroni_issued(mock.Mock(), message, A1,
                                             message.sender)
            self.assertEqual(found.exception.status, status)

    def test_the_effect_reads_the_password_and_says_what_it_did(self):
        from keel.system.effects import Effects
        with tempfile.TemporaryDirectory() as root:
            effects = Effects(root)
            with mock.patch("keel.mesh.node.Node") as made, \
                    mock.patch("keel.spec.secretstore.resolve_secret",
                               return_value="s3cret"), \
                    mock.patch.object(patronicert, "ensure",
                                      return_value="done") as ensure:
                made.return_value.document.return_value = node("a1")
                self.assertIsNone(effects.patroni_cert(
                    EnsurePatroniCert("main", "/s.yaml")))
                self.assertEqual(ensure.call_args.args[2], "s3cret")
                ensure.side_effect = StateError("no holder")
                self.assertEqual(effects.patroni_cert(
                    EnsurePatroniCert("main", "/s.yaml")), "no holder")

    def test_a_dry_run_of_promote_asks_nothing(self):
        from keel import commands
        args = types.SimpleNamespace(spec="/s.yaml", root="/",
                                     dry_run=True, old_primary_gone=True)
        with mock.patch.object(commands, "read_spec",
                               return_value=(node("a2"), 0)), \
                mock.patch.object(patroniswitch, "promote") as promote:
            self.assertEqual(commands.database_promote(args), 0)
        promote.assert_not_called()


class TestMeshStatusOfTheSecondCopy(unittest.TestCase):
    def test_it_says_it_is_no_voter_by_the_rule_of_one_per_centre(self):
        from keel.mesh import etcdcare
        with tempfile.TemporaryDirectory() as root:
            here = mock.Mock(root=root)
            here.node.document.return_value = node("a1", "disabled")
            found = etcdcare.status(here, live=False)
        self.assertEqual(len(found), 1)
        self.assertIn("no etcd voter", found[0])
        self.assertIn("one voter per centre", found[0])
        self.assertNotIn("not formed", found[0])


class TestTheDataDirectoryIsPatronis(unittest.TestCase):
    def test_scope_main_does_not_take_debians_cluster_17_main(self):
        # real test of 2026-12-07: with scope main, Patroni found
        # Debian's /var/lib/postgresql/17/main and failed to start it
        found = rendered()["postgresql"]["data_dir"]
        self.assertNotEqual(found, "/var/lib/postgresql/17/main")
        self.assertEqual(found, "/var/lib/postgresql/17/patroni-main")

    def test_no_scope_names_a_debian_cluster_directory(self):
        self.assertTrue(patroniconf.data_dir("x").startswith(
            "/var/lib/postgresql/17/patroni-"))


class TestTheJoinOfTheSecondCopy(unittest.TestCase):
    def test_the_join_says_it_is_no_voter_by_the_rule_not_an_observer(self):
        from keel.mesh import etcd as etcdmod
        said = []
        here = mock.Mock(root="/nonexistent", err=said.append)
        here.node.document.return_value = node("a1", "disabled")
        with mock.patch.object(etcdmod, "ready", return_value=True):
            self.assertIsNone(etcdmod.join_request(here))
        self.assertEqual(len(said), 1)
        self.assertIn("one voter per centre", said[0])
        self.assertNotIn("observer", said[0])


class TestDebiansWalArchiveOfMain(unittest.TestCase):
    """The keel-postgresql image runs pg_receivewal@17-main, which goes on
    after its cluster stops and then streams from Patroni's server on the
    same port (real test of 2026-12-07)"""

    def test_the_main_off_steps_stop_its_wal_archive(self):
        state = mock.Mock(main_start="auto\n")
        found = [one.argv for one in dbpatroni._main_cluster(state)
                 if hasattr(one, "argv")]
        self.assertIn(("systemctl", "stop", "pg_receivewal@17-main.service"),
                      found)

    def test_the_refusal_names_the_wal_archive_too(self):
        state = mock.Mock(installed=True, problem="", main_start="auto\n",
                          main_databases=dbpatroni.EMPTY_CLUSTER + 1)
        self.assertIn("pg_receivewal@17-main", dbpatroni._refusal(state))
