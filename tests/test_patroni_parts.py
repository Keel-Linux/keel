# Copyright (c) 2026 KeelLinux maintainers
"""The parts of the Patroni path that keel issue 391 lists: the etcd
voter of each centre, the allowlist of Patroni's REST API, the firewall
between the copies, Patroni's etcd user and client certificate, and the
switchover through Patroni's API (decision 0101)"""

import copy
import tempfile
import unittest

import yaml
from test_manifest_firewall import FirewallCase

from keel.manifest.catalog import Catalog
from keel.manifest.constants import APPLIANCE
from keel.manifest.firewall import Patroni, render
from keel.manifest.resolve import resolve
from keel.mesh import observer, vipnet
from keel.system import firewall as fw
from keel.system.listeners import belongs
from keel.spec import validate_patroni as vp
from keel.system import patroniconf, patronirole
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
