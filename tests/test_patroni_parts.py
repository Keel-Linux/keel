# Copyright (c) 2026 KeelLinux maintainers
"""The parts of the Patroni path that keel issue 391 lists: the etcd
voter of each centre, the allowlist of Patroni's REST API, the firewall
between the copies, Patroni's etcd user and client certificate, and the
switchover through Patroni's API (decision 0101)"""

import copy
import tempfile
import unittest

import yaml

from keel.mesh import observer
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


if __name__ == "__main__":
    unittest.main()
