# Copyright (c) 2026 KeelLinux maintainers
"""The VIP with etcd: the counter's compare-and-swap, the lease signed
into each claim, the controller's renewal, carry, following and
failover through the root half, a member outside the pair writing,
deleting and revoking, and promote through etcd (decision 0049, third
round), on a fake etcd with a clock (tests/vip_helpers.py)"""

import os
import threading
import unittest
from dataclasses import replace
from unittest import mock

from vip_helpers import KEYS, NOW, VIP, Pair, address

from keel import exits
from keel.mesh import etcdstate, vipalone, vipetcd, vipmsg, vipnet, vipnode
from keel.mesh import vippromote
from keel.mesh import vip as vipstate
from keel.mesh.etcdstate import Cluster, Member
from keel.mesh.vipnode import VipError

MESH_HEX = bytes(range(16)).hex()
HOLDER = f"/keel/{MESH_HEX}/vip/{VIP}/holder"
EPOCH = f"/keel/{MESH_HEX}/vip/{VIP}/epoch"


class WithEtcd(Pair):
    def setUp(self):
        super().setUp()
        self.nodes(etcd="enabled")
        cluster = Cluster("new", tuple(Member(KEYS[i], address(i))
                                       for i in range(3)), MESH_HEX)
        for one in self.all:
            etcdstate.save_cluster(one.root, cluster)
        self.announced: list[tuple[str, bytes]] = []
        self.controllers = [self.controller(i) for i in range(3)]
        self.both: list[float] = []

    def controller(self, index: int) -> vipetcd.Controller:
        """A controller as a start makes it: nothing in memory"""
        return vipetcd.Controller(
            vipetcd.Ops(self.all[index]), lambda: self.kv,
            threading.Event(), self.said[index].append, self.monotonic,
            lambda at, iface, raw: self.announced.append((at, raw)))

    def turn(self, *indexes: int) -> None:
        for index in indexes or range(3):
            self.controllers[index].holding()
            self.controllers[index].following()
        if self.carried(0) and self.carried(1):
            self.both.append(self.monotonic())

    def run_for(self, seconds: float, *indexes: int) -> None:
        """The controllers' turns, each second, for `seconds`"""
        for _ in range(int(seconds)):
            self.sleep(1.0)
            self.turn(*indexes)

    def promote(self, index: int, gone: bool = False) -> tuple[int, str]:
        said: list[str] = []
        with mock.patch.object(vippromote, "carried_soon",
                               side_effect=self.carry_soon):
            code = vippromote.promote(self.all[index], gone, said.append)
        return code, "\n".join(said)

    def carry_soon(self, here, vip):
        # a promote with --old-primary-gone acts as a copy of the node
        # whose asks of the old primary are bounded (keel#108)
        index = next(i for i, one in enumerate(self.all)
                     if one.root == here.root)
        self.sleep(vipetcd.RENEW)
        self.turn(index)
        return self.carried(index)

    def lease(self) -> str:
        return vipetcd.seen(self.kv, MESH_HEX)[VIP].epoch.lease

    def holds(self) -> list[int]:
        return [i for i in range(3) if self.carried(i)]


class TestTheCounter(WithEtcd):
    def sign(self, index: int):
        return lambda vip, epoch, lease: vipnode.signed_claim(
            self.all[index], vip, epoch, lease)

    def test_the_lease_is_signed_into_the_claim(self):
        made = vipetcd.claim(self.kv, MESH_HEX, VIP, vipetcd.Seen(VIP), 0,
                             self.sign(0), self.monotonic)
        self.assertEqual(made[0].epoch, 1)
        self.assertEqual(made[0].lease, made[1])
        seen = vipetcd.seen(self.kv, MESH_HEX)[VIP]
        self.assertEqual((seen.epoch.epoch, seen.holder.epoch, seen.lease),
                         (1, 1, made[1]))
        # a claim against the counter's old revision is refused
        old = vipnode.signed_claim(self.all[1], VIP, 1)
        self.assertTrue(vipetcd.stale(self.kv, MESH_HEX, VIP, old,
                                      seen.revision - 1))
        self.assertIsNone(vipetcd.claim(self.kv, MESH_HEX, VIP, vipetcd.Seen(
            VIP, None, seen.revision - 1), 1, self.sign(1), self.monotonic))
        second = vipetcd.claim(self.kv, MESH_HEX, VIP, seen, 1, self.sign(1),
                               self.monotonic)
        self.assertEqual(second[0].epoch, 2)

    def test_a_counter_that_is_no_claim_is_replaced_not_obeyed(self):
        self.kv.put(EPOCH, b"garbage")
        said: list[str] = []
        seen = vipetcd.seen(self.kv, MESH_HEX, said.append)[VIP]
        self.assertIsNone(seen.epoch)
        self.assertEqual(seen.revision, self.kv.revision)
        self.assertIn("not a claim", said[0])
        made = vipetcd.claim(self.kv, MESH_HEX, VIP, seen, 0, self.sign(0),
                             self.monotonic)
        self.assertEqual(made[0].epoch, 1)

    def test_values_that_are_not_claims_are_left_out(self):
        self.kv.put(f"/keel/{MESH_HEX}/vip/nonsense/epoch", b"x")
        made = vipnode.signed_claim(self.all[0], VIP, 1)
        self.kv.put(f"/keel/{MESH_HEX}/vip/{VIP}/other", made.raw)
        said: list[str] = []
        found = vipetcd.seen(self.kv, MESH_HEX, said.append)
        self.assertIsNone(found[VIP].epoch)
        self.assertEqual(len(said), 2)

    def test_a_failed_swap_or_signature_revokes_its_lease(self):
        self.kv.put(EPOCH, b"x")
        self.assertIsNone(vipetcd.claim(self.kv, MESH_HEX, VIP,
                                        vipetcd.Seen(VIP), 0, self.sign(0),
                                        self.monotonic))
        self.assertEqual(self.kv.leases, {})
        self.kv.refuse = "revoke"
        self.assertIsNone(vipetcd.claim(self.kv, MESH_HEX, VIP,
                                        vipetcd.Seen(VIP), 0, self.sign(0),
                                        self.monotonic))
        self.kv.refuse = None

        def refused(vip, epoch, lease):
            raise VipError("no")
        with self.assertRaises(VipError):
            vipetcd.claim(self.kv, MESH_HEX, VIP, vipetcd.Seen(VIP), 0,
                          refused, self.monotonic)
        self.kv.refuse = "revoke"
        with self.assertRaises(VipError):
            vipetcd.claim(self.kv, MESH_HEX, VIP, vipetcd.Seen(VIP), 0,
                          refused, self.monotonic)


class TestTheRootHalf(WithEtcd):
    """What the controller may ask, checked by the root half"""

    def test_it_signs_only_its_own_vip_above_what_it_knows(self):
        ops = vipetcd.Ops(self.all[0])
        self.assertEqual(ops.sign(VIP, 1, "77").lease, "77")
        with self.assertRaises(VipError):
            ops.sign("fd00:6b65:1::200", 1)
        with self.assertRaises(VipError):
            vipetcd.Ops(self.all[2]).sign(VIP, 1)
        self.promote(0)
        with self.assertRaises(VipError):
            ops.sign(VIP, 1)
        with self.assertRaises(VipError):
            ops.sign(VIP, 1 + vipnode.MAX_STEP + 5)

    def test_it_holds_only_its_own_verified_claim(self):
        made = vipnode.signed_claim(self.all[1], VIP, 1)
        with self.assertRaises(VipError):
            vipetcd.Ops(self.all[0]).hold(made.raw, "5")
        third = vipmsg.claim(self.all[2].root, MESH_HEX, KEYS[2], NOW, VIP,
                             1, address(2), made.pair)
        with self.assertRaisesRegex(VipError, "not a member"):
            vipetcd.Ops(self.all[2]).hold(third.raw, "5")
        self.assertIn("not a signed VIP message",
                      vipetcd.Ops(self.all[0]).take(b"{}"))

    def test_a_plain_drop_is_said_and_facts_survive_a_damaged_spec(self):
        self.nets[0].addresses.append(f"{VIP}/128")
        vipetcd.Ops(self.all[0]).drop(VIP, False, "a test")
        self.assertFalse(self.carried(0))
        self.assertIn("dropped, a test", self.text(0))
        with mock.patch.object(vipstate, "declared",
                               side_effect=ValueError("x")):
            self.assertIsNone(vipetcd.Ops(self.all[0]).facts().vip)


class TestPromoteWithEtcd(WithEtcd):
    def test_first_promote_then_planned(self):
        code, said = self.promote(0)
        self.assertEqual(code, exits.OK, said)
        self.assertTrue(self.carried(0))
        self.turn()
        self.assertEqual(self.routed(2), KEYS[0])
        code, said = self.promote(0)
        self.assertIn("holds", said)
        code, said = self.promote(1)
        self.assertEqual(code, exits.OK, said)
        self.assertIn("released by", said)
        self.assertEqual(self.holds(), [1])
        self.turn()
        self.assertEqual(self.routed(2), KEYS[1])
        self.assertFalse(vipnode.current(self.all[0], VIP).fenced)

    def test_the_old_primary_unreachable_is_refused_or_waited_for(self):
        self.promote(0)
        self.turn()
        self.down.add(address(0))
        code, said = self.promote(1)
        self.assertEqual(code, exits.MESH_REFUSED)
        self.assertIn("--old-primary-gone", said)
        # gone: the lease is never revoked, only waited for
        lease = self.lease()
        self.kv.leases[lease] = self.monotonic() + 1000
        code, said = self.promote(1, gone=True)
        self.assertEqual(code, exits.MESH_REFUSED)
        self.assertIn("never revokes", said)
        self.assertNotIn("revoke", self.kv.calls)
        self.kv.leases[lease] = self.monotonic() + 5
        code, said = self.promote(1, gone=True)
        self.assertEqual(code, exits.OK, said)
        self.assertTrue(self.carried(1))

    def slow_old_primary(self, seconds: float, answers: bool):
        """Node 0 answers node 1 only after `seconds`, or not at all"""
        import time
        from keel.mesh.memberlink import LinkError
        real = self.all[1].exchange
        asked: list[str] = []

        def exchange(at: str, iface: str, body: bytes) -> bytes:
            if at == address(0):
                asked.append(at)
                time.sleep(seconds)
                if not answers:
                    raise LinkError(f"[{at}]:51821 through {iface}: timed out")
            return real(at, iface, body)
        self.all[1].exchange = exchange
        return asked

    def test_with_etcd_the_gone_old_primary_costs_the_bound(self):
        """keel#108: with etcd formed, the lease fences the old primary,
        so each ask of it waits at most the bound"""
        import time
        self.promote(0)
        self.turn()
        asked = self.slow_old_primary(1.0, answers=False)
        self.kv.leases[self.lease()] = self.monotonic() + 5
        started = time.monotonic()
        with mock.patch.object(vipnode, "GONE_BOUND", 0.2):
            code, said = self.promote(1, gone=True)
        self.assertEqual(code, exits.OK, said)
        self.assertIn("no answer within 0.2 s", said)
        self.assertTrue(self.carried(1))
        self.assertGreaterEqual(len(asked), 1, asked)
        # the late asks were joined before the promote returned
        self.assertLess(time.monotonic() - started, 6.0)

    def test_the_database_step_does_not_wait_for_the_late_ask(self):
        """keel#169: keel database promote --old-primary-gone made the
        database writable only after the late ask of the gone old
        primary ended (the members' channel's 10 s connect timeout), 12 s
        after the VIP. `then`, the database step, runs once the VIP is
        carried; the promote still joins the ask before it returns"""
        import time
        self.promote(0)
        self.turn()
        self.slow_old_primary(3.0, answers=False)
        self.kv.leases[self.lease()] = self.monotonic() + 5
        ran: list[float] = []
        said: list[str] = []
        started = time.monotonic()

        def then() -> int:
            ran.append(time.monotonic() - started)
            return exits.APPLY_FAILED
        with mock.patch.object(vipnode, "GONE_BOUND", 0.2), \
                mock.patch.object(vippromote, "carried_soon",
                                  side_effect=self.carry_soon):
            code = vippromote.promote(self.all[1], True, said.append,
                                      then=then)
        took = time.monotonic() - started
        self.assertEqual(code, exits.APPLY_FAILED, said)
        self.assertEqual(len(ran), 1, said)
        self.assertLess(ran[0], 2.0, said)
        self.assertGreaterEqual(took, 2.9)
        self.assertTrue(self.carried(1))

    def test_a_refused_promote_runs_no_database_step(self):
        self.promote(0)
        self.turn()
        self.kv.refuse = "connect"
        ran: list[int] = []
        code = vippromote.promote(self.all[1], False, lambda line: None,
                                  then=lambda: ran.append(1) or exits.OK)
        self.assertNotEqual(code, exits.OK)
        self.assertEqual(ran, [])

    def test_an_old_primary_that_answers_after_the_bound_still_drops_it(
            self):
        """The ask goes on after the bound, and the promote waits for it
        before it returns: a live old primary that is slow still gets
        the release and drops the VIP"""
        self.promote(0)
        self.turn()
        self.assertTrue(self.carried(0))
        self.slow_old_primary(0.6, answers=True)
        self.kv.leases[self.lease()] = self.monotonic() + 5
        with mock.patch.object(vipnode, "GONE_BOUND", 0.2):
            code, said = self.promote(1, gone=True)
        self.assertEqual(code, exits.OK, said)
        self.assertIn("no answer within 0.2 s", said)
        self.assertFalse(self.carried(0))
        self.assertTrue(vipnode.current(self.all[0], VIP).released or
                        not vipnode.current(self.all[0], VIP).holds(KEYS[0]))

    def test_etcd_that_does_not_answer(self):
        self.kv.refuse = "connect"
        code, said = self.promote(0)
        self.assertEqual(code, exits.APPLY_FAILED)
        self.assertIn("etcd did not answer", said)
        self.kv.refuse = "grant"
        code, said = self.promote(0)
        self.assertEqual(code, exits.APPLY_FAILED)
        self.assertIn("did not take the claim", said)

    def test_a_controller_that_does_not_carry_it(self):
        said: list[str] = []
        with mock.patch.object(vippromote, "CARRY_WAIT", 1.0):
            code = vippromote.promote(self.all[0], False, said.append)
        self.assertEqual(code, exits.APPLY_FAILED)
        self.assertIn("keel-vip.service", "\n".join(said))

    def test_another_node_s_claim_came_first_or_its_own(self):
        self.promote(0)
        vipnode.release(self.all[0], VIP, self.kv.revoke)
        with mock.patch.object(vipetcd, "claim", return_value=None):
            code, said = self.promote(1)
        self.assertEqual(code, exits.MESH_REFUSED)
        self.assertIn("another claim came first", said)
        made = vipetcd.claim(
            self.kv, MESH_HEX, VIP, vipetcd.seen(self.kv, MESH_HEX)[VIP], 1,
            lambda vip, epoch, lease: vipnode.signed_claim(
                self.all[1], vip, epoch, lease), self.monotonic)
        vipnode.hold(self.all[1], made[0], False, made[1])
        with mock.patch.object(vippromote, "carried_soon",
                               return_value=True):
            said = []
            self.assertEqual(vippromote.raced(self.all[1], VIP, KEYS[1],
                                              said.append), exits.OK)
        with mock.patch.object(vippromote, "carried_soon",
                               return_value=False):
            self.assertEqual(vippromote.raced(self.all[1], VIP, KEYS[1],
                                              said.append),
                             exits.APPLY_FAILED)
        self.kv.refuse = "all"
        self.assertEqual(vippromote.raced(self.all[1], VIP, KEYS[1],
                                          said.append), exits.APPLY_FAILED)

    def test_promote_finds_its_own_controller_claimed_while_it_waited(self):
        """With the old primary gone (a released one is not waited for,
        keel#138), the promote waits for its lease, and its own
        controller may claim meanwhile"""
        self.promote(0)
        self.turn()
        self.down.add(address(0))
        with mock.patch.object(vippromote, "gone_lease",
                               side_effect=lambda here, vip, lease, wait:
                               self.own_claim(1)):
            with mock.patch.object(vippromote, "carried_soon",
                                   return_value=True):
                code, said = self.promote(1, gone=True)
        self.assertEqual(code, exits.OK, said)
        self.assertIn("claimed by its controller", said)

    def own_claim(self, index: int) -> vipetcd.Seen:
        vipnode.release(self.all[0], VIP, self.kv.revoke)
        made = vipetcd.claim(
            self.kv, MESH_HEX, VIP, vipetcd.seen(self.kv, MESH_HEX)[VIP], 1,
            lambda vip, epoch, lease: vipnode.signed_claim(
                self.all[index], vip, epoch, lease), self.monotonic)
        vipnode.hold(self.all[index], made[0], False, made[1])
        return vipetcd.seen(self.kv, MESH_HEX)[VIP]

    def test_promote_waits_out_a_lease_in_its_last_second(self):
        """keel#126: 0 is a lease etcd still renews; promote waits for
        -1"""
        self.promote(0)
        self.turn()
        lease = self.lease()
        self.kv.leases[lease] = self.monotonic() + 0.6
        self.assertEqual(self.kv.time_to_live(lease), 0)
        found = vippromote.gone_lease(self.all[1], VIP, lease, 0.1)
        self.assertIsNone(found)
        self.sleep(0.6)
        found = vippromote.gone_lease(self.all[1], VIP, lease, 0.1)
        self.assertIsNotNone(found)

    def test_waiting_for_the_lease_survives_etcd_away(self):
        calls = iter([True, False])
        here = self.all[1]
        with mock.patch.object(vipetcd, "seen", side_effect=lambda *a, **k:
                               (_ for _ in ()).throw(
                                   vipetcd.EtcdError("x")) if next(calls)
                               else {}):
            found = vippromote.gone_lease(here, VIP, None, 5)
        self.assertEqual(found, vipetcd.Seen(VIP))


class TestTheController(WithEtcd):
    def test_a_holder_cut_off_drops_it_within_release_after(self):
        self.promote(0)
        self.kv.refuse = "keepalive"
        self.sleep(vipetcd.RELEASE_AFTER - 1)
        self.turn(0)
        self.assertTrue(self.carried(0))
        self.sleep(1.5)
        self.turn(0)
        self.assertFalse(self.carried(0))
        # not fenced: its lease may live; renewed again, it carries
        self.assertFalse(vipnode.current(self.all[0], VIP).fenced)
        self.assertIn("no renewal the majority confirmed", self.text(0))
        self.kv.refuse = None
        self.sleep(vipetcd.RENEW)
        self.turn(0)
        self.assertTrue(self.carried(0))

    def test_the_failed_renewals_are_said_once_one_counts(self):
        """keel#429: after a gap, one line with each failed attempt's
        time from the last renewal that counted, its length and why"""
        self.promote(0)
        self.sleep(vipetcd.RENEW)
        self.turn(0)
        self.kv.refuse = "keepalive"
        for _ in range(3):
            self.sleep(vipetcd.RENEW)
            self.turn(0)
        self.assertNotIn("failed attempt", self.text(0))
        self.kv.refuse = None
        self.sleep(vipetcd.RENEW)
        self.turn(0)
        lines = [one for one in self.said[0] if "failed attempt" in one]
        self.assertEqual(len(lines), 1)
        self.assertIn("renewed at +8.0 s after 3 failed attempt(s):"
                      " +2.0 s (0.0 s, keep-alive: ", lines[0])
        self.assertIn("+6.0 s", lines[0])
        self.sleep(vipetcd.RENEW)
        self.turn(0)
        self.assertEqual(len([one for one in self.said[0]
                              if "failed attempt" in one]), 1)

    def test_only_the_first_failed_attempts_are_named(self):
        self.promote(0)
        self.sleep(vipetcd.RENEW)
        self.turn(0)
        self.kv.refuse = "keepalive"
        with mock.patch.object(vipetcd, "MISSED_SHOWN", 2):
            for _ in range(4):
                self.sleep(vipetcd.RENEW)
                self.turn(0)
            self.kv.refuse = None
            self.sleep(vipetcd.RENEW)
            self.turn(0)
        line = next(one for one in self.said[0] if "failed attempt" in one)
        self.assertIn("after 4 failed attempt(s)", line)
        self.assertIn(", and 2 more (keel#429)", line)

    def test_a_holder_with_no_confirmed_renewal_marks_its_doubt(self):
        """keel#195: on a cut MariaDB holder a write that waits for the
        replica returns OK when the dump thread to it ends, about 12.6 s
        after the cut, before the release; so the holder marks its doubt
        after DOUBT s with no renewal the majority confirmed, keeps the
        VIP, and clears the mark at the next confirmed renewal"""
        root = self.all[0].root
        self.promote(0)
        self.run_for(3, 0)
        self.assertFalse(vipstate.unconfirmed(root, VIP))
        # a renewal confirmed now, then none
        self.sleep(vipetcd.RENEW)
        self.turn(0)
        self.kv.refuse = "keepalive"
        self.sleep(vipetcd.DOUBT - 1)
        self.turn(0)
        self.assertFalse(vipstate.unconfirmed(root, VIP))
        self.sleep(1.5)
        self.turn(0)
        self.assertTrue(vipstate.unconfirmed(root, VIP))
        self.assertTrue(self.carried(0))
        self.assertIn("no renewal the majority confirmed", self.text(0))
        self.kv.refuse = None
        self.sleep(vipetcd.RENEW)
        self.turn(0)
        self.assertFalse(vipstate.unconfirmed(root, VIP))
        self.assertTrue(self.carried(0))

    def test_after_a_stall_the_doubt_comes_before_any_call(self):
        """keel#386: the disk of a holder stalled for 28 s; after it, the
        first turn waited on its calls to etcd (facts, the renewal)
        before it marked the doubt, 7 s after the stall and 8 s after
        the other member claimed. The doubt is now decided first, from
        the last confirmed renewal, before any call"""
        root = self.all[0].root
        self.promote(0)
        self.sleep(vipetcd.RENEW)
        self.turn(0)
        self.assertFalse(vipstate.unconfirmed(root, VIP))
        self.sleep(vipetcd.TTL + 5)
        events: list[str] = []
        inside: list[bool] = []
        real_facts, real_doubt = vipetcd.Ops.facts, vipetcd.Ops.doubt

        def facts(ops, *args, **kwargs):
            if not inside:
                events.append("facts")
            return real_facts(ops, *args, **kwargs)

        def doubt(ops, vip, on, *args, **kwargs):
            inside.append(True)
            try:
                return real_doubt(ops, vip, on, *args, **kwargs)
            finally:
                inside.pop()
                events.append(f"doubt {on}")
        with mock.patch.object(vipetcd.Ops, "facts", autospec=True,
                               side_effect=facts), \
                mock.patch.object(vipetcd.Ops, "doubt", autospec=True,
                                  side_effect=doubt):
            self.turn(0)
        self.assertTrue(vipstate.unconfirmed(root, VIP))
        self.assertEqual(events[0], "doubt True", events)

    def test_a_new_claim_is_not_doubted_on_an_older_claim_s_renewal(self):
        """keel#386, CI (postgres, case c): the time of the last confirmed
        renewal of an older claim (a planned move away and back) is no
        doubt of the new claim, whose lease this controller has not
        renewed yet: the writes after the move waited for a false doubt"""
        root = self.all[0].root
        self.promote(0)
        self.sleep(vipetcd.RENEW)
        self.turn(0)
        self.promote(1)
        self.run_for(3)
        self.sleep(vipetcd.DOUBT + 1)
        marks: list[bool] = []
        real = vipetcd.Ops.doubt

        def doubt(ops, vip, on, *args, **kwargs):
            marks.append(on)
            return real(ops, vip, on, *args, **kwargs)
        with mock.patch.object(vipetcd.Ops, "doubt", autospec=True,
                               side_effect=doubt):
            self.promote(0)
            self.turn(0)
        self.assertNotIn(True, marks)
        self.assertFalse(vipstate.unconfirmed(root, VIP))

    def test_a_mark_left_by_an_earlier_controller_goes_at_a_renewal(self):
        root = self.all[0].root
        self.promote(0)
        vipstate.mark_unconfirmed(root, VIP, True)
        self.controllers[0] = self.controller(0)
        self.sleep(vipetcd.RENEW)
        self.turn(0)
        self.assertFalse(vipstate.unconfirmed(root, VIP))

    def test_a_mark_that_cannot_be_written_never_stops_the_release(self):
        """the doubt is best effort: the release at RELEASE_AFTER stays,
        whatever becomes of the mark"""
        self.promote(0)
        self.sleep(vipetcd.RENEW)
        self.turn(0)
        self.kv.refuse = "keepalive"
        with mock.patch.object(vipetcd.Ops, "doubt",
                               side_effect=OSError("read-only")):
            self.sleep(vipetcd.RELEASE_AFTER + 0.5)
            self.turn(0)
        self.assertFalse(self.carried(0))
        self.assertIn("doubt not marked", self.text(0))

    def test_a_restarted_controller_cut_off_marks_its_doubt(self):
        """a controller that starts with no confirmed renewal of its
        own marks the doubt DOUBT s after it first saw its claim"""
        root = self.all[0].root
        self.promote(0)
        self.kv.refuse = "keepalive"
        self.controllers[0] = self.controller(0)
        self.turn(0)
        self.assertFalse(vipstate.unconfirmed(root, VIP))
        self.sleep(vipetcd.DOUBT + 0.5)
        self.turn(0)
        self.assertTrue(vipstate.unconfirmed(root, VIP))

    def test_a_mark_goes_with_the_claim(self):
        """a node that no longer holds its claim (its lease gone, here)
        clears its mark, so a later claim does not start read only"""
        root = self.all[0].root
        self.promote(0)
        self.sleep(vipetcd.RENEW)
        self.turn(0)
        self.kv.refuse = "keepalive"
        self.sleep(vipetcd.DOUBT + 0.5)
        self.turn(0)
        self.assertTrue(vipstate.unconfirmed(root, VIP))
        self.kv.refuse = None
        self.kv.revoke(self.lease())
        self.sleep(vipetcd.RENEW)
        self.turn(0)
        self.turn(0)
        self.assertFalse(vipstate.unconfirmed(root, VIP))

    def test_the_doubt_comes_well_before_the_end_of_a_dump_thread(self):
        """the doubt, plus a follow that turns MariaDB read only, ends
        before a dump thread to a cut replica can end (tcp_retries2 = 5:
        about 12.6 s at the least) and before the semi-synchronous
        timeout; and after the longest normal renewal gap"""
        from keel.system import dbmariadb
        self.assertLessEqual(vipetcd.DOUBT + 4, 12)
        self.assertLess(vipetcd.DOUBT + 4,
                        dbmariadb.SEMI_SYNC_TIMEOUT_MS / 1000)
        self.assertGreater(vipetcd.DOUBT,
                           vipetcd.RENEW + vipetcd.CALL_TIMEOUT)

    def test_the_holder_rides_out_a_re_election_under_loss(self):
        """keel#167: a cut of the site of etcd's leader made the holder
        drop the VIP 2 to 4 s: the new leader came 7.4 s after the cut,
        and the kernel ended the address about 8 s after the last
        confirmed renewal. With no renewal for 11 s, a re-election of
        5 to 10 s and a renewal, the holder still carries it, and the
        kernel's lifetime after a renewal covers that time"""
        self.promote(0)
        self.run_for(5)
        self.kv.refuse = "keepalive"
        for _ in range(11):
            self.sleep(1.0)
            self.turn(0)
            self.assertTrue(self.carried(0))
        self.kv.refuse = None
        self.sleep(vipetcd.RENEW)
        self.turn(0)
        self.assertTrue(self.carried(0))
        self.assertGreaterEqual(vipnet.lifetime(0.5), 12)

    def test_the_release_stays_well_inside_the_ttl(self):
        """The holder's address ends before etcd can expire the lease:
        the release time, counted from the renewal's send, is at least
        5 s inside the TTL, counted from etcd's receipt (0049)"""
        self.assertLessEqual(vipetcd.RELEASE_AFTER + 5, vipetcd.TTL)

    def test_a_renewal_the_majority_does_not_confirm_is_none(self):
        """etcd's leader cut off renews leases by itself; the read that
        needs the majority fails"""
        self.promote(0)
        self.kv.refuse = "prefix"
        for _ in range(int(vipetcd.RELEASE_AFTER / vipetcd.RENEW) + 1):
            self.sleep(vipetcd.RENEW)
            self.controllers[0].holding()
        self.assertFalse(self.carried(0))

    def test_a_restarted_holder_carries_nothing_before_it_renews(self):
        self.promote(0)
        self.turn()
        self.nets[0].addresses.clear()
        self.kv.refuse = "keepalive"
        self.controllers[0] = self.controller(0)
        self.controllers[0].holding()
        self.assertFalse(self.carried(0))
        self.kv.refuse = None
        self.sleep(vipetcd.RENEW)
        self.controllers[0].holding()
        self.assertTrue(self.carried(0))

    def test_the_replica_claims_once_the_lease_expired_never_before(self):
        self.promote(0)
        self.run_for(30)
        self.assertEqual(self.holds(), [0])
        # A stops renewing (dead): its lease runs out its TTL
        self.controllers[0].stop.set()
        self.nets[0].addresses.clear()
        for second in range(60):
            self.sleep(1.0)
            self.turn(1, 2)
            if self.carried(1):
                break
        self.assertTrue(self.carried(1))
        # at the TTL, not later: the lease expired naturally
        self.assertLessEqual(second, vipetcd.TTL + 2)
        self.assertIn("is gone", self.text(1))
        self.assertEqual({at for at, _ in self.announced},
                         {address(0), address(2)})
        self.turn(2)
        self.assertEqual(self.routed(2), KEYS[1])
        # the old primary comes back: it learns it, is fenced, and never
        # claims again
        self.controllers[0] = self.controller(0)
        self.run_for(5, 0)
        self.assertFalse(self.carried(0))
        held = vipnode.current(self.all[0], VIP)
        self.assertTrue(held.fenced)
        self.assertEqual(held.holder, KEYS[1])

    def test_a_lease_in_its_last_second_is_not_gone(self):
        """keel#126: etcd gives a lease's time to live in whole seconds,
        rounded down, so a lease with less than a second left says 0,
        and the holder's renewal in that second keeps it. The replica
        that claimed on 0 carried the VIP beside a holder that renewed
        in time; it claims only once etcd says -1"""
        self.promote(0)
        self.run_for(5)
        lease = self.lease()
        # A cut off: it renews nothing; B and C go on
        while self.kv.leases[lease] - self.monotonic() > 1.5:
            self.sleep(1.0)
            self.turn(1, 2)
        self.sleep(self.kv.leases[lease] - self.monotonic() - 0.5)
        self.assertEqual(self.kv.time_to_live(lease), 0)
        self.turn(1, 2)
        self.assertFalse(self.carried(1))
        # A back, its renewal in the lease's last second
        self.sleep(0.2)
        self.controllers[0].holding()
        self.assertTrue(self.carried(0))
        self.assertGreater(self.kv.time_to_live(lease), 0)
        self.run_for(30)
        self.assertEqual(self.holds(), [0])
        self.assertEqual(self.both, [])
        self.assertNotIn("claimed at epoch", self.text(1))

    def test_the_replica_claims_once_etcd_says_minus_one(self):
        """The lease that ends in its last second: 0, then -1; the
        replica claims at -1, within a second of the expiry"""
        self.promote(0)
        self.run_for(5)
        lease = self.lease()
        self.controllers[0].stop.set()
        self.nets[0].addresses.clear()
        expiry = self.kv.leases[lease]
        while not self.carried(1):
            self.sleep(0.25)
            self.turn(1, 2)
            self.assertLess(self.monotonic(), expiry + 5)
        self.assertGreaterEqual(self.monotonic(), expiry)
        self.assertLess(self.monotonic(), expiry + 1.5)

    def test_a_rebooted_old_holder_never_carries_the_replica_s_vip(self):
        self.promote(0)
        self.run_for(5)
        lease = self.lease()
        self.nets[0].addresses.clear()
        self.controllers[0].stop.set()
        for _ in range(40):
            self.sleep(1.0)
            self.turn(1, 2)
        self.assertTrue(self.carried(1))
        self.assertEqual(vipnode.current(self.all[0], VIP).lease, lease)
        self.controllers[0] = self.controller(0)
        self.run_for(5, 0)
        self.assertFalse(self.carried(0))
        self.assertTrue(vipnode.current(self.all[0], VIP).fenced)

    def test_an_etcd_claim_not_verified_is_refused(self):
        made = vipnode.signed_claim(self.all[0], VIP, 1)
        self.kv.put(EPOCH, made.raw.replace(b'"epoch": 1', b'"epoch": 9'))
        self.turn(2)
        self.assertIn("refused", self.text(2))
        self.assertIsNone(self.routed(2))

    def test_etcd_away_and_the_claim_failing_are_survived(self):
        self.promote(0)
        self.run_for(3)
        self.kv.refuse = "all"
        self.turn()
        self.kv.refuse = None
        self.controllers[0].stop.set()
        self.kv.expire(self.lease())
        self.kv.refuse = "grant"
        self.run_for(vipetcd.GRACE + 2, 1)
        self.assertIn("the claim failed", self.text(1))
        self.kv.refuse = "time_to_live"
        self.turn(1)
        self.kv.refuse = None
        with mock.patch.object(vipetcd, "claim", return_value=None):
            self.turn(1)
        self.assertFalse(self.carried(1))

    def test_a_peer_that_does_not_take_the_announcement_is_said(self):
        def refuse(at, iface, raw):
            raise OSError("down")
        self.controllers[1].exchange = refuse
        self.controllers[1].announce(vipetcd.Ops(self.all[1]).facts(),
                                     vipnode.signed_claim(self.all[1], VIP,
                                                          1))
        self.assertIn("did not take the claim", self.text(1))

    def test_a_dead_peer_does_not_delay_the_others(self):
        """keel#235: the claim went to one peer after the other, and the
        dead old holder came first, so every other node learnt the new
        route only after that peer's timeout"""
        dead, live = address(0), address(2)
        released = threading.Event()
        reached = threading.Event()

        def exchange(at, iface, raw):
            if at == dead:
                released.wait(10)
                raise OSError("timed out")
            reached.set()
            return b""
        self.controllers[1].exchange = exchange
        facts = replace(vipetcd.Ops(self.all[1]).facts(), peers=(dead, live))
        made = vipnode.signed_claim(self.all[1], VIP, 1)
        told = threading.Thread(target=self.controllers[1].announce,
                                args=(facts, made))
        told.start()
        try:
            self.assertTrue(reached.wait(2))
        finally:
            released.set()
            told.join(5)
        self.assertFalse(told.is_alive())
        self.assertIn(f"{dead} did not take the claim", self.text(1))

    def test_run_until_stopped(self):
        stop = self.controllers[2].stop
        with mock.patch.object(vipetcd.Controller, "following",
                               side_effect=lambda: stop.set()), \
                mock.patch.object(vipetcd.Controller, "holding",
                                  side_effect=VipError("x")):
            self.controllers[2].run()
        with mock.patch.object(vipetcd.Controller, "following",
                               side_effect=VipError("y")):
            stop.clear()
            threading.Timer(0.3, stop.set).start()
            self.controllers[2].run()
        self.assertIn("vip: y", self.text(2))

    def test_stopped_drops_what_it_carries(self):
        self.promote(0)
        self.assertEqual(vipetcd.stopped(self.all[0]), ([VIP], []))
        self.assertFalse(self.carried(0))
        self.assertFalse(vipnode.current(self.all[0], VIP).fenced)
        self.nets[0].addresses.append(f"{VIP}/128")
        self.nets[0].fail[("ip", "-6", "addr", "del")] = "ip: busy"
        self.assertEqual(vipetcd.stopped(self.all[0]), ([VIP], []))
        self.assertIn("ip: busy", self.text(0))

    def test_the_check_leaves_carrying_to_the_controller(self):
        self.promote(0)
        self.nets[0].addresses.clear()
        vippromote.check(self.all[0], lambda line: None)
        self.assertFalse(self.carried(0))
        self.assertTrue(vippromote.with_etcd(self.all[0]))
        with open(self.all[0].node.path, "w") as fob:
            fob.write("version: [")
        self.assertFalse(vippromote.with_etcd(self.all[0]))

    def test_carry_held_rechecks_the_lease_s_freshness(self):
        self.promote(0)
        self.nets[0].addresses.clear()
        self.assertFalse(vipnode.carry_held(self.all[0], VIP))
        self.assertFalse(vipnode.carry_held(self.all[0], VIP,
                                            vipetcd.RELEASE_AFTER))
        self.assertTrue(vipnode.carry_held(self.all[0], VIP, 1.0))

    def test_a_node_that_released_is_not_fenced_by_its_old_lease(self):
        self.promote(0)
        held = vipnode.current(self.all[0], VIP)
        vipnode.release(self.all[0], VIP, self.kv.revoke)
        self.controllers[0].renew(vipetcd.Ops(self.all[0]).facts(), held,
                                  self.monotonic())
        self.turn(0)
        after = vipnode.current(self.all[0], VIP)
        self.assertFalse(after.fenced)
        self.assertTrue(after.released)
        # it released it: it claims nothing again
        self.assertNotIn(VIP, self.controllers[0].reclaim)
        self.assertEqual(vipetcd.seen(self.kv, MESH_HEX)[VIP].epoch.epoch, 1)
        # a lease gone long after its last renewal (cut off) still fences
        self.promote(1)
        held = vipnode.current(self.all[1], VIP)
        self.controllers[1].renewed[VIP] = self.monotonic() - 60
        self.kv.revoke(held.lease)
        self.controllers[1].renew(vipetcd.Ops(self.all[1]).facts(), held,
                                  self.monotonic())
        self.assertTrue(vipnode.current(self.all[1], VIP).fenced)


class TestAMemberOutsideThePair(WithEtcd):
    """C, a trusted member with a client certificate, is no member of the
    pair; etcd lets it write any key and revoke any lease"""

    def setUp(self):
        super().setUp()
        self.promote(0)
        self.run_for(5)
        self.assertEqual(self.holds(), [0])

    def steady(self, seconds: float = 40) -> None:
        """A keeps the VIP, alone, and B never fails over"""
        self.run_for(seconds)
        self.assertEqual(self.holds(), [0])
        self.assertEqual(vipnode.current(self.all[1], VIP).epoch, 1)
        self.assertFalse(vipnode.current(self.all[0], VIP).fenced)
        self.assertEqual(self.both, [])

    def test_an_old_valid_claim_put_under_the_holder_key(self):
        old = vipnode.signed_claim(self.all[1], VIP, 1)
        self.kv.put(HOLDER, old.raw)
        self.steady()

    def test_the_current_claim_put_without_its_lease(self):
        current = vipetcd.seen(self.kv, MESH_HEX)[VIP].epoch
        self.kv.put(HOLDER, current.raw)
        self.steady()

    def test_the_holder_key_deleted(self):
        self.kv.delete(HOLDER)
        self.steady()

    def test_an_old_claim_put_under_the_counter(self):
        self.promote(1)
        self.run_for(5)
        older = vipetcd.seen(self.kv, MESH_HEX)[VIP]
        self.kv.put(EPOCH, vipnode.signed_claim(self.all[0], VIP, 1).raw)
        self.run_for(30)
        self.assertEqual(self.holds(), [1])
        self.assertEqual(self.both, [])
        self.assertIsNotNone(older)

    def recovered(self, revoked_at: float) -> float:
        """The seconds until a node carries the VIP again after a revoke;
        the holder drops it at its next renewal first"""
        dropped = None
        for _ in range(int(vipetcd.TTL) + 10):
            self.sleep(1.0)
            self.turn()
            if dropped is None and not self.holds():
                dropped = self.monotonic()
            if dropped is not None and self.holds():
                return self.monotonic() - revoked_at
        self.fail(f"nobody carries the VIP: {self.text(0)}\n{self.text(1)}")

    def test_a_release_with_no_claim_after_it_moves_the_vip_by_itself(self):
        """The planned promote that failed after the release: the old
        holder released and revoked its lease, and the other member's
        command claimed nothing. The other member's controller claims
        once GRACE has passed; the node that released does not"""
        vipnode.release(self.all[0], VIP, self.kv.revoke)
        self.assertTrue(vipnode.current(self.all[0], VIP).released)
        self.run_for(vipetcd.GRACE + 2, 0, 1)
        self.assertEqual(self.holds(), [1])
        self.assertEqual(vipnode.current(self.all[1], VIP).epoch, 2)

    def test_the_holder_s_lease_revoked(self):
        """the holder learns it at its next renewal, drops the VIP, and,
        having lost nothing, claims again at the next epoch; nobody stays
        fenced and nobody carries it twice"""
        revoked_at = self.monotonic()
        self.kv.revoke(self.lease())
        took = self.recovered(revoked_at)
        self.assertLess(took, vipetcd.TTL)
        self.assertEqual(self.holds(), [0])
        self.assertEqual(vipnode.current(self.all[0], VIP).epoch, 2)
        self.assertFalse(vipnode.current(self.all[0], VIP).fenced)
        self.assertIn("claiming again", self.text(0))
        self.assertEqual(self.both, [])

    def test_two_revokes_in_a_row(self):
        for expected in (2, 3):
            revoked_at = self.monotonic()
            self.kv.revoke(self.lease())
            took = self.recovered(revoked_at)
            self.assertLess(took, vipetcd.TTL)
            self.assertEqual(len(self.holds()), 1)
            self.assertEqual(vipetcd.seen(self.kv, MESH_HEX)[VIP].epoch.epoch,
                             expected)
            self.run_for(3)
        self.assertFalse(any(vipnode.current(one, VIP).fenced
                             for one in self.all[:2]))
        self.assertEqual(self.both, [])

    def test_a_revoke_the_other_node_s_claim_beats(self):
        """B claims first (A slow to retry): the counter's transaction
        lets only one claim through, and A takes B's"""
        self.kv.revoke(self.lease())
        self.sleep(vipetcd.RENEW)
        self.controllers[0].holding()
        self.assertFalse(self.carried(0))
        self.assertIn(VIP, self.controllers[0].reclaim)
        # B's claim lands first
        made = vipetcd.claim(
            self.kv, MESH_HEX, VIP, vipetcd.seen(self.kv, MESH_HEX)[VIP], 1,
            lambda vip, epoch, lease: vipnode.signed_claim(
                self.all[1], vip, epoch, lease), self.monotonic)
        vipnode.hold(self.all[1], made[0], False, made[1])
        self.turn(0)
        self.assertNotIn(VIP, self.controllers[0].reclaim)
        self.assertFalse(self.carried(0))
        self.assertEqual(vipnode.current(self.all[0], VIP).holder, KEYS[1])
        self.assertEqual(self.both, [])

    def test_a_reclaim_whose_state_moved_on(self):
        self.controllers[0].reclaim.add(VIP)
        vipnode.release(self.all[0], VIP, lambda lease: None)
        self.turn(0)
        self.assertNotIn(VIP, self.controllers[0].reclaim)

    def test_the_holder_s_lease_revoked_while_it_is_cut_off(self):
        """the worst case for the grace: A cannot renew and does not learn
        of the revoke; it drops at RELEASE_AFTER, before B claims"""
        self.kv.refuse = None
        revoked_at = self.monotonic()
        original = self.kv.keepalive
        self.kv.keepalive = lambda lease: (_ for _ in ()).throw(
            vipetcd.EtcdError("cut off"))
        self.kv.revoke(self.lease())
        for _ in range(int(vipetcd.GRACE) + 10):
            self.sleep(1.0)
            self.turn()
            if self.carried(1):
                break
        self.kv.keepalive = original
        self.assertTrue(self.carried(1))
        self.assertFalse(self.carried(0))
        self.assertEqual(self.both, [])
        self.assertGreaterEqual(self.monotonic() - revoked_at,
                                vipetcd.GRACE)


class TestTheFollowPath(WithEtcd):
    """keel#164: keel-database-follow.path (PathChanged=/var/lib/keel/
    vip) started keel database follow every 1 to 2 s with etcd, until
    the start limit: the controller took the state's lock at each turn,
    and the lock was opened for writing in the watched directory, so
    its close was an event. A steady pair makes no event there"""

    def test_a_steady_pair_makes_no_event_for_the_path(self):
        from pathwatch import PathChanged
        self.promote(0)
        self.run_for(5)
        self.assertEqual(self.holds(), [0])
        watches = [PathChanged(os.path.join(one.root, vipstate.DIR))
                   for one in self.all[:2]]
        try:
            self.run_for(10)
            events = [watch.events() for watch in watches]
        finally:
            for watch in watches:
                watch.close()
        self.assertEqual(self.holds(), [0])
        self.assertEqual(events, [[], []])

    def test_a_move_still_makes_an_event(self):
        from pathwatch import PathChanged
        self.promote(0)
        self.run_for(5)
        watch = PathChanged(os.path.join(self.all[1].root, vipstate.DIR))
        try:
            self.promote(1)
            self.run_for(3)
            events = watch.events()
        finally:
            watch.close()
        self.assertTrue(events)


class TestTheClaimMessage(unittest.TestCase):
    """keel#237: the VIP controls a MariaDB pair as well as a PostgreSQL
    pair, so the claim message names no engine"""

    def test_the_expired_text_names_no_engine(self):
        for engine in ("PostgreSQL", "MariaDB", "0054"):
            self.assertNotIn(engine, vipetcd.EXPIRED_SAID)

    def test_the_expired_text_says_the_old_primary_is_gone(self):
        self.assertIn("the old primary is gone", vipetcd.EXPIRED_SAID)


class TestTheOldPrimaryGone(WithEtcd):
    """keel#165, the 0054 amendment of 2026-10-15: a claim of the
    controller because the lease of the newest claim expired states that
    the old primary is gone, the way keel database promote
    --old-primary-gone does; a revoked lease, or one this controller
    never saw alive, states nothing"""

    def gone_mark(self, index: int) -> str | None:
        try:
            with open(os.path.join(self.all[index].root,
                                   vipstate.GONE_NOTE)) as fob:
                return fob.read()
        except FileNotFoundError:
            return None

    def test_an_expired_lease_states_the_old_primary_gone(self):
        self.promote(0)
        self.run_for(10)
        self.controllers[0].stop.set()
        self.nets[0].addresses.clear()
        for _ in range(60):
            self.sleep(1.0)
            self.turn(1, 2)
            if self.carried(1):
                break
        self.assertTrue(self.carried(1))
        said = self.gone_mark(1)
        self.assertIsNotNone(said)
        self.assertEqual(vipstate.gone_epoch(said), 2)
        self.assertEqual(vipnode.current(self.all[1], VIP).epoch, 2)
        self.assertIn("expired", self.text(1))
        self.assertIsNone(self.gone_mark(2))

    def test_a_lease_never_seen_alive_states_nothing(self):
        """B's controller started after A died: the lease is gone when B
        first asks, expired or revoked, B cannot tell"""
        self.promote(0)
        self.run_for(10)
        self.controllers[0].stop.set()
        self.nets[0].addresses.clear()
        self.sleep(vipetcd.TTL + 1)
        self.controllers[1] = self.controller(1)
        for _ in range(int(vipetcd.GRACE) + 10):
            self.sleep(1.0)
            self.turn(1, 2)
            if self.carried(1):
                break
        self.assertTrue(self.carried(1))
        self.assertIsNone(self.gone_mark(1))

    def test_a_revoked_lease_states_nothing(self):
        self.promote(0)
        self.run_for(5)
        self.kv.keepalive = lambda lease: (_ for _ in ()).throw(
            vipetcd.EtcdError("cut off"))
        self.kv.revoke(self.lease())
        for _ in range(int(vipetcd.GRACE) + 10):
            self.sleep(1.0)
            self.turn()
            if self.carried(1):
                break
        self.assertTrue(self.carried(1))
        self.assertIsNone(self.gone_mark(1))

    def test_the_holder_that_claims_again_states_nothing(self):
        self.promote(0)
        self.run_for(5)
        self.kv.revoke(self.lease())
        for _ in range(int(vipetcd.TTL)):
            self.sleep(1.0)
            self.turn()
        self.assertEqual(self.holds(), [0])
        self.assertEqual(vipnode.current(self.all[0], VIP).epoch, 2)
        self.assertIsNone(self.gone_mark(0))

    def test_the_statement_lives_in_the_vip_s_state_directory(self):
        """keel#178: keel-vip.service writes only under /var/lib/keel/vip
        and /etc/wireguard (ProtectSystem=strict); a statement elsewhere
        failed with a read-only file system"""
        self.assertTrue(vipstate.GONE_NOTE.startswith(vipstate.DIR + "/"))
        self.assertFalse(vipstate.GONE_NOTE.endswith(vipstate.SUFFIX))

    def test_a_statement_that_cannot_be_written_never_stops_the_claim(self):
        """keel#178: the write failed, Ops.hold raised before it recorded
        the claim, and no node carried the VIP"""
        self.promote(0)
        self.run_for(10)
        self.controllers[0].stop.set()
        self.nets[0].addresses.clear()
        with mock.patch.object(vipstate, "state_gone",
                               side_effect=OSError(30, "Read-only file"
                                                   " system")):
            for _ in range(60):
                self.sleep(1.0)
                self.turn(1, 2)
                if self.carried(1):
                    break
        self.assertTrue(self.carried(1), self.text(1))
        held = vipnode.current(self.all[1], VIP)
        self.assertEqual(held.epoch, 2)
        self.assertIsNotNone(held.lease)
        self.assertIn("Read-only file system", self.text(1))

    def test_its_own_claim_taken_from_the_counter_keeps_its_lease(self):
        """keel#178: a claim this node made, that etcd holds but its
        state missed, is taken with its lease, so it is renewed and
        carried"""
        self.promote(0)
        self.run_for(5)
        made = vipetcd.claim(
            self.kv, MESH_HEX, VIP, vipetcd.seen(self.kv, MESH_HEX)[VIP], 1,
            lambda vip, epoch, lease: vipnode.signed_claim(
                self.all[1], vip, epoch, lease), self.monotonic)
        self.assertIsNotNone(made)
        self.run_for(5, 1, 2)
        held = vipnode.current(self.all[1], VIP)
        self.assertEqual(held.epoch, 2)
        self.assertEqual(held.lease, made[1])
        self.assertTrue(self.carried(1), self.text(1))

    def test_the_root_half_over_the_bridge_carries_the_statement(self):
        from keel.mesh import vipbridge
        self.promote(0)
        self.run_for(5)
        made = vipetcd.claim(
            self.kv, MESH_HEX, VIP, vipetcd.seen(self.kv, MESH_HEX)[VIP], 1,
            lambda vip, epoch, lease: vipnode.signed_claim(
                self.all[1], vip, epoch, lease), self.monotonic)
        import base64
        import json
        answer = vipbridge.answered(vipetcd.Ops(self.all[1]), json.dumps({
            "op": "hold", "raw": base64.b64encode(made[0].raw).decode(),
            "lease": made[1], "expired": 1}).encode())
        self.assertNotIn("error", answer)
        self.assertEqual(vipstate.gone_epoch(self.gone_mark(1)), 2)


class TestTheOldHolderTakesItBack(WithEtcd):
    """keel#360: the holder's mesh was cut while the other member was
    still reseeding after an earlier cut, so that member was fenced and
    had no full copy. After the cut both were fenced, and the pair had no
    writable server until keel database promote --old-primary-gone by
    hand. The old holder now takes its VIP back by itself once it has the
    majority again, when the counter still holds its own claim (no node
    claimed after it, so it holds every write) and the other member did
    not claim within the wait"""

    def setUp(self):
        super().setUp()
        self.cut: set[int] = set()
        self.controllers = [self.cuttable(i) for i in range(3)]

    def cuttable(self, index: int) -> vipetcd.Controller:
        """A controller whose node reaches no member of etcd while it is
        in `cut`"""
        def client():
            if index in self.cut:
                raise vipetcd.EtcdError("context deadline exceeded")
            return self.kv
        return vipetcd.Controller(
            vipetcd.Ops(self.all[index]), client,
            threading.Event(), self.said[index].append, self.monotonic,
            lambda at, iface, raw: self.announced.append((at, raw)))

    def fence(self, index: int) -> None:
        held = vipnode.current(self.all[index], VIP)
        vipstate.write(self.all[index].root, vipstate.fenced(held))

    def taken(self, index: int) -> str | None:
        try:
            with open(os.path.join(self.all[index].root,
                                   vipstate.TAKEN_NOTE)) as fob:
                return fob.read()
        except FileNotFoundError:
            return None

    def the_360_order(self, cut: float = 70) -> None:
        """A holds the VIP; B is fenced, still reseeding after an earlier
        cut; then A's mesh is cut for `cut` seconds"""
        self.promote(0)
        self.run_for(5)
        self.fence(1)
        self.cut.add(0)
        self.run_for(cut)
        self.assertFalse(self.carried(0))
        self.assertFalse(self.carried(1))
        self.cut.clear()

    def until_carried(self, index: int, seconds: float) -> float | None:
        began = self.monotonic()
        for _ in range(int(seconds)):
            self.sleep(1.0)
            self.turn()
            if self.carried(index):
                return self.monotonic() - began
        return None

    def test_the_old_holder_takes_its_vip_back_after_the_cut(self):
        self.the_360_order()
        after = self.until_carried(0, 60)
        self.assertIsNotNone(after, self.text(0))
        # never before a replica that can claim had its turn
        self.assertGreaterEqual(after, vipetcd.TAKE_BACK)
        held = vipnode.current(self.all[0], VIP)
        self.assertFalse(held.fenced)
        self.assertEqual(held.epoch, 2)
        self.assertTrue(held.holds(KEYS[0]))
        self.assertIn("taken back", self.text(0))
        # the other member follows the new claim, still fenced: it has no
        # full copy, and only its follow clears that
        self.run_for(5)
        self.assertEqual(self.holds(), [0])
        self.assertEqual(self.both, [])
        other = vipnode.current(self.all[1], VIP)
        self.assertEqual(other.epoch, 2)
        self.assertTrue(other.fenced)
        self.assertEqual(self.routed(2), KEYS[0])
        # the statement for the database, for this claim alone
        self.assertEqual(vipstate.gone_epoch(self.taken(0)), 2)
        self.assertIsNone(self.taken(1))

    def test_a_claim_of_the_other_member_stops_it_for_good(self):
        """the other member, a copy that is caught up, claimed while the
        old holder was cut off: the old holder stays fenced (0049)"""
        self.promote(0)
        self.run_for(5)
        self.cut.add(0)
        self.run_for(40)
        self.assertTrue(self.carried(1))
        self.cut.clear()
        self.run_for(90)
        self.assertEqual(self.holds(), [1])
        self.assertTrue(vipnode.current(self.all[0], VIP).fenced)
        self.assertIsNone(self.taken(0))
        self.assertNotIn("taken back", self.text(0))

    def test_a_replica_that_can_claim_has_the_first_turn(self):
        """the other member is a full copy, but its controller starts
        only when the old holder comes back, so it waits GRACE: it still
        claims first, and the old holder stays fenced"""
        self.promote(0)
        self.run_for(5)
        self.cut.add(0)
        self.controllers[1].stop.set()
        for _ in range(70):
            self.sleep(1.0)
            self.turn(0, 2)
        self.cut.clear()
        self.controllers[1] = self.cuttable(1)
        self.run_for(90)
        self.assertEqual(self.holds(), [1])
        self.assertTrue(vipnode.current(self.all[0], VIP).fenced)
        self.assertEqual(self.both, [])

    def test_reads_that_fail_now_and_then_do_not_start_the_wait_again(self):
        """at 250 ms with loss, a call to etcd fails now and then: a read
        that fails proves nothing, so it does not start the wait again,
        and the old holder still takes the VIP back"""
        self.the_360_order()
        began = self.monotonic()
        for turn in range(120):
            if turn % 10 == 9:
                self.cut.add(0)
            self.sleep(1.0)
            self.turn()
            self.cut.discard(0)
            if self.carried(0):
                break
        self.assertTrue(self.carried(0), self.text(0))
        self.assertLess(self.monotonic() - began, vipetcd.TAKE_BACK + 10)
        self.assertEqual(self.both, [])

    def test_a_read_that_shows_the_lease_alive_starts_the_wait_again(self):
        """what a read shows decides: a lease alive again (renewed by its
        ID by somebody) ends the wait, which starts again once it is gone"""
        self.the_360_order()
        self.run_for(3)
        lease = vipnode.current(self.all[0], VIP).claim.lease
        self.run_for(vipetcd.TAKE_BACK - 8)
        self.kv.leases[lease] = self.monotonic() + 3
        self.run_for(2)
        self.assertFalse(self.carried(0))
        self.run_for(vipetcd.TAKE_BACK - 3)
        self.assertFalse(self.carried(0))
        self.assertIsNotNone(self.until_carried(0, 10))

    def test_a_counter_that_is_not_its_claim_gives_nothing(self):
        """no counter, or one that is not this node's claim byte for
        byte: nothing proves that no node claimed after it"""
        self.the_360_order()
        self.kv.delete(EPOCH)
        self.run_for(90)
        self.assertEqual(self.holds(), [])
        self.assertTrue(vipnode.current(self.all[0], VIP).fenced)

    def test_a_lease_still_alive_gives_nothing(self):
        """fenced while etcd still holds its lease (renewed by its ID by
        somebody else): the claim is not over"""
        self.promote(0)
        self.run_for(5)
        lease = self.lease()
        self.fence(1)
        vipnode.drop_fenced(self.all[0], VIP, "a test", lease)
        for _ in range(60):
            self.sleep(1.0)
            self.kv.leases[lease] = self.monotonic() + vipetcd.TTL
            self.turn()
        self.assertEqual(self.holds(), [])
        self.assertTrue(vipnode.current(self.all[0], VIP).fenced)

    def test_a_node_that_released_gives_nothing(self):
        """released when the other member asked: that member's claim is
        on its way, and this is no fence of a cut"""
        self.promote(0)
        self.run_for(5)
        held = vipnode.current(self.all[0], VIP)
        vipstate.write(self.all[0].root,
                       replace(vipstate.released(held), fenced=True))
        self.nets[0].addresses.clear()
        self.fence(1)
        self.kv.revoke(self.lease())
        self.run_for(90)
        self.assertEqual(self.holds(), [])

    def test_two_takes_at_once_give_one_holder(self):
        """the claim is the counter's transaction on the revision read:
        a second try on the same revision fails"""
        self.the_360_order()
        now = vipetcd.seen(self.kv, MESH_HEX)[VIP]
        sign = vipetcd.Ops(self.all[0]).sign
        first = vipetcd.claim(self.kv, MESH_HEX, VIP, now, 1, sign,
                              self.monotonic)
        self.assertIsNotNone(first)
        self.assertIsNone(vipetcd.claim(
            self.kv, MESH_HEX, VIP, now, 1,
            lambda vip, epoch, lease: vipnode.signed_claim(
                self.all[1], vip, epoch, lease), self.monotonic))

    def test_the_root_half_writes_the_statement_only_after_its_fence(self):
        """the root half checks the controller's word: the claim before
        was its own, and it was fenced on it"""
        self.promote(0)
        self.run_for(5)
        made = vipetcd.claim(
            self.kv, MESH_HEX, VIP, vipetcd.seen(self.kv, MESH_HEX)[VIP], 1,
            lambda vip, epoch, lease: vipnode.signed_claim(
                self.all[1], vip, epoch, lease), self.monotonic)
        # node 1 held node 0's claim: not its own, so no statement
        vipetcd.Ops(self.all[1]).hold(made[0].raw, made[1],
                                      taken_back=True)
        self.assertIsNone(self.taken(1))
        self.assertEqual(vipnode.current(self.all[1], VIP).epoch, 2)

    def test_the_root_half_over_the_bridge_carries_the_word(self):
        import base64
        import json

        from keel.mesh import vipbridge
        self.the_360_order()
        self.run_for(3)
        self.assertTrue(vipnode.current(self.all[0], VIP).fenced)
        made = vipetcd.claim(
            self.kv, MESH_HEX, VIP, vipetcd.seen(self.kv, MESH_HEX)[VIP], 1,
            vipetcd.Ops(self.all[0]).sign, self.monotonic)
        answer = vipbridge.answered(vipetcd.Ops(self.all[0]), json.dumps({
            "op": "hold", "raw": base64.b64encode(made[0].raw).decode(),
            "lease": made[1], "taken_back": 1}).encode())
        self.assertNotIn("error", answer)
        self.assertEqual(vipstate.gone_epoch(self.taken(0)), 2)
        self.assertFalse(vipnode.current(self.all[0], VIP).fenced)


class TestStatusWithEtcd(WithEtcd):
    def test_a_holder_restarted_with_its_controller_gone_status(self):
        self.promote(0)
        lines = "\n".join(vippromote.lines(self.all[0], True))
        self.assertIn("etcd lease", lines)


if __name__ == "__main__":
    unittest.main()


class TestAHolderThatCommitsAlone(WithEtcd):
    """keel#366: a PostgreSQL holder that commits alone acknowledges
    writes the other member may lack. Cut off, its lease ends, and if
    the other member claims then, the old holder's rejoin discards those
    writes. Its statement in etcd (keel.mesh.vipalone) stops that claim;
    the old holder takes the VIP back when it returns (keel#360)"""

    def setUp(self):
        super().setUp()
        self.cut: set[int] = set()
        self.controllers = [self.cuttable(i) for i in range(3)]

    def cuttable(self, index: int) -> vipetcd.Controller:
        def client():
            if index in self.cut:
                raise vipetcd.EtcdError("context deadline exceeded")
            return self.kv
        return vipetcd.Controller(
            vipetcd.Ops(self.all[index]), client,
            threading.Event(), self.said[index].append, self.monotonic,
            lambda at, iface, raw: self.announced.append((at, raw)))

    def counter(self) -> bytes:
        return vipetcd.seen(self.kv, MESH_HEX)[VIP].epoch.raw

    def state(self, raw: bytes | None = None) -> str:
        return vipalone.state(self.kv, MESH_HEX, VIP, raw or self.counter())

    def the_366_order(self, stated: bool = True, cut: float = 70) -> None:
        """A holds the VIP and commits alone; B streams, unfenced (it
        can claim); then A's mesh is cut for `cut` seconds"""
        self.promote(0)
        self.run_for(5)
        if stated:
            self.assertEqual(self.state(), "")
        self.cut.add(0)
        self.run_for(cut)
        self.cut.clear()

    def test_the_statement_stops_the_claim_and_the_holder_takes_it_back(self):
        self.the_366_order()
        self.assertFalse(self.carried(1), self.text(1))
        self.assertEqual(vipnode.current(self.all[1], VIP).epoch, 1)
        self.assertIn("stated that it commits alone", self.text(1))
        # said once for the lease, not at each turn
        self.assertEqual(self.text(1).count("stated that it commits"), 1)
        for _ in range(60):
            self.sleep(1.0)
            self.turn()
            if self.carried(0):
                break
        self.assertTrue(self.carried(0), self.text(0))
        self.assertIn("taken back", self.text(0))
        self.assertEqual(self.both, [])

    def test_a_second_cut_after_the_take_back_is_still_stopped(self):
        """the take-back moves the counter to a new claim; the statement
        named the old one. Before the holder's follow writes it again (16 s
        and 26 s in the real test), a second cut let the other member,
        which is behind, claim. The take-back writes the statement of
        the new claim in its own transaction"""
        self.the_366_order()
        for _ in range(60):
            self.sleep(1.0)
            self.turn()
            if self.carried(0):
                break
        self.assertTrue(self.carried(0), self.text(0))
        statement, _ = vipalone.stated(self.kv, MESH_HEX, VIP)
        self.assertEqual(statement, self.counter())
        # no follow writes it: A is cut again at once
        self.cut.add(0)
        self.run_for(70)
        self.assertFalse(self.carried(1), self.text(1))
        self.assertEqual(self.both, [])

    def test_a_claim_after_a_revoked_lease_states_the_new_claim(self):
        self.promote(0)
        self.run_for(5)
        self.state()
        self.kv.revoke(self.lease())
        self.run_for(10)
        self.assertTrue(self.carried(0), self.text(0))
        statement, _ = vipalone.stated(self.kv, MESH_HEX, VIP)
        self.assertEqual(statement, self.counter())

    def test_a_statement_that_cannot_be_read_holds_the_claim_again(self):
        self.promote(0)
        self.run_for(5)
        self.kv.revoke(self.lease())
        with mock.patch.object(vipalone, "stated",
                               side_effect=vipetcd.EtcdError("timed out")):
            self.run_for(10, 0)
        self.assertFalse(self.carried(0))
        self.run_for(10)
        self.assertTrue(self.carried(0), self.text(0))

    def test_with_no_statement_the_take_back_writes_none(self):
        self.promote(0)
        self.run_for(5)
        self.kv.revoke(self.lease())
        self.run_for(10)
        self.assertEqual(vipalone.stated(self.kv, MESH_HEX, VIP), (None, 0))

    def test_without_the_statement_the_replica_claims(self):
        self.the_366_order(stated=False)
        self.assertTrue(self.carried(1))
        self.assertTrue(vipnode.current(self.all[0], VIP).fenced or
                        not self.carried(0))

    def test_a_statement_of_an_older_claim_stops_nothing(self):
        self.promote(0)
        self.run_for(5)
        self.kv.put(vipalone.key(MESH_HEX, VIP), b"an older claim")
        self.cut.add(0)
        self.run_for(70)
        self.assertTrue(self.carried(1))

    def test_a_statement_written_after_the_read_fails_the_claim(self):
        self.promote(0)
        self.run_for(5)
        self.cut.add(0)
        self.state()
        # B's read missed it: the claim's transaction compares the
        # statement's revision as read, so it fails
        with mock.patch.object(vipalone, "stated", return_value=(None, 0)):
            self.run_for(70, 1, 2)
        self.assertFalse(self.carried(1), self.text(1))

    def test_a_read_of_the_statement_that_fails_claims_nothing(self):
        self.promote(0)
        self.run_for(5)
        self.cut.add(0)
        with mock.patch.object(vipalone, "stated",
                               side_effect=vipetcd.EtcdError("timed out")):
            self.run_for(70, 1, 2)
        self.assertFalse(self.carried(1))

    def test_the_statement_needs_the_counter_to_hold_the_claim(self):
        self.assertEqual(self.state(b"x"), "etcd holds no claim of the VIP")
        self.promote(0)
        self.assertIn("another claim", self.state(b"x"))
        with mock.patch.object(self.kv, "swap", return_value=False):
            self.assertIn("moved", self.state())
        self.assertEqual(self.state(), "")
        statement, revision = vipalone.stated(self.kv, MESH_HEX, VIP)
        self.assertEqual(statement, self.counter())
        self.assertFalse(vipalone.clear(self.kv, MESH_HEX, VIP, revision + 9))
        self.assertTrue(vipalone.clear(self.kv, MESH_HEX, VIP, revision))
        self.assertEqual(vipalone.stated(self.kv, MESH_HEX, VIP), (None, 0))
        self.assertTrue(vipalone.clear(self.kv, MESH_HEX, VIP, 0))

    def test_a_cut_holder_cannot_state_it(self):
        self.promote(0)
        self.kv.refuse = "all"
        with self.assertRaises(vipetcd.EtcdError):
            self.state(b"x")

    def test_the_statement_is_not_a_claim_for_seen(self):
        self.promote(0)
        self.state()
        self.turn()
        self.assertNotIn("is not a claim", self.text(0) + self.text(1))


class TestTheOperatorIsTold(WithEtcd):
    """keel#368: a holder that commits alone and is then lost for good
    left the other member with no claim and no alert; the pair had no
    writable server until the operator looked. The controller now marks
    the stop, through its root half, in the VIP's state directory, so
    keel database follow (which can reach the monitor's channels) sends
    one alert with the command. A planned keel vip promote respects the
    statement too: it would discard what the holder acknowledged alone"""

    cuttable = TestAHolderThatCommitsAlone.cuttable

    def setUp(self):
        super().setUp()
        self.cut: set[int] = set()
        self.controllers = [self.cuttable(i) for i in range(3)]

    def stated_and_cut(self) -> str:
        self.promote(0)
        self.run_for(5)
        lease = self.lease()
        self.assertEqual(vipalone.state(
            self.kv, MESH_HEX, VIP,
            vipetcd.seen(self.kv, MESH_HEX)[VIP].epoch.raw), "")
        self.cut.add(0)
        self.run_for(70)
        return lease

    def test_the_stop_is_marked_once_for_the_follow(self):
        with mock.patch.object(vipstate, "mark_stopped",
                               wraps=vipstate.mark_stopped) as marked:
            lease = self.stated_and_cut()
        self.assertFalse(self.carried(1), self.text(1))
        self.assertEqual(vipstate.stopped_note(self.all[1].root, VIP),
                         (1, lease))
        self.assertEqual(marked.call_count, 1)
        self.assertIsNone(vipstate.stopped_note(self.all[0].root, VIP))

    def test_a_mark_that_cannot_be_written_is_said_and_stops_nothing(self):
        with mock.patch.object(vipstate, "mark_stopped",
                               side_effect=OSError(30, "Read-only")):
            self.stated_and_cut()
        self.assertIn("not marked", self.text(1))
        self.assertIn("stated that it commits alone", self.text(1))

    def test_the_root_half_marks_only_the_claim_it_holds(self):
        self.promote(0)
        self.run_for(5)
        ops = vipetcd.Ops(self.all[1])
        lease = self.lease()
        with self.assertRaises(VipError):
            ops.stopped(VIP, 7, lease)
        with self.assertRaises(VipError):
            ops.stopped(VIP, 1, "another lease")
        with self.assertRaises(VipError):
            vipetcd.Ops(self.all[0]).stopped(VIP, 1, lease)
        with self.assertRaises(VipError):
            ops.stopped(address(5), 1, lease)
        ops.stopped(VIP, 1, lease)
        self.assertEqual(vipstate.stopped_note(self.all[1].root, VIP),
                         (1, lease))
        # the same mark again changes nothing: no run of the follow
        self.assertFalse(vipstate.mark_stopped(self.all[1].root, VIP, 1,
                                               lease))

    def test_the_bridge_carries_the_mark(self):
        import json

        from keel.mesh import vipbridge
        self.promote(0)
        self.run_for(5)
        answer = vipbridge.answered(vipetcd.Ops(self.all[1]), json.dumps({
            "op": "stopped", "vip": VIP, "epoch": 1,
            "lease": self.lease()}).encode())
        self.assertEqual(answer, {"ok": None})
        self.assertEqual(vipstate.stopped_note(self.all[1].root, VIP)[0], 1)
        sent = []

        class Sock:
            pass
        remote = vipbridge.Remote(Sock(), threading.Event())
        with mock.patch.object(remote, "ask",
                               side_effect=lambda op, **body:
                               sent.append((op, body))):
            remote.stopped(VIP, 1, "l")
        self.assertEqual(sent, [("stopped", {"vip": VIP, "epoch": 1,
                                             "lease": "l"})])

    def test_an_older_root_half_does_not_break_the_turn(self):
        with mock.patch.object(vipetcd.Ops, "stopped",
                               side_effect=VipError(
                                   "unknown operation 'stopped'")):
            self.stated_and_cut()
        self.assertFalse(self.carried(1))
        self.assertIn("not marked", self.text(1))

    def test_a_planned_promote_respects_the_statement(self):
        self.promote(0)
        self.run_for(5)
        self.assertEqual(vipalone.state(
            self.kv, MESH_HEX, VIP,
            vipetcd.seen(self.kv, MESH_HEX)[VIP].epoch.raw), "")
        code, said = self.promote(1)
        self.assertEqual(code, exits.MESH_REFUSED, said)
        self.assertIn("commits alone", said)
        self.assertIn("--old-primary-gone", said)
        self.assertIn("Nothing was changed", said)
        self.run_for(3)
        self.assertEqual(self.holds(), [0])
        self.assertEqual(vipnode.current(self.all[0], VIP).epoch, 1)

    def test_a_statement_that_cannot_be_read_refuses_the_promote(self):
        self.promote(0)
        self.run_for(5)
        with mock.patch.object(vipalone, "stated",
                               side_effect=vipetcd.EtcdError("timed out")):
            code, said = self.promote(1)
        self.assertEqual(code, exits.MESH_REFUSED, said)
        self.assertIn("timed out", said)
        self.assertEqual(self.holds(), [0])

    def test_with_no_statement_a_planned_promote_moves(self):
        self.promote(0)
        self.run_for(5)
        code, said = self.promote(1)
        self.assertEqual(code, exits.OK, said)
        self.assertEqual(self.holds(), [1])

    def test_a_statement_written_after_the_read_fails_the_promote(self):
        self.promote(0)
        self.run_for(5)
        real = vipetcd.claim

        def late(client, mesh_id, vip, now, known, sign, clock,
                 extra=None, restate=None):
            # the holder states it between the promote's read and its
            # claim: the claim's transaction compares the read
            vipalone.state(self.kv, MESH_HEX, VIP, now.epoch.raw)
            return real(client, mesh_id, vip, now, known, sign, clock,
                        extra, restate)
        with mock.patch.object(vipetcd, "claim", side_effect=late):
            code, said = self.promote(1)
        self.assertNotEqual(code, exits.OK, said)
        self.assertNotIn(1, self.holds())

    def test_the_old_primary_gone_claims_over_the_statement(self):
        lease = self.stated_and_cut()
        self.assertTrue(lease)
        code, said = self.promote(1, gone=True)
        self.assertEqual(code, exits.OK, said)
        self.assertIn(1, self.holds())


class TestAReplicaBehindOnFiles(WithEtcd):
    """keel#383: on the end of the holder's lease, a replica whose files
    are behind (keel.system.filesync_lag) while the holder's syncthing is
    connected does not claim for FILE_DEFER s: the holder lost its lease,
    not its node, and takes its VIP back (keel#360). With the holder not
    connected, it claims as before"""

    def setUp(self):
        super().setUp()
        self.cut: set[int] = set()
        self.controllers = [self.cuttable(i) for i in range(3)]

    def cuttable(self, index: int) -> vipetcd.Controller:
        def client():
            if index in self.cut:
                raise vipetcd.EtcdError("context deadline exceeded")
            return self.kv
        return vipetcd.Controller(
            vipetcd.Ops(self.all[index]), client,
            threading.Event(), self.said[index].append, self.monotonic,
            lambda at, iface, raw: self.announced.append((at, raw)))

    def lagging(self, connected: bool):
        return mock.patch("keel.system.filesync_lag.lag", return_value={
            "behind": True, "connected": connected, "age": 1.0})

    def cut_holder(self, seconds: float) -> None:
        self.promote(0)
        self.run_for(5)
        self.cut.add(0)
        self.run_for(seconds)
        self.cut.clear()

    def test_behind_with_the_holder_connected_waits_and_it_takes_back(self):
        with self.lagging(True):
            self.cut_holder(45)
            self.assertFalse(self.carried(1), self.text(1))
            self.assertIn("files are behind", self.text(1))
            self.assertEqual(self.text(1).count("files are behind"), 1)
            for _ in range(60):
                self.sleep(1.0)
                self.turn()
                if self.carried(0):
                    break
        self.assertTrue(self.carried(0), self.text(0))
        self.assertFalse(self.carried(1))
        self.assertEqual(self.both, [])

    def test_behind_too_long_claims_after_the_wait(self):
        # the fake clock: a shorter wait, the same order
        with self.lagging(True), \
                mock.patch.object(vipetcd, "FILE_DEFER", 5.0):
            self.cut_holder(35)
        self.assertTrue(self.carried(1), self.text(1))
        self.assertIn("still behind", self.text(1))

    def test_behind_with_the_holder_unreachable_claims_at_once(self):
        with self.lagging(False):
            self.cut_holder(30)
        self.assertTrue(self.carried(1), self.text(1))
        self.assertNotIn("files are behind", self.text(1))

    def test_a_root_half_with_no_lag_claims_as_before(self):
        with mock.patch.object(vipetcd.Ops, "lag",
                               side_effect=AttributeError("old")):
            self.cut_holder(30)
        self.assertTrue(self.carried(1), self.text(1))

    def test_the_root_half_answers_only_for_its_own_vip(self):
        with self.assertRaises(vipetcd.VipError):
            vipetcd.Ops(self.all[1]).lag("fd00:6b65:1::ffff:999")
        with self.lagging(True):
            self.assertTrue(vipetcd.Ops(self.all[1]).lag(VIP)["behind"])
