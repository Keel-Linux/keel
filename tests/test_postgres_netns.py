# Copyright (c) 2026 KeelLinux maintainers
"""A PostgreSQL pair on the mesh under the design case of decision 0050

tests/postgres_netns.py, as root in a network namespace of its own
(tests/wgtools.py says how), on tests/vip_netns.py's three nodes: the
real wg-quick, etcd 3.5, keel's members' channel and VIP controller, and
a PostgreSQL 17 server per node, on links of 250 ms +-25 ms with 2 %
loss measured first. Case (a) of docs/replication.md, the PostgreSQL
wording: A applied as the primary, B as the replica, seeded over TLS
with pg_basebackup (the walreceiver streams with sslmode=verify-full,
the pair's slot on A); a write on the primary through its loopback is
read on B, the lag measured from the write's acknowledgement; the
pair's synchronous commit on, a commit paying one round trip; the
replica refusing writes while it is in recovery; `keel diff` clean on
both. Then cases (b) to (e): the replica cut off, a commit waiting and
alerted, acknowledged after the heal; the primary cut off and killed
while the application writes, the automatic failover once its lease
expired, no acknowledged row lost and the downtime; the old primary back, never acknowledging a
write, fenced, dumped, and rewound with pg_rewind against the new
primary, with no reseed (the amendment of 2026-10-18 to 0054). In CI a missing tool fails
instead of skipping; it runs in its own job, "postgres / trixie",
which sets KEEL_POSTGRES_NETNS.
"""

import glob
import json
import os
import subprocess
import sys
import unittest

import netns_budget
import wgtools
from test_etcd_netns import etcd_dir

from keel.mesh.vip import RELEASE_AFTER, TTL

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DRIVER = os.path.join(REPO, "tests", "postgres_netns.py")
# the nodes' scratch roots, on disk and not under /tmp: a systemd unit
# in a network namespace gets a /tmp of its own, where the servers'
# sockets would be out of the agents' reach
SCRATCH = "/var/tmp/keel-postgres-netns"


# the driver's bound: a run takes 8 to 15 minutes on CI. It stays well
# inside the job's own 50 minutes, apt and the image included, so that a
# run that hangs ends with what it said, not killed with the job
DRIVER_TIMEOUT = 1800

# (b): the longest gap allowed with no VIP on the primary while the
# replica is cut off (keel#316). The holder drops the address once its
# last renewal the majority confirmed is RELEASE_AFTER old, and carries
# it again at the next confirmed renewal (keel.mesh.vipetcd). etcd
# cannot expire the lease before TTL after it received that renewal, so
# a gap up to TTL - RELEASE_AFTER (5 s) is a renewal late within the
# lease, and a longer one is a primary with no confirmed renewal for
# more than TTL. A lost lease is caught by the other checks too: an
# expired lease fences A, which never claims again (no VIP at the end
# of the cut), and a claim by B is another holder. The gap is read from
# samples every vip_netns.SAMPLE s, so it can be up to about two sample
# steps longer than the real gap
B_VIP_GAP_MAX_S = TTL - RELEASE_AFTER


def _text(found) -> str:
    if isinstance(found, bytes):
        return found.decode(errors="replace")
    return found or ""

class TestAPostgresqlPairOnAPoorNetwork(unittest.TestCase):
    found: dict = {}

    def setUp(self):
        if os.environ.get("CI") and not os.environ.get("KEEL_POSTGRES_NETNS"):
            self.skipTest("runs in the postgres / trixie job")
        tools = wgtools.require(self)
        etcd = etcd_dir()
        if etcd is None:
            if os.environ.get("CI"):
                self.fail("etcd is not installed in CI")
            self.skipTest("etcd not found (set KEEL_ETCD_DIR)")
        if not glob.glob("/usr/lib/postgresql/*/bin/postgres"):
            if os.environ.get("CI"):
                self.fail("postgresql is not installed in CI")
            self.skipTest("postgresql-server not installed")
        if not os.path.exists("/sys/module/wireguard") and \
                not os.environ.get("CI"):
            self.skipTest("the wireguard kernel module is not loaded")
        if not self.found:
            self.found.update(self.run_driver(f"{tools}:{etcd}"))

    def run_driver(self, path: str) -> dict:
        prefix = wgtools.namespace_prefix()
        if prefix is None:
            if os.environ.get("CI"):
                self.fail("no way to run wg-quick as root in a namespace")
            self.skipTest("neither root, user namespaces nor sudo -n")
        os.makedirs(SCRATCH, exist_ok=True)
        os.chmod(SCRATCH, 0o1777)
        try:
            done = subprocess.run(
                prefix + ["env",
                          f"PATH={path}:/usr/sbin:"
                          f"{os.environ.get('PATH', '')}",
                          f"PYTHONPATH={REPO}:{REPO}/tests",
                          f"TMPDIR={SCRATCH}", sys.executable, DRIVER],
                capture_output=True, text=True, check=False,
                timeout=DRIVER_TIMEOUT)
        except subprocess.TimeoutExpired as e:
            # what the driver said so far: a run that hangs is reported,
            # not killed silently with the job (CI 2026-11-06, 50 min)
            self.fail(f"{DRIVER} did not end within {DRIVER_TIMEOUT} s:\n"
                      f"{_text(e.stdout)[-4000:]}\n{_text(e.stderr)[-8000:]}")
        for line in done.stdout.splitlines():
            if line.startswith("RESULT "):
                print(line, file=sys.stderr)
                return json.loads(line[len("RESULT "):])
        self.fail(f"no result from {DRIVER}:\n{done.stdout[-4000:]}\n"
                  f"{done.stderr[-4000:]}")

    def test_the_links_are_the_design_case(self):
        link = self.found["link"]
        self.assertEqual(self.found["netem_leg"], ["125ms", "12.5ms", "2%"])
        self.assertGreater(link["rtt_min_ms"], 220, link)
        self.assertLess(link["rtt_min_ms"], 280, link)
        self.assertLess(link["rtt_median_ms"], 300, link)
        self.assertGreater(link["loss"], 0.005, link)
        self.assertLess(link["loss"], 0.08, link)
        self.assertNotIn("setup_error", self.found, self.found)
        self.assertNotIn("error", self.found, self.found)

    def test_a_both_nodes_apply_and_the_replica_is_seeded_over_tls(self):
        found = self.found
        self.assertFalse(found["a_apply"]["failed"], found["a_apply"])
        self.assertFalse(found["b_apply"]["failed"], found["b_apply"])
        self.assertIsNotNone(found["b_connected_s"], found["b_status_a"])
        status = found["b_status_a"]
        self.assertEqual(status.get("in_recovery"), "t", status)
        self.assertEqual(status.get("status"), "streaming", status)
        # the walreceiver's connection of the seed's follow drop-in:
        # the primary's overlay address, the certificate verified both
        # ways, the pair's application name
        self.assertIn("host=fd00:6b65:f1b::1", status.get("conninfo") or "",
                      status)
        self.assertIn("sslmode=verify-full", status.get("conninfo") or "",
                      status)
        self.assertIn("application_name=keel", status.get("conninfo") or "",
                      status)
        # the pair's synchronous commit and slot, on the primary
        self.assertIn("FIRST 1 (keel)", found["a_sync"]["out"], found)
        slot = found["a_slot"]["out"]
        self.assertIn("keel", slot, found)
        self.assertIn("t", slot.split(), found)
        # the seed carried the application's data
        self.assertEqual(found["a_rows_a"], found["b_rows_a"], found)
        self.assertGreaterEqual(found["b_rows_a"], 1, found)

    def test_a_a_write_on_the_primary_is_read_on_the_replica(self):
        found = self.found
        self.assertEqual(found["a_write"]["code"], 0, found["a_writes"])
        self.assertIsNotNone(found["a_lag_s"], found["a_writes"])
        # acknowledged once the standby received and flushed it, so on
        # the standby within its replay: measured 0.04 to 0.07 s in CI
        # on the MariaDB twin
        self.assertLess(found["a_lag_s"], 1, found["a_writes"])
        # a synchronous commit pays the standby's acknowledgement, one
        # round trip: measured 0.28 to 0.31 s at 250 ms on the twin
        self.assertTrue(all(cost < 1.5 for cost in found["a_commit_costs_s"]),
                        found["a_commit_costs_s"])

    def test_a_the_replica_refuses_writes_and_serves_nothing(self):
        found = self.found
        refused = found["b_refused"]
        self.assertNotEqual(refused["code"], 0, refused)
        self.assertIn("read-only", refused["err"], refused)
        self.assertEqual(found["b_in_recovery"]["out"], "t", found)
        self.assertIn("role=replica", found["b_role_file"]["text"])

    def test_a_only_the_other_member_s_database_leaf_replicates(self):
        found = self.found
        self.assertEqual(found["a_repl_database_leaf"]["code"], 0,
                         found["a_repl_database_leaf"])
        self.assertTrue(found["a_repl_database_leaf"]["out"],
                        found["a_repl_database_leaf"])
        self.assertNotEqual(found["a_repl_etcd_leaf"]["code"], 0,
                            found["a_repl_etcd_leaf"])

    def test_a_a_restarted_primary_serves_again(self):
        """PostgreSQL has no read-only boot: a standby's refusal is
        recovery, and a primary serves again the moment it answers"""
        found = self.found
        self.assertEqual(found["a_restart"]["in_recovery"], "f",
                         found["a_restart"])
        self.assertIsNone(found["a_follow_after_restart"]["problem"],
                          found["a_follow_after_restart"])
        self.assertEqual(found["a_writable_after_restart"]["code"], 0,
                         found["a_writable_after_restart"])
        self.assertIsNotNone(found["b_streaming_after_restart_s"],
                             found["b_status_a"])

    def test_a_diff_is_clean_on_both(self):
        found = self.found
        # no drift in the database section on either node (the harness
        # roots are no appliance image: the appliance's own lines are
        # not the database's)
        for name in ("a_diff", "b_diff"):
            with self.subTest(node=name):
                self.assertFalse(any(line.startswith("database.")
                                     and ": drift" in line
                                     for line in found[name]["out"]),
                                 found[name])

    def test_b_a_commit_waits_for_the_cut_replica_and_is_alerted(self):
        """0054, amended 2026-11-06: the commit waits while the replica
        is cut off, the primary keeps the VIP, the watch alerts within
        the 10 s wait and one watch run; after SYNC_FALLBACK_S the
        primary falls back to asynchronous commits, the commit is
        acknowledged during the cut and the fallback alerted, and after
        the heal the synchronous line comes back. The VIP is sampled
        through the cut: no other node carries it, A carries it at the
        end, and no gap on A is longer than B_VIP_GAP_MAX_S"""
        from keel.system import dbwatch
        found = self.found
        vip = found["b_vip"]
        print(f"(b): alerted {found['b_waits_alerted_s']} s after the cut;"
              f" fell back {found['b_fell_back_alerted_s']} s after it;"
              f" acknowledged {found['b_ack_after_cut_s']} s after the"
              f" cut; synchronous again {found['b_sync_after_heal_s']} s",
              file=sys.stderr)
        print(f"(b) VIP: etcd leader before the cut"
              f" {found['b_etcd_leader_before']}; longest gap on A"
              f" {vip['gap_max_s']} s (limit {B_VIP_GAP_MAX_S:g} s);"
              f" gaps {vip['gaps']}; {vip['samples']} samples in"
              f" {vip['window_s']} s, step max {vip['sample_step_max_s']} s;"
              f" held at the end {vip['held_at_end']}; other holders"
              f" {vip['others']}", file=sys.stderr)
        self.assertIsNotNone(found["b_sync_before_s"], found)
        self.assertIsNotNone(found["b_waits_alerted_s"], found["b_alerts"])
        self.assertLess(found["b_waits_alerted_s"], 45, found["b_alerts"])
        self.assertTrue(found["b_pending_at_alert"], found["b_cut_write"])
        self.assertIsNotNone(found["b_fell_back_alerted_s"],
                             found["b_alerts"])
        self.assertGreaterEqual(found["b_fell_back_alerted_s"],
                                dbwatch.SYNC_FALLBACK_S, found["b_alerts"])
        self.assertTrue(found["b_acked_before_heal"], found["b_cut_write"])
        self.assertEqual(vip["others"], [], vip)
        self.assertTrue(vip["held_at_end"], vip)
        self.assertIsNotNone(vip["gap_max_s"], vip)
        netns_budget.within(self, "VIP gap", vip["gap_max_s"],
                            B_VIP_GAP_MAX_S, vip, inclusive=True)
        self.assertTrue(found["b_cut_write"]["ok"], found["b_cut_write"])
        self.assertIsNotNone(found["b_sync_after_heal_s"], found)
        self.assertIsNotNone(found["b_back_alerted_s"], found["b_alerts"])
        self.assertEqual(found["b_row_on_b"], "1", found)

    def test_a_steady_pair_starts_no_follow_by_the_path(self):
        """keel#164: the path, PathChanged=/var/lib/keel/vip, started
        follow every 1 to 2 s with etcd; in 20 s of a steady pair, at
        most one run (a renewal that carries the VIP again)"""
        runs = self.found["a_quiet_follow_runs"]
        self.assertLessEqual(max(runs.values()), 1, runs)

    def test_c_the_unplanned_failover_loses_no_acknowledged_row(self):
        """The primary cut off and killed while the application writes;
        B's VIP controller claims once the lease of A's claim expired,
        and B takes writes with no operator (keel#165)"""
        found = self.found
        downtime = found["c_downtime"]
        print(f"(c) downtime: {downtime}", file=sys.stderr)
        # no operator: the expired lease states the old primary gone
        # (keel#165, the 0054 amendment of 2026-10-15)
        self.assertIsNotNone(found["c_automatic_s"], downtime)
        self.assertTrue(any("expired" in line
                            for line in found["c_b_vip_log"]),
                        found["c_b_vip_log"])
        self.assertEqual(found["c_acked_missing"], [], downtime)
        self.assertIsNotNone(downtime["carried_s"], downtime)
        self.assertIsNotNone(downtime["promoted_s"], downtime)
        # follow does not lag the VIP (keel#118, the MariaDB twin's bound),
        # and a cut that ended the stream inside a record adds the stall
        # of the drain (keel#215, 2 s): the bound is the 5 s of keel#148. This
        # test runs on a lossy link, where
        # that happens in some runs (4.02 s measured, 2 s of it the stall)
        # keel#352: the doubt of B's lease after the carry is etcd's and
        # the link's (keel#195), bounded by itself; the rest keeps 5 s
        doubt = downtime["doubt_to_promoted_s"] or 0.0
        netns_budget.within(
            self, "doubt after carried", doubt, netns_budget.doubt_bound(
                self.found["link"]["rtt_median_ms"] / 1000), downtime)
        netns_budget.within(self, "promoted after carried",
                            downtime["promoted_s"] - downtime["carried_s"]
                            - doubt, 5.0, downtime)
        # a base backup copies no slot: the new holder made the pair's
        self.assertIn("keel", found["c_b_slot"], found)
        # the expired lease: the new primary commits alone, alerted at
        # each watch run (0054's exception, amendment of 2026-10-15)
        self.assertEqual(found["c_b_sync_names"], "", found)
        self.assertIsNotNone(found["c_b_alone_alerted_s"], found["alerts"])
        self.assertIsNotNone(downtime["first_ok_after_s"], downtime)
        self.assertIsNotNone(found["e_rewound_s"], found)

    def test_c_the_writes_resume_within_5_s_after_the_vip_lands(self):
        """The client-side bound of keel#148: the writes resume at most
        5 s after the VIP lands on the new primary. After the expired
        lease the new primary commits alone (0054, amendment of
        2026-10-15); before it, every commit waited until the old primary
        was reseeded (216 s in CI)"""
        downtime = self.found["c_downtime"]
        self.assertIsNotNone(downtime["first_ok_after_s"], downtime)
        netns_budget.within(self, "writes resume after carried",
                            downtime["first_ok_after_s"]
                            - downtime["carried_s"]
                            - (downtime["doubt_to_first_ok_s"] or 0.0),
                            5.0, downtime)

    def test_e_the_old_primary_back_takes_no_write_and_is_fenced(self):
        """Back from its crash it never acknowledges a write; it is
        fenced as a standby that follows nobody and dumped (the dump
        holds its own unacknowledged rows) before it is rewound"""
        found = self.found
        boot = found["e_follow_at_boot"]
        joined = " ".join(boot["lines"])
        if boot["problem"] is None:
            self.assertTrue("stopped" in joined or "not started" in joined
                            or "rewound" in joined, boot)
        # keel#156: the start at boot is refused, so A never takes a
        # write as a primary; it starts later, fenced, as a standby
        # the start must run the guard: the unit is stopped first, also
        # when follow started the server in the cut (the report says so)
        before = found["e_before_boot"]
        print(f"(e) before the boot: {before}", file=sys.stderr)
        self.assertEqual(before["now"], "inactive", before)
        start = found["e_boot_start"]
        self.assertNotEqual(start["code"], 0, start)
        self.assertTrue(any("not proven" in line for line in start["guard"]),
                        start)
        self.assertIsNotNone(found["e_fenced_s"], found["e_follow_log"])
        self.assertTrue(found["e_boot_writes"], found)
        self.assertFalse(any(one["ok"] for one in found["e_boot_writes"]),
                         found["e_boot_writes"])
        self.assertNotEqual(found["e_refused"]["code"], 0, found)
        self.assertIn("read-only", found["e_refused"]["err"], found)
        self.assertTrue(found["e_a_unacked"], found["c_writes"])
        self.assertEqual(found["e_dump_holds"], found["e_a_unacked"],
                         found["e_dumps"])
        self.assertEqual(len(found["e_dumps"]), 1, found["e_dumps"])
        self.assertEqual(found["e_dumps_later"], found["e_dumps"])

    def test_e_the_old_primary_is_rewound_with_no_reseed(self):
        """0054, amendment of 2026-10-18: pg_rewind against B, no copy of
        B, no divergence record, no alert"""
        found = self.found
        print(f"(e) rewound {found['e_rewound_s']} s after the heal,"
              f" {found['d_rewound_s']} s after the cut", file=sys.stderr)
        self.assertIsNotNone(found["e_rewound_s"], found["e_follow_log"])
        self.assertIsNone(found["e_record"], found)
        self.assertEqual(found["e_alerts"], [], found)
        self.assertEqual(found["e_in_recovery"], "t", found)
        self.assertEqual(found["e_receivers"], "1", found)
        # read two watch runs later: the follow that rewinds ends after
        # the node streams
        rewinds = [one for one in found["e_follow_log"]["follows"]
                   if "rewound against" in one]
        self.assertEqual(len(rewinds), 1, found["e_follow_log"])
        # the follow that rewound did not copy the holder
        self.assertNotIn("seeded from", rewinds[0])
        self.assertFalse(any(line.startswith("database.server.diverged")
                             for line in found["e_diff"]["out"]),
                         found["e_diff"])

    def test_d_the_rewound_node_streams_and_the_pair_is_synchronous(self):
        found = self.found
        self.assertIsNotNone(found["d_streaming_s"], found["d_status"])
        self.assertEqual(found["d_status"]["in_recovery"], "t", found)
        self.assertTrue(found["d_a_status_line"], found["d_status"])
        self.assertIsNone(found["d_record_after"], found)
        self.assertIsNotNone(found["d_b_sync_s"], found)
        # the pair's synchronous line is back on B once A streams
        self.assertEqual(found["d_b_sync_names"], "FIRST 1 (keel)", found)
        # keel#166: the rewound node may take the VIP by itself again
        self.assertIsNotNone(found["d_a_unfenced_s"], found)
        self.assertIsNotNone(found["d_first_ack_s"], found)
        self.assertIsNotNone(found["d_rows_equal_s"], found)
        # what A wrote after the fork point and B lacks is gone from A
        self.assertEqual(found["d_a_holds_unacked"],
                         found["d_b_holds_unacked"], found)
        self.assertIsNotNone(found["d_back_alerted_s"], found["alerts"])

    def test_no_two_nodes_ever_carry_the_vip(self):
        self.assertEqual(self.found["max_holders"], 1,
                         self.found["double_holder_samples"])


if __name__ == "__main__":
    unittest.main()
