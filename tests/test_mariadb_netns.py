# Copyright (c) 2026 KeelLinux maintainers
"""A MariaDB pair on the mesh under the design case of decision 0050

tests/mariadb_netns.py, as root in a network namespace of its own
(tests/wgtools.py says how), on tests/vip_netns.py's three nodes: the
real wg-quick, etcd 3.5, keel's members' channel and VIP controller, and
a MariaDB 11.8 server per node, on links of 250 ms ±25 ms with 2 % loss
measured first. Case (a) of docs/replication.md: A applied as the
primary, B as the replica, seeded over TLS with the replication account
`REQUIRE X509`; a row written at the VIP is read on B, the lag measured
from the write's acknowledgement; semi-synchronous replication on; the
replica read only with no account but the server's own holding
READ_ONLY ADMIN; `keel diff` clean on both. Cases (b) to (e) are the
follow-up pull request's. In CI a missing tool fails instead of
skipping; it runs in its own job, "mariadb / trixie", which sets
KEEL_MARIADB_NETNS.
"""

import json
import os
import re
import subprocess
import sys
import unittest

import netns_budget
import wgtools
from test_etcd_netns import etcd_dir

from keel.system import dbposition

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DRIVER = os.path.join(REPO, "tests", "mariadb_netns.py")
# the nodes' scratch roots, on disk and not under /tmp: a systemd unit
# in a network namespace gets a /tmp of its own, where the servers'
# sockets would be out of the agents' reach
SCRATCH = "/var/tmp/keel-mariadb-netns"




FOLLOW_LINE = re.compile(r"^\d+\.\d+ follow \(.*?; waited [\d.]+ s, ran"
                         r" [\d.]+ s: (.*?)\):")


def promoting_follow(out: list[str]) -> float:
    """The seconds keel#271's check (the step `lags`) took in the follow
    that promoted, from the harness log in a promote's output; 0 when no
    follow of the output promoted or the check did not run"""
    for line in reversed(out):
        found = FOLLOW_LINE.match(line)
        if not found or "drained and promoted" not in line:
            continue
        steps = [one.rsplit(" ", 1) for one in found.group(1).split(", ")
                 if " " in one]
        return sum(float(took) for name, took in steps if name == "lags")
    return 0.0
class TestAMariadbPairOnAPoorNetwork(unittest.TestCase):
    found: dict = {}

    def setUp(self):
        if os.environ.get("CI") and not os.environ.get("KEEL_MARIADB_NETNS"):
            self.skipTest("runs in the mariadb / trixie job")
        tools = wgtools.require(self)
        etcd = etcd_dir()
        if etcd is None:
            if os.environ.get("CI"):
                self.fail("etcd is not installed in CI")
            self.skipTest("etcd not found (set KEEL_ETCD_DIR)")
        if not os.path.exists("/usr/sbin/mariadbd"):
            if os.environ.get("CI"):
                self.fail("mariadb-server is not installed in CI")
            self.skipTest("mariadb-server not installed")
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
        done = subprocess.run(
            prefix + ["env", f"PATH={path}:/usr/sbin:{os.environ.get('PATH', '')}",
                      f"PYTHONPATH={REPO}:{REPO}/tests", f"TMPDIR={SCRATCH}",
                      sys.executable, DRIVER],
            capture_output=True, text=True, check=False, timeout=1800)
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
        self.assertEqual(status.get("Slave_IO_Running"), "Yes", status)
        self.assertEqual(status.get("Slave_SQL_Running"), "Yes", status)
        self.assertEqual(status.get("Master_SSL_Allowed"), "Yes", status)
        self.assertEqual(status.get("Master_SSL_Verify_Server_Cert"), "Yes",
                         status)
        self.assertEqual(status.get("Using_Gtid"), "Slave_Pos", status)
        # the other member's database certificate alone
        self.assertIn("SPECIFIED", found["a_grants"]["out"], found["a_grants"])
        self.assertIn("mariadb", found["a_grants"]["out"], found["a_grants"])
        self.assertIn("etcd root", found["a_grants"]["out"], found["a_grants"])
        # the seed carried the application's data
        self.assertEqual(found["a_rows_a"], found["b_rows_a"], found)
        self.assertGreaterEqual(found["b_rows_a"], 1, found)

    def test_a_a_write_at_the_vip_is_read_on_the_replica(self):
        found = self.found
        self.assertEqual(found["a_write"]["code"], 0, found["a_writes"])
        self.assertIsNotNone(found["a_lag_s"], found["a_writes"])
        # acknowledged once the replica received it (AFTER_SYNC), so on
        # the replica within the apply of the relay log: measured 0.04 to
        # 0.07 s in CI
        self.assertLess(found["a_lag_s"], 1, found["a_writes"])
        self.assertEqual(found["a_semisync"], "ON", found)
        # a commit pays the replica's acknowledgement, one round trip:
        # measured 0.28 to 0.31 s at 250 ms
        self.assertTrue(all(cost < 1.5 for cost in found["a_commit_costs_s"]),
                        found["a_commit_costs_s"])

    def test_a_the_replica_applied_again_keeps_applying(self):
        """Its own authorizations never enter its binary log, so the
        primary's next event is applied under gtid_strict_mode"""
        found = self.found
        self.assertFalse(found["b_apply_again"]["failed"],
                         found["b_apply_again"])
        after = found["b_after_apply"]
        self.assertTrue(after["write_ok"], after)
        self.assertIsNotNone(after["seen_s"], after)
        self.assertEqual(after["status"].get("Slave_SQL_Running"), "Yes",
                         after)
        self.assertNotEqual(after["status"].get("Last_SQL_Errno"), "1950",
                            after)

    def test_a_only_the_other_member_s_database_leaf_replicates(self):
        found = self.found
        self.assertEqual(found["a_repl_database_leaf"]["code"], 0,
                         found["a_repl_database_leaf"])
        self.assertIn("repl@", found["a_repl_database_leaf"]["out"])
        self.assertNotEqual(found["a_repl_etcd_leaf"]["code"], 0,
                            found["a_repl_etcd_leaf"])
        self.assertIn("1045", found["a_repl_etcd_leaf"]["err"],
                      found["a_repl_etcd_leaf"])

    def test_a_a_restarted_primary_boots_read_only_until_follow(self):
        found = self.found
        self.assertEqual(found["a_restart"]["read_only"], "1",
                         found["a_restart"])
        self.assertIsNone(found["a_follow_after_restart"]["problem"],
                          found["a_follow_after_restart"])
        self.assertEqual(found["a_read_only_after_follow"]["out"], "0",
                         found)

    def test_a_the_replica_serves_nothing_and_diff_is_clean(self):
        found = self.found
        self.assertEqual(found["b_read_only"]["out"], "1", found)
        self.assertEqual(found["b_bypass"]["out"], "'mysql'@'localhost'",
                         found["b_bypass"])
        self.assertIn("role=replica", found["b_role_file"]["text"])
        self.assertTrue(any("semi_sync: same" in line
                            for line in found["a_diff"]["out"]),
                        found["a_diff"])
        # no drift in the database section on either node (the harness
        # roots are no appliance image: the appliance's own lines are
        # not the database's)
        for name in ("a_diff", "b_diff"):
            with self.subTest(node=name):
                self.assertFalse(any(line.startswith("database.")
                                     and ": drift" in line
                                     for line in found[name]["out"]),
                                 found[name])

    def test_a_crashed_primary_boots_read_only_and_follows_the_new_one(self):
        """keel#104: B promoted at a newer epoch while A was down; A
        boots with its old claim, and never takes a write"""
        found = self.found
        self.assertEqual(found["k104_promote"]["code"], 0,
                         found["k104_promote"])
        self.assertEqual(found["k104_b_read_only"]["out"], "0", found)
        self.assertEqual(found["k104_boot_read_only"], "1", found)
        follow = found["k104_follow_at_boot"]
        self.assertIsNone(follow["problem"], follow)
        joined = " ".join(follow["lines"])
        # two legitimate boot outcomes, both read only (keel#94): the
        # unproven-claim line when A's own claim was still the newest
        # it knew, or the replica path when the newer claim reached A
        # first; the samples below judge "never writable"
        if "not proven" not in joined:
            self.assertIn("replicating", joined, follow)
        self.assertEqual(found["k104_after_follow"], "1", found)
        self.assertIsNotNone(found["k104_replica_s"],
                             found["k104_a_follow_log"])
        # every sample from the boot to the rejoin: never writable
        samples = found["k104_read_only_samples"]
        self.assertTrue(samples, found)
        self.assertNotIn("0", samples, samples)
        status = found["k104_a_status"]
        self.assertEqual(status.get("Slave_IO_Running"), "Yes", status)
        self.assertEqual(status.get("Master_SSL_Allowed"), "Yes", status)
        self.assertEqual(status.get("Using_Gtid"), "Slave_Pos", status)

    def test_a_holder_in_doubt_keeps_its_hold(self):
        """keel#420: in doubt the holder is read only, its commits held
        and its binary log synced at each commit; out of doubt it takes
        writes with the hold still on"""
        found = self.found
        keys = ("k420_before", "k420_follow_in_doubt", "k420_in_doubt",
                "k420_sync_binlog", "k420_follow_after", "k420_after")
        detail = {key: found.get(key) for key in keys}
        self.assertTrue(found["k420_mark"].get("changed"), detail)
        doubt = found["k420_in_doubt"]
        self.assertTrue((doubt.get("semi") or {}).get("held"), detail)
        self.assertEqual(str(doubt.get("server") or "")[:1], "1", detail)
        self.assertEqual(found["k420_sync_binlog"].get("out"), "1", detail)
        self.assertIsNotNone(found["k420_writable_s"], detail)
        self.assertTrue((found["k420_after"].get("semi") or {}).get("held"),
                        detail)

    def test_a_replica_that_is_away_gives_an_alert_and_a_status_line(self):
        """keel#270, a real server and a real cut: the stall ends when
        the dump thread ends, before the semi-synchronous timeout, and
        the operator is told through the channel"""
        found = self.found
        print(f"k270 first write {found['k270_writes']},"
              f" status variable {found['k270_status_variable']}",
              file=sys.stderr)
        # keel#413: with no replica, a held commit gets no OK; the watch
        # lets the holder commit alone after the fallback's wait
        held = found["k270_held_write"]
        self.assertNotEqual(held.get("code"), 0, {
            key: found.get(key) for key in (
                "k270_held_write", "k270_semi_before", "k270_semi_held")})
        # held, or fenced: a cut of etcd's leader puts the holder in
        # doubt, and the fence makes it read only (keel#195), where a
        # write gets an error, never an OK
        semi = (found["k270_semi_held"] or {}).get("semi") or {}
        fenced = "ERROR 1290" in str(held.get("err"))
        self.assertTrue(semi.get("held") or fenced, found["k270_semi_held"])
        after = (found["k270_semi_after"] or {}).get("semi") or {}
        self.assertFalse(after.get("held"), {
            key: found.get(key) for key in (
                "k270_semi_after", "k270_fallback_watch")})
        # keel#409: the fallback's service lets a write after the cut end
        # in OK within FALLBACK_S + FALLBACK_POLL_S of the oldest held
        # commit's start (5 s more for the agent and a loaded runner); a
        # fence of the holder in doubt ends it with an error instead
        # (keel#195)
        from keel.system import dbsemisync
        resume = found["k409_resume"]
        print(f"k409 resume {resume}", file=sys.stderr)
        if "ERROR 1290" not in resume["err"]:
            self.assertEqual(resume["code"], 0, resume)
            self.assertLess(resume["after_held_s"], dbsemisync.FALLBACK_S
                            + dbsemisync.FALLBACK_POLL_S + 5, resume)
        # after the fallback a write ends in OK, or the fence ends it
        self.assertLess(found["k270_writes"][0]["took_s"], 30,
                        found["k270_writes"])
        self.assertIsNotNone(found["k270_no_clients_s"])
        self.assertIsNotNone(found["k270_writable_s"])
        self.assertEqual(found["k270_next_write"].get("code"), 0,
                         found["k270_next_write"])
        self.assertLess(found["k270_next_write"]["took_s"], 5,
                        found["k270_next_write"])
        self.assertTrue(any("FALLBACK: no replica is connected" in line
                            for line in found["k270_status"]["lines"]),
                        found["k270_status"])
        self.assertIsNotNone(found["k270_alert_s"], found.get("k270_alerts"))
        self.assertIsNotNone(found["k270_back_s"], found["k270_alerts"])

    def test_a_node_that_lacks_acknowledged_writes_stays_read_only(self):
        """keel#271, a real server and a real cut: the holder lost while
        its replica was away. The other node holds the VIP and takes no
        write until the operator's act"""
        found = self.found
        # the case's own precondition: A unfenced before the cut, or it
        # never claims (0049); when it is not, say why first
        self.assertIsNotNone(found.get("k271_unfenced_s"), {
            key: found.get(key) for key in (
                "k271_fence_a", "k271_fence_b", "k271_fence_log")})
        log = found.get("k271_log")
        self.assertIsNotNone(found.get("k271_refused_s"), log)
        self.assertEqual(found["k271_read_only"]["out"], "1", log)
        self.assertEqual(found["k271_read_only_again"]["out"], "1", log)
        self.assertTrue(any("may lack writes" in one
                            for one in found["k271_alerts"]),
                        found["k271_alerts"])
        self.assertEqual(found["k271_accept"]["code"], 0, found["k271_accept"])
        self.assertEqual(found["k271_read_only_after"]["out"], "0", log)

    def test_the_unplanned_write_downtime_and_no_acked_row_lost(self):
        """keel#108, keel#118: the promote with the old primary gone and
        the database following the VIP at once, measured at 250 ms; with
        etcd the old primary's lease must expire first (0049), so the
        downtime is that wait plus keel's own part"""
        found = self.found["k108_downtime"]
        print(f"k108 downtime: {found}", file=sys.stderr)
        self.assertEqual(self.found["k108_acked_missing"], [], found)
        self.assertIsNotNone(found["downtime_s"], found)
        self.assertIsNotNone(found["writable_after_carried_s"], found)
        self.assertIsNotNone(self.found["k108_semisync_s"], found)
        # each ask of the dead old primary waited 1.5 s, not 10 s
        said = " ".join(self.found["k104_promote"]["out"])
        self.assertIn("no answer within 1.5 s", said)
        self.assertNotIn("timed out", said)
        # follow does not lag the VIP (keel#118: 7.5 s on real nodes).
        # The budget was set before keel#271 put its check on the path of
        # every promote (a read of etcd over the overlay, deliberate): an
        # A/B run on one afternoon gave 1.6 to 2.6 s without it, and the
        # check took 0.4 to 1.9 s more. So the check is bounded by itself,
        # and the budget holds for the rest of the follow
        lags = promoting_follow(self.found["k104_promote"]["out"])
        self.assertLess(lags, dbposition.SAMPLE_TIMEOUT, found)
        # keel#352: the kill takes an etcd member away, and the new
        # holder's lease can be in doubt until etcd elects a leader and a
        # renewal is confirmed (keel#195; run 1352: a promote refused for
        # 7.28 s). That wait is etcd's and the link's: it is bounded by
        # itself, from the election timeout, the lease and the measured
        # round trip, and the product's part keeps its budget
        doubt = found["doubt_after_carried_s"] or 0.0
        rtt_s = self.found["link"]["rtt_median_ms"] / 1000
        netns_budget.within(self, "doubt after carried", doubt,
                            netns_budget.doubt_bound(rtt_s), found)
        netns_budget.within(
            self, "writable after carried", found["writable_after_carried_s"]
            - lags - doubt, 3.0,
            (found, lags, self.found.get("k104_b_vip_lines")))
        # with etcd the old primary's lease must expire before the claim
        # (0049); after the VIP lands, the writes resume within 5 s, the
        # most the maintainer tolerates (keel#148): the client's part adds
        # its sample interval and one TCP retransmission on the lossy link
        netns_budget.within(
            self, "writes resume after carried", found["first_ok_after_s"]
            - found["carried_s"] - (found["doubt_to_first_ok_s"] or 0.0),
            5.0, found)

    def test_a_planned_promote_s_write_gap_is_not_the_old_10_s(self):
        """keel#138: a write in flight at the release got its answer
        late (the old primary dropped the VIP while the commit waited
        for the replica), and the new primary took 10 s to take writes.
        Both ways, A to B and back: the quiesce set read_only before
        the VIP dropped, no single write waited 10 s (the old symptom),
        the switchover (new writable minus old dropped) under 8 s, and
        no acknowledged row lost.  The end-to-end gap between two acks
        is structural on a 250 ms link (observed 5.4 to 8.5 s across
        three CI runs) and printed, not asserted"""
        for key in ("k138_to_b", "k138_to_a"):
            with self.subTest(promote=key):
                found = self.found[f"{key}_gap"]
                marks = self.found.get(f"{key}_marks", {})
                print(f"{key}: {found} {marks}", file=sys.stderr)
                self.assertEqual(self.found[key]["code"], 0, self.found[key])
                self.assertIsNotNone(self.found[f"{key}_writable_s"], found)
                # the quiesce made the old primary read only before the
                # VIP dropped: no commit stranded at the old server
                self.assertLessEqual(marks.get("old_read_only", 99),
                                     marks.get("old_dropped", 0), marks)
                # the switchover: from the old VIP drop to the new
                # primary accepting writes; observed 3.0 to 4.8 s at
                # 250 ms across three CI runs
                switchover = marks.get("new_writable", 99) - \
                    marks.get("old_dropped", 0)
                # keel#271's check (see the unplanned case) is bounded by
                # itself, and the 8 s budget holds for the rest
                lags = promoting_follow(self.found[key]["out"])
                self.assertLess(lags, dbposition.SAMPLE_TIMEOUT, marks)
                netns_budget.within(self, f"{key} switchover",
                                    switchover - lags, 8.0, (marks, lags))
                # no single write waited the old 10 s symptom
                self.assertLess(found["longest_write_s"], 10.0, found)
                self.assertEqual(self.found[f"{key}_missing"], [], found)

    def test_no_two_nodes_ever_carry_the_vip(self):
        self.assertEqual(self.found["max_holders"], 1,
                         self.found["double_holder_samples"])


if __name__ == "__main__":
    unittest.main()
