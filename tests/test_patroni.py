# Copyright (c) 2026 KeelLinux maintainers
"""The Patroni path of decision 0101: the spec key, Patroni's file, the
plan, the role and VIP that follow Patroni, the fallback alert, the
callback, and etcd's gateway for Patroni"""

import copy
import json
import os
import subprocess
import tempfile
import unittest
from unittest import mock

import yaml

from keel.mesh import etcdconf
from keel.spec import validate_patroni as vp
from keel.spec.validate_database import validate_database
from keel.system import dbpatroni, dbwatch, patroniconf, patronirole
from keel.system.actions import (Attempt, Note, Refuse, RemoveFile, Run,
                                 WriteFile)

HERE = os.path.dirname(os.path.abspath(__file__))
CALLBACK = os.path.join(HERE, "..", "patroni", "patroni-callback")
A1, A2, B1 = "fd71:8::81", "fd71:8::82", "fd71:8::91"
VIP = "fd71:8::100"


def secret_file(directory: str, name: str, value: str) -> str:
    path = os.path.join(directory, name)
    with open(path, "w") as fob:
        fob.write(value + "\n")
    os.chmod(path, 0o600)
    return path


def patroni_mapping(secret: str = "/nonexistent") -> dict:
    return {
        "scope": "main", "name": "a1", "primary_centre": "a", "vip": VIP,
        "copies": [{"name": "a1", "address": A1, "centre": "a"},
                   {"name": "a2", "address": A2, "centre": "a"},
                   {"name": "b1", "address": B1, "centre": "b"}],
        "etcd": {"hosts": [A2, B1, "fd71:8::83"], "secret": {"file": secret}},
    }


def doc_with(patroni: dict, secret: str = "/nonexistent") -> dict:
    return {"database": {"server": {
        "engine": "postgresql", "role": "primary", "listen": [A1],
        "replication": {"manager": "patroni", "secret": {"file": secret},
                        "patroni": patroni}}},
        "network": {"overlay": {"wireguard": {"peers": [
            {"public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=", "allowed_ips": [f"{A2}/128"]},
            {"public_key": "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=", "allowed_ips": [f"{B1}/128"]}]}}}}


def errors(doc: dict, paired: bool = False) -> list[str]:
    return validate_database(doc["database"], check_secret_files=False,
                             paired=paired)


class TestSpec(unittest.TestCase):
    def test_a_two_centre_layout_is_valid(self):
        self.assertEqual(errors(doc_with(patroni_mapping())), [])

    def test_a_three_centre_layout_is_valid(self):
        patroni = patroni_mapping()
        patroni["copies"][1]["centre"] = "c"
        self.assertEqual(errors(doc_with(patroni)), [])

    def test_manager_keel_is_the_default_and_refuses_a_patroni_mapping(self):
        doc = doc_with(patroni_mapping())
        doc["database"]["server"]["replication"]["manager"] = "keel"
        self.assertIn("database.server.replication.patroni: only with"
                      " manager patroni", errors(doc))
        del doc["database"]["server"]["replication"]["patroni"]
        del doc["database"]["server"]["replication"]["manager"]
        self.assertEqual(errors(doc), [])
        self.assertEqual(vp.manager(doc["database"]["server"]), "keel")
        self.assertEqual(vp.manager(None), "keel")
        self.assertEqual(vp.manager({"replication": "x"}), "keel")

    def test_an_unknown_manager_is_refused(self):
        doc = doc_with(patroni_mapping())
        doc["database"]["server"]["replication"]["manager"] = "pacemaker"
        self.assertTrue(any("manager: must be one of" in one
                            for one in errors(doc)))

    def test_patroni_is_refused_with_mariadb_with_a_vip_and_no_secret(self):
        doc = doc_with(patroni_mapping())
        server = doc["database"]["server"]
        server["engine"] = "mariadb"
        del server["replication"]["secret"]
        found = errors(doc, paired=True)
        self.assertTrue(any("manages postgresql only" in one for one in found))
        self.assertTrue(any("two elections" in one for one in found))
        self.assertTrue(any("secret: required" in one for one in found))

    def test_the_patroni_mapping_is_required(self):
        doc = doc_with(patroni_mapping())
        del doc["database"]["server"]["replication"]["patroni"]
        self.assertTrue(any("patroni: required" in one for one in errors(doc)))

    def test_a_replica_needs_no_primary_under_patroni(self):
        doc = doc_with(patroni_mapping())
        doc["database"]["server"]["role"] = "replica"
        self.assertEqual(errors(doc), [])

    def test_the_layout_rules_of_0101(self):
        cases = {
            "copies: must list 3": lambda p: p["copies"].pop(),
            "unknown key": lambda p: p.update(extra=1),
            "scope: required": lambda p: p.update(scope="Main"),
            "name: must be one of the copies": lambda p: p.update(name="z9"),
            "primary_centre: must be the centre": lambda p: p.update(
                primary_centre="q"),
            "one centre only": lambda p: p["copies"][2].update(centre="a"),
            "primary centre holds two": lambda p: p.update(
                primary_centre="b"),
            "own name": lambda p: p["copies"][1].update(name="a1"),
            "own address": lambda p: p["copies"][1].update(address=A1),
            "vip: is the address of a copy": lambda p: p.update(vip=A1),
            "vip": lambda p: p.update(vip="not-an-address"),
            "copies[0]: must be a mapping": lambda p: p["copies"].__setitem__(
                0, "a1"),
            "copies[0].centre: required": lambda p: p["copies"][0].update(
                centre=""),
            "copies[0].zone: unknown key": lambda p: p["copies"][0].update(
                zone="a"),
            "copies[0].address": lambda p: p["copies"][0].update(
                address="a1.example"),
            "etcd: required": lambda p: p.pop("etcd"),
            "etcd.hosts: name at least one": lambda p: p["etcd"].update(
                hosts=[]),
            "etcd.hosts": lambda p: p["etcd"].update(hosts=["x"]),
            "etcd.port: unknown key": lambda p: p["etcd"].update(port=1),
            "etcd.secret: required": lambda p: p["etcd"].pop("secret"),
            "etcd.secret: exactly one": lambda p: p["etcd"].update(
                secret={}),
            "clients: 'x' is not": lambda p: p.update(clients=["x"]),
            "clients: must be a list": lambda p: p.update(clients="x"),
        }
        for expected, change in cases.items():
            patroni = patroni_mapping()
            change(patroni)
            found = errors(doc_with(patroni))
            self.assertTrue(any(expected in one for one in found),
                            (expected, found))


class TestConf(unittest.TestCase):
    def render(self, patroni=None, container=True) -> dict:
        text = patroniconf.render(patroni or patroni_mapping(), "repl-pw",
                                  "etcd-pw", container, [A1])
        self.assertTrue(text.startswith("# Written by keel"))
        return yaml.safe_load(text)

    def test_two_centres_wait_for_both_standbys(self):
        found = self.render()
        dcs = found["bootstrap"]["dcs"]
        self.assertIs(dcs["synchronous_mode"], True)
        self.assertIs(dcs["synchronous_mode_strict"], False)
        self.assertEqual(dcs["synchronous_node_count"], 2)
        self.assertEqual(dcs["ttl"], 20)
        self.assertEqual(found["tags"]["failover_priority"], 2)

    def test_three_centres_wait_for_one_of_the_other_two(self):
        patroni = patroni_mapping()
        patroni["copies"][1]["centre"] = "c"
        patroni["name"] = "b1"
        found = self.render(patroni)
        self.assertEqual(found["bootstrap"]["dcs"]["synchronous_node_count"],
                         1)
        self.assertEqual(found["bootstrap"]["dcs"]["synchronous_mode"],
                         "quorum")
        self.assertIs(found["bootstrap"]["dcs"]["synchronous_mode_strict"],
                      True)
        self.assertEqual(found["tags"]["failover_priority"], 1)
        self.assertEqual(found["postgresql"]["connect_address"],
                         f"[{B1}]:5432")

    def test_the_wal_segment_is_one_megabyte_as_a_string(self):
        initdb = self.render()["bootstrap"]["initdb"]
        self.assertIn({"wal-segsize": "1"}, initdb)

    def test_etcd_through_the_gateway_with_a_password(self):
        etcd = self.render()["etcd3"]
        self.assertEqual(etcd["hosts"][0], f"[{A2}]:2378")
        self.assertEqual(etcd["protocol"], "https")
        self.assertIs(etcd["use_proxies"], True)
        self.assertEqual(etcd["username"], "keel-patroni-main")
        self.assertEqual(etcd["password"], "etcd-pw")
        self.assertEqual(etcd["cert"], "/etc/keel/patroni/main.crt")

    def test_pg_hba_has_the_replication_line_from_loopback(self):
        hba = self.render()["postgresql"]["pg_hba"]
        self.assertIn("host replication replicator ::1/128 scram-sha-256",
                      hba)
        self.assertIn(f"host replication replicator {B1}/128 scram-sha-256",
                      hba)
        patroni = patroni_mapping()
        patroni["clients"] = ["fd71:8::/64"]
        self.assertIn("host all all fd71:8::/64 scram-sha-256",
                      self.render(patroni)["postgresql"]["pg_hba"])
        listen = self.render()["postgresql"]["listen"]
        self.assertEqual(listen, f"{A1},::1,{VIP}:5432")

    def test_the_watchdog_is_off_in_a_container_and_required_on_a_vm(self):
        self.assertEqual(self.render()["watchdog"], {"mode": "off"})
        self.assertEqual(self.render(container=False)["watchdog"]["mode"],
                         "automatic")

    def test_the_names_outside_the_primary_centre(self):
        self.assertEqual(patroniconf.other_centre_names(patroni_mapping()),
                         ["b1"])


class TestPlan(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.secret = secret_file(self.root, "pw", "s3cret")
        for path in (dbpatroni.PATRONI_BIN, dbpatroni.ETCD_MODULE,
                     patroniconf.client_cert("main").lstrip("/"),
                     patroniconf.client_key("main").lstrip("/")):
            self.touch(path)
        # the certificate is not due (tests/test_patroni_parts.py asks it)
        patcher = mock.patch("keel.system.patronicert.due",
                             return_value=False)
        patcher.start()
        self.addCleanup(patcher.stop)

    def touch(self, path: str, text: str = "") -> None:
        target = os.path.join(self.root, path)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w") as fob:
            fob.write(text)

    def observe(self, container=True):
        doc = doc_with(patroni_mapping(self.secret), self.secret)
        return dbpatroni.observe_patroni(self.root, doc, container)

    def actions(self, state) -> list:
        steps = dbpatroni.plan_patroni(state)
        self.assertEqual(len(steps), 1)
        return list(steps[0].actions)

    def test_no_patroni_spec_observes_and_plans_nothing(self):
        self.assertIsNone(dbpatroni.observe_patroni(self.root, {}))
        self.assertEqual(dbpatroni.plan_patroni(None), [])

    def test_a_first_apply_writes_the_file_and_starts_the_unit(self):
        self.touch(dbpatroni.MAIN_START, "auto\n")
        actions = self.actions(self.observe())
        written = [one for one in actions if isinstance(one, WriteFile)]
        conf = next(one for one in written
                    if one.path == "etc/patroni/main.yml")
        self.assertEqual((conf.mode, conf.owner), (0o600, "postgres"))
        self.assertIn("s3cret", conf.content)
        self.assertTrue(any(isinstance(one, Attempt) for one in actions))
        self.assertIn(("systemctl", "enable", "--now",
                       "patroni@main.service"),
                      [one.argv for one in actions if isinstance(one, Run)])
        self.assertFalse(any("softdog" in str(one) for one in actions))
        self.assertIn(dbpatroni.DROP_IN, [one.path for one in written])

    def test_the_vip_is_bound_before_it_is_carried(self):
        actions = self.actions(self.observe())
        self.assertIn(("sysctl", "-q", "-w", "net.ipv6.ip_nonlocal_bind=1"),
                      [one.argv for one in actions if isinstance(one, Run)])
        self.touch("proc/sys/net/ipv6/ip_nonlocal_bind", "1\n")
        actions = self.actions(self.observe())
        self.assertNotIn(("sysctl", "-q", "-w",
                          "net.ipv6.ip_nonlocal_bind=1"),
                         [one.argv for one in actions if isinstance(one, Run)])

    def test_on_a_vm_softdog_is_loaded(self):
        actions = self.actions(self.observe(container=False))
        self.assertIn(("modprobe", "softdog"),
                      [one.argv for one in actions if isinstance(one, Run)])
        self.touch(dbpatroni.SOFTDOG_LOAD, dbpatroni.SOFTDOG_TEXT)
        self.touch(dbpatroni.WATCHDOG_RULE, dbpatroni.WATCHDOG_TEXT)
        os.makedirs(os.path.join(self.root, dbpatroni.SOFTDOG_LOADED))
        actions = self.actions(self.observe(container=False))
        self.assertFalse(any(
            (isinstance(one, Run) and "softdog" in one.argv) or
            (isinstance(one, WriteFile) and one.path in (
                dbpatroni.SOFTDOG_LOAD, dbpatroni.WATCHDOG_RULE))
            for one in actions))

    def test_a_main_cluster_with_databases_is_not_stopped(self):
        self.touch(dbpatroni.MAIN_START, "auto\n")
        for oid in ("1", "4", "5", "16384"):
            os.makedirs(os.path.join(self.root, dbpatroni.MAIN_BASE, oid))
        actions = self.actions(self.observe())
        self.assertIsInstance(actions[0], Refuse)
        self.assertIn("holds databases", actions[0].summary)

    def test_a_second_apply_changes_nothing_and_a_change_reloads(self):
        first = self.observe()
        conf = next(one for one in self.actions(first)
                    if isinstance(one, WriteFile)
                    and one.path == "etc/patroni/main.yml")
        self.touch(conf.path, conf.content)
        self.touch("etc/systemd/system/multi-user.target.wants/"
                   "patroni@main.service")
        self.touch(dbpatroni.MAIN_START, "disabled\n")
        self.touch(dbpatroni.DROP_IN, dbpatroni.DROP_IN_TEXT)
        self.touch(dbpatroni.TMPFILES, dbpatroni.TMPFILES_TEXT)
        self.touch("proc/sys/net/ipv6/ip_nonlocal_bind", "1\n")
        for path in (dbpatroni.STATE_DIR, patroniconf.ROLE_DIR):
            os.makedirs(os.path.join(self.root, path), exist_ok=True)
        steps = dbpatroni.plan_patroni(self.observe())
        self.assertEqual(steps[0].changes, 0, steps[0].actions)
        # a1 is no etcd voter and has no haproxy here: the run ends with
        # the refusal of keel issue 410 (TestLocalGateway), after the rest
        actions = [one for one in steps[0].actions
                   if not isinstance(one, Refuse)]
        self.assertTrue(isinstance(actions[-1], Note))
        self.assertFalse(any(isinstance(one, Run) and one.argv[1:] == (
            "daemon-reload",) for one in actions))
        self.touch(conf.path, "old")
        actions = [one for one in self.actions(self.observe())
                   if not isinstance(one, Refuse)]
        self.assertEqual(actions[-1].argv,
                         ("systemctl", "reload", "patroni@main.service"))

    def test_refusals(self):
        state = self.observe()
        cases = {
            "not installed": dict(installed=False),
            "a secret": dict(problem="a secret cannot be read: x"),
        }
        for expected, change in cases.items():
            actions = self.actions(dbpatroni.PatroniState(
                **{**state.__dict__, **change}))
            self.assertIsInstance(actions[0], Refuse)
            self.assertIn(expected, actions[0].summary)

    def test_an_unreadable_secret_is_a_problem(self):
        doc = doc_with(patroni_mapping("/nonexistent"), "/nonexistent")
        found = dbpatroni.observe_patroni(self.root, doc, True)
        self.assertIn("a secret cannot be read", found.problem)

    def test_the_container_check(self):
        with mock.patch.object(subprocess, "run") as run:
            run.return_value.returncode = 0
            self.assertTrue(dbpatroni.in_container())
            run.return_value.returncode = 1
            self.assertFalse(dbpatroni.in_container())
            run.side_effect = OSError
            self.assertTrue(dbpatroni.in_container())


class TestLocalGateway(unittest.TestCase):
    """keel issue 410: a copy that is no etcd voter goes to etcd through
    a local proxy of the gateways"""

    touch = TestPlan.touch
    observe = TestPlan.observe
    actions = TestPlan.actions

    def setUp(self):
        TestPlan.setUp(self)
        self.touch(dbpatroni.HAPROXY_BIN)

    def runs(self, actions) -> list:
        return [one.argv for one in actions if isinstance(one, Run)]

    def written(self, actions) -> dict:
        return {one.path: one.content for one in actions
                if isinstance(one, WriteFile)}

    def settle(self, actions) -> None:
        """Make the files and units of a first apply"""
        for path, text in self.written(actions).items():
            self.touch(path, text)
        for unit in ("patroni@main.service", dbpatroni.GATEWAY):
            self.touch("etc/systemd/system/multi-user.target.wants/"
                       + unit)
        self.touch(dbpatroni.MAIN_START, "disabled\n")
        self.touch("proc/sys/net/ipv6/ip_nonlocal_bind", "1\n")
        for path in (dbpatroni.STATE_DIR, patroniconf.ROLE_DIR):
            os.makedirs(os.path.join(self.root, path), exist_ok=True)

    def test_a_copy_that_is_no_voter_is_not_a_voter(self):
        patroni = patroni_mapping()
        self.assertFalse(patroniconf.voter(patroni))
        self.assertTrue(patroniconf.voter({**patroni, "name": "a2"}))
        # the same address in another spelling is the same copy
        self.assertTrue(patroniconf.voter({**patroni, "etcd": {
            "hosts": ["FD71:8:0::81", "not an address"]}}))

    def test_the_nearest_gateway_serves_and_the_others_are_backups(self):
        text = patroniconf.gateway_text(patroni_mapping())
        servers = [line.split() for line in text.splitlines()
                   if line.strip().startswith("server ")]
        self.assertEqual([one[2] for one in servers],
                         [f"[{A2}]:2378", f"[{B1}]:2378",
                          "[fd71:8::83]:2378"])
        self.assertEqual([one[-1] for one in servers],
                         ["check", "backup", "backup"])
        self.assertIn("bind [::1]:23780", text)
        # the health of each gateway, with Patroni's client certificate
        self.assertIn("option httpchk GET /health", text)
        self.assertIn("load crt main.crt key main.key", text)
        self.assertIn("crt @patroni/main.crt", text)
        self.assertIn("verify required ca-file /etc/keel/patroni/ca.crt",
                      text)
        self.assertIn("on-marked-down shutdown-sessions", text)
        self.assertIn("on-marked-up shutdown-backup-sessions", text)
        # with 60 s, Patroni's watch broke each minute
        self.assertIn("timeout client 1h", text)

    def test_patroni_s_only_host_is_the_local_gateway(self):
        text = patroniconf.render(patroni_mapping(), "r", "e", True, [A1],
                                  local_gateway=True)
        etcd = yaml.safe_load(text)["etcd3"]
        self.assertEqual(etcd["hosts"], ["[::1]:23780"])
        # else Patroni leaves the proxy for the members' own URLs
        self.assertIs(etcd["use_proxies"], True)

    def test_the_gateway_starts_before_patroni_s_file_names_it(self):
        actions = self.actions(self.observe())
        paths = [getattr(one, "path", None) for one in actions]
        runs = self.runs(actions)
        start = ("systemctl", "enable", "--now", dbpatroni.GATEWAY)
        self.assertIn(start, runs)
        self.assertLess(paths.index(patroniconf.GATEWAY_CONF),
                        actions.index(next(
                            one for one in actions
                            if isinstance(one, Run) and one.argv == start)))
        self.assertLess(
            actions.index(next(one for one in actions
                               if isinstance(one, Run) and one.argv == start)),
            paths.index("etc/patroni/main.yml"))
        files = self.written(actions)
        self.assertEqual(files[dbpatroni.GATEWAY_UNIT],
                         dbpatroni.GATEWAY_UNIT_TEXT)
        self.assertEqual(yaml.safe_load(files["etc/patroni/main.yml"])
                         ["etcd3"]["hosts"], ["[::1]:23780"])
        self.assertIn(f"-f /{patroniconf.GATEWAY_CONF}",
                      dbpatroni.GATEWAY_UNIT_TEXT)
        self.assertIn("keel-patroni-gateway.service",
                      dbpatroni.DROP_IN_TEXT)

    def test_a_second_apply_leaves_the_gateway_alone(self):
        self.settle(self.actions(self.observe()))
        steps = dbpatroni.plan_patroni(self.observe())
        self.assertEqual(steps[0].changes, 0, steps[0].actions)

    def test_a_new_file_or_certificate_restarts_the_gateway(self):
        self.settle(self.actions(self.observe()))
        restart = ("systemctl", "restart", dbpatroni.GATEWAY)
        self.touch(patroniconf.GATEWAY_CONF, "old")
        self.assertIn(restart, self.runs(self.actions(self.observe())))
        self.touch(patroniconf.GATEWAY_CONF,
                   patroniconf.gateway_text(patroni_mapping(self.secret)))
        state = self.observe()
        self.assertNotIn(restart, self.runs(self.actions(state)))
        due = dbpatroni.PatroniState(**{**state.__dict__,
                                        "cert_due": True})
        self.assertIn(restart, self.runs(self.actions(due)))

    def test_a_voter_has_no_local_gateway(self):
        doc = doc_with({**patroni_mapping(self.secret), "name": "a2"},
                       self.secret)
        state = dbpatroni.observe_patroni(self.root, doc, True)
        actions = self.actions(state)
        self.assertNotIn(patroniconf.GATEWAY_CONF, self.written(actions))
        self.assertFalse(any(dbpatroni.GATEWAY in one
                             for one in self.runs(actions)))
        self.assertEqual(yaml.safe_load(self.written(actions)[
            "etc/patroni/main.yml"])["etcd3"]["hosts"][0], f"[{A2}]:2378")

    def test_without_haproxy_patroni_keeps_the_gateways_and_keel_says_so(self):
        """The decision on keel issue 410: haproxy comes with the Patroni
        path only. A copy that is no voter and lacks it still converges
        with the remote gateways, and the last action refuses, so apply
        and keel diff exit with a mismatch that names the package"""
        os.remove(os.path.join(self.root, dbpatroni.HAPROXY_BIN))
        actions = self.actions(self.observe())
        self.assertNotIn(patroniconf.GATEWAY_CONF, self.written(actions))
        self.assertIsInstance(actions[-1], Refuse)
        self.assertIn("apt-get install haproxy", actions[-1].summary)
        self.assertIn("410", actions[-1].summary)
        self.assertEqual(yaml.safe_load(self.written(actions)[
            "etc/patroni/main.yml"])["etcd3"]["hosts"][0], f"[{A2}]:2378")

    def test_a_voter_without_haproxy_needs_no_haproxy(self):
        os.remove(os.path.join(self.root, dbpatroni.HAPROXY_BIN))
        mapping = {**patroni_mapping(self.secret), "name": "a2"}
        actions = self.actions(dbpatroni.observe_patroni(
            self.root, doc_with(mapping, self.secret), True))
        self.assertFalse(any(isinstance(one, Refuse) for one in actions),
                         actions)

    def test_new_etcd_hosts_restart_a_replica_and_not_a_leader(self):
        # an upgrade: Patroni runs with the remote gateways
        os.remove(os.path.join(self.root, dbpatroni.HAPROXY_BIN))
        self.settle(self.actions(self.observe()))
        self.touch(dbpatroni.HAPROXY_BIN)
        self.settle(self.actions(self.observe()))
        before = patroniconf.render(
            patroni_mapping(self.secret), "s3cret", "s3cret", True, [A1])
        self.touch("etc/patroni/main.yml", before)
        restart = ("systemctl", "restart", "patroni@main.service")
        reload = ("systemctl", "reload", "patroni@main.service")
        self.touch("var/lib/keel/role",
                   "role=replica\nreplicates=database\nvip=\n")
        self.assertIn(restart, self.runs(self.actions(self.observe())))
        self.touch("var/lib/keel/role",
                   "role=primary\nreplicates=database\nvip=\n")
        actions = self.actions(self.observe())
        self.assertNotIn(restart, self.runs(actions))
        self.assertIn(reload, self.runs(actions))
        self.assertIn("first apply that finds it a replica",
                      actions[-1].summary)
        self.assertIn(dbpatroni.RESTART_PENDING, self.written(actions))
        os.remove(os.path.join(self.root, "var/lib/keel/role"))
        self.assertNotIn(restart, self.runs(self.actions(self.observe())))
        # a later apply, the file now keel's: the restart still waits
        # while the copy leads, and comes when it is a replica
        self.touch("etc/patroni/main.yml", patroniconf.render(
            patroni_mapping(self.secret), "s3cret", "s3cret", True, [A1],
            local_gateway=True))
        self.touch(dbpatroni.RESTART_PENDING, "x\n")
        self.touch("var/lib/keel/role", "role=primary\n")
        actions = self.actions(self.observe())
        self.assertNotIn(restart, self.runs(actions))
        self.assertIn("still leads", actions[-1].summary)
        self.touch("var/lib/keel/role", "role=replica\n")
        actions = self.actions(self.observe())
        self.assertIn(restart, self.runs(actions))
        self.assertIn(dbpatroni.RESTART_PENDING,
                      [one.path for one in actions
                       if isinstance(one, RemoveFile)])
        os.remove(os.path.join(self.root, dbpatroni.RESTART_PENDING))
        # the same hosts: a reload, as before
        self.touch("etc/patroni/main.yml", patroniconf.render(
            patroni_mapping(self.secret), "old", "old", True, [A1],
            local_gateway=True))
        self.touch("var/lib/keel/role", "role=replica\n")
        self.assertIn(reload, self.runs(self.actions(self.observe())))


def member(name: str, role: str, host: str) -> dict:
    return {"name": name, "role": role, "host": host}


class TestRole(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.doc = doc_with(patroni_mapping())
        self.ran: list = []
        self.alerts: list = []

    def run_cmd(self, argv):
        self.ran.append(argv)
        return None

    def output(self, argv):
        if argv[:2] == ("wg", "show"):
            return f"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\t{A2}/128\nAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=\t{B1}/128\n"
        return ""

    def ask_for(self, own_role: str, members: list):
        def ask(url):
            if url.endswith("/patroni"):
                return {"role": own_role}
            return {"members": members}
        return ask

    def role_file(self) -> str:
        with open(os.path.join(self.root, patronirole.ROLE_FILE)) as fob:
            return fob.read()

    def test_the_leader_carries_the_vip(self):
        problems = patronirole.reconcile(
            self.root, self.doc, self.run_cmd, self.output,
            self.ask_for("primary", [member("a1", "leader", A1)]))
        self.assertEqual(problems, [])
        self.assertIn("role=primary", self.role_file())
        self.assertEqual(self.ran[0][:4], ("ip", "-6", "addr", "replace"))

    def test_a_replica_drops_the_vip_and_routes_it_to_the_leader(self):
        patronirole.reconcile(
            self.root, self.doc, self.run_cmd, self.output,
            self.ask_for("replica", [member("a2", "leader", A2),
                                     member("a1", "replica", A1)]))
        self.assertIn("role=replica", self.role_file())
        self.assertIn(("wg", "set", "wg0", "peer", "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=", "allowed-ips",
                       f"{A2}/128,{VIP}/128"), self.ran)

    def test_no_answer_changes_nothing(self):
        found = patronirole.reconcile(self.root, self.doc, self.run_cmd,
                                      self.output, lambda url: None)
        self.assertIn("does not answer", found[0])
        self.assertEqual(self.ran, [])
        self.assertEqual(patronirole.reconcile(
            self.root, {}, self.run_cmd, self.output, lambda url: None), [])

    def test_a_silent_patroni_drops_the_vip_when_another_copy_leads(self):
        def ask(url):
            if url.endswith("/patroni") or A1 in url:
                return None
            return {"members": [member("a2", "leader", A2)]}
        found = patronirole.reconcile(self.root, self.doc, self.run_cmd,
                                      lambda argv: f"x {VIP}/128 y", ask)
        self.assertIn("a2 leads: the VIP left this node", found)
        self.assertEqual(self.ran[0][:4], ("ip", "-6", "addr", "del"))

    def test_a_silent_patroni_keeps_the_vip_when_nobody_else_leads(self):
        def ask(url):
            if url.endswith("/patroni") or A1 in url:
                return None
            return {"members": [member("a1", "leader", A1)]}
        found = patronirole.reconcile(self.root, self.doc, self.run_cmd,
                                      self.output, ask)
        self.assertIn("no other copy names a leader: no change", found)
        self.assertEqual(self.ran, [])
        doc = copy.deepcopy(self.doc)
        del doc["database"]["server"]["replication"]["patroni"]["vip"]
        self.assertEqual(len(patronirole.reconcile(
            self.root, doc, self.run_cmd, self.output, ask)), 1)

    def test_no_vip_writes_the_role_file_only(self):
        doc = copy.deepcopy(self.doc)
        del doc["database"]["server"]["replication"]["patroni"]["vip"]
        patronirole.reconcile(self.root, doc, self.run_cmd, self.output,
                              self.ask_for("replica", []))
        self.assertEqual(self.ran, [])
        self.assertIn("role=replica", self.role_file())

    def test_commit_states(self):
        patroni = patroni_mapping()
        state = patronirole.commit_state
        self.assertIsNone(state(patroni, None))
        self.assertEqual(state(patroni, {"members": [
            member("a1", "leader", A1), member("a2", "quorum_standby", A2),
            member("b1", "quorum_standby", B1)]}), patronirole.OK)
        self.assertEqual(state(patroni, {"members": [
            member("a1", "leader", A1),
            member("a2", "quorum_standby", A2)]}), patronirole.FALLBACK)
        self.assertEqual(state(patroni, {"members": [
            member("a1", "leader", A1)]}), patronirole.STOPPED)

    def alert(self, title, text):
        self.alerts.append(title)
        return True

    def test_the_fallback_is_alerted_once_repeated_and_ended(self):
        patroni = patroni_mapping()
        fallback = {"members": [member("a1", "leader", A1),
                                member("a2", "quorum_standby", A2)]}
        both = {"members": fallback["members"]
                + [member("b1", "quorum_standby", B1)]}
        check = lambda cluster, now: patronirole.alert_commit(  # noqa
            self.root, patroni, cluster, self.alert, now)
        self.assertEqual(check(both, 0), patronirole.OK)
        check(fallback, 90)
        check(fallback, 100)
        check(fallback, 200)
        check(fallback, 100 + patronirole.REPEAT_S + 1)
        check(both, 4990)
        check(both, 5000)
        check(both, 6000)
        self.assertEqual(len(self.alerts), 3, self.alerts)
        self.assertIn("one centre only", self.alerts[0])
        self.assertIn("other centre again", self.alerts[2])
        stopped = {"members": [member("a1", "leader", A1)]}
        check(stopped, 7000)
        self.assertEqual(len(self.alerts), 3, "one run is not enough")
        check(stopped, 7030)
        self.assertIn("one copy", self.alerts[-1])

    def test_only_the_leader_alerts(self):
        patroni = patroni_mapping()
        patroni["name"] = "a2"
        found = patronirole.alert_commit(
            self.root, patroni, {"members": [member("a1", "leader", A1)]},
            self.alert, 0)
        self.assertEqual(found, patronirole.STOPPED)
        self.assertEqual(self.alerts, [])

    def test_watch_reports_and_counts_problems(self):
        out: list = []
        code = patronirole.watch(
            self.root, self.doc, out.append, self.alert, self.run_cmd,
            self.output, self.ask_for("primary", [
                member("a1", "leader", A1),
                member("b1", "quorum_standby", B1)]))
        self.assertEqual(code, 0)
        self.assertIn("both-centres", out[0])
        code = patronirole.watch(self.root, self.doc, out.append, self.alert,
                                 self.run_cmd, self.output, lambda url: None)
        self.assertEqual(code, 1)

    def test_dbwatch_hands_a_patroni_copy_to_patronirole(self):
        node = mock.Mock()
        node.return_value.document.return_value = self.doc
        with mock.patch.object(dbwatch, "Node", node), \
                mock.patch.object(patronirole, "watch",
                                  return_value=0) as watch:
            code = dbwatch.watch(self.root, "spec", print, print)
        self.assertEqual(code, 0)
        title_alert = watch.call_args.args[3]
        with mock.patch("keel.monitor.alerting.alert",
                        return_value=True) as sent:
            self.assertTrue(title_alert("t", "x"))
        self.assertEqual(sent.call_args.args[2], "t")


class TestFetch(unittest.TestCase):
    def test_answers(self):
        class Answer:
            def __init__(self, body):
                self.body = body

            def read(self):
                return self.body

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False
        import urllib.error
        import urllib.request
        with mock.patch.object(urllib.request, "urlopen") as urlopen:
            urlopen.return_value = Answer(b'{"role": "primary"}')
            self.assertEqual(patronirole.fetch("http://[::1]:8008/patroni"), {"role": "primary"})
            urlopen.return_value = Answer(b"[1]")
            self.assertIsNone(patronirole.fetch("http://[::1]:8008/patroni"))
            urlopen.return_value = Answer(b"not json")
            self.assertIsNone(patronirole.fetch("http://[::1]:8008/patroni"))
            error = urllib.error.HTTPError("u", 503, "x", {}, None)
            error.read = lambda: b'{"role": "replica"}'
            urlopen.side_effect = error
            self.assertEqual(patronirole.fetch("http://[::1]:8008/patroni"), {"role": "replica"})
            urlopen.side_effect = OSError
            self.assertIsNone(patronirole.fetch("http://[::1]:8008/patroni"))
        self.assertIsNone(patronirole.fetch("file:///etc/passwd"))

    def test_a_broken_state_file_reads_as_empty(self):
        root = tempfile.mkdtemp()
        path = os.path.join(root, patronirole.STATE)
        os.makedirs(os.path.dirname(path))
        for text in ("{", "[1]"):
            with open(path, "w") as fob:
                fob.write(text)
            self.assertEqual(patronirole._read_state(root), {})


class TestCallback(unittest.TestCase):
    def call(self, *args):
        directory = tempfile.mkdtemp()
        done = subprocess.run(["sh", CALLBACK, *args], capture_output=True,
                              text=True, env={**os.environ,
                                              "KEEL_PATRONI_ROLE_DIR":
                                              directory})
        return done, directory

    def test_the_role_is_written_for_root_to_read(self):
        done, directory = self.call("on_role_change", "primary", "main")
        self.assertEqual(done.returncode, 0, done.stderr)
        with open(os.path.join(directory, "main.role")) as fob:
            self.assertTrue(fob.read().startswith("primary "))

    def test_a_bad_scope_or_role_is_refused(self):
        self.assertEqual(self.call("x", "primary", "../etc")[0].returncode, 2)
        self.assertEqual(self.call("x", "pri mary", "main")[0].returncode, 2)


class TestGateway(unittest.TestCase):
    def test_the_gateway_on_its_own_listener_only_for_patroni(self):
        cluster = mock.Mock()
        cluster.addresses.return_value = [A2]
        cluster.state, cluster.token = "new", "t"
        off = etcdconf.environment(A2, cluster, False)
        self.assertIn("ETCD_ENABLE_GRPC_GATEWAY=false", off)
        self.assertNotIn("LISTEN_CLIENT_HTTP_URLS", off)
        on = etcdconf.environment(A2, cluster, False, gateway=True)
        self.assertIn("ETCD_ENABLE_GRPC_GATEWAY=true", on)
        self.assertIn(f"ETCD_LISTEN_CLIENT_HTTP_URLS=https://[{A2}]:2378,"
                      "https://[::1]:2378", on)

    def test_observe_etcd_asks_for_the_gateway_on_a_patroni_node(self):
        from keel.inspect.tree import Tree
        from keel.system import etcd
        root = tempfile.mkdtemp()
        doc = doc_with(patroni_mapping())
        self.assertTrue(etcd.observe_etcd(Tree(root), doc).gateway)
        self.assertFalse(etcd.observe_etcd(Tree(root), {}).gateway)


class TestCommand(unittest.TestCase):
    def test_patroni_role_runs_reconcile(self):
        from keel import commands
        import argparse
        args = argparse.Namespace(root=tempfile.mkdtemp(), spec="spec")
        node = mock.Mock()
        node.return_value.document.return_value = {}
        with mock.patch("keel.mesh.node.Node", node):
            self.assertEqual(commands.database_patroni_role(args), 0)
        with mock.patch("keel.mesh.node.Node", node), \
                mock.patch.object(patronirole, "reconcile",
                                  return_value=["bad"]):
            self.assertNotEqual(commands.database_patroni_role(args), 0)
        from keel.mesh.node import NodeError
        node.return_value.document.side_effect = NodeError("x")
        with mock.patch("keel.mesh.node.Node", node):
            self.assertNotEqual(commands.database_patroni_role(args), 0)

    def test_the_parser_knows_patroni_role(self):
        from keel import cli
        parsed = cli.build_parser().parse_args(
            ["database", "patroni-role", "--root", "/tmp/x"])
        self.assertEqual(parsed.handler,
                         "keel.commands.database_patroni_role")


class TestStateAndPlan(unittest.TestCase):
    def test_keel_observes_no_server_for_a_patroni_database(self):
        from keel.system import dbstate
        root = tempfile.mkdtemp()
        self.assertIsNone(dbstate.observe_database(
            root, doc_with(patroni_mapping())))

    def test_the_system_plan_holds_patroni_s_step(self):
        import importlib
        planner = importlib.import_module("keel.system.plan")
        state = mock.Mock(patroni="P")
        with mock.patch.object(planner, "plan_patroni",
                               return_value=[]) as plan_patroni:
            try:
                planner.plan({}, state)
            except Exception:  # the mock state fails later phases
                pass
        plan_patroni.assert_called_once_with("P", None)


if __name__ == "__main__":
    unittest.main()
