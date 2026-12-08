# Copyright (c) 2026 KeelLinux maintainers
"""apply --system: the object_store step (decision 0103)

The step writes the node key before the first start of Garage, the
secret copy, /etc/garage.toml and the local endpoint, then starts or
restarts garage.service. It is the last step, after the overlay, and
the appliance step only enables garage.service.
"""

import dataclasses
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from keel.diff.report import DRIFT, SAME, UNKNOWN
from keel.diff.store import object_store_fields
from keel.inspect.monitor import Cycle
from keel.inspect.tree import File
from keel.inspect.units import UnitState
from keel.system import garage, objectstore
from keel.system.actions import InstallNginxFile, MakeDir, Note, Refuse, \
    Run, WriteFile
from keel.system.appliance import plan_overlay
from keel.system.appstate import MANIFEST_MONIT, ApplianceState
from keel.system.effects import Effects
from keel.system.objectstore import observe_store, plan_object_store

SECRET = "0f" * 32
OWN = "fd1e:f93c:cc96::1"
LIVE = frozenset(("systemctl", "nginx"))
PEERS = [{"address": "fd1e:f93c:cc96::2", "zone": "br2", "capacity": "2T"},
         {"address": "fd1e:f93c:cc96::3", "zone": "z3", "capacity": "2T"}]
PASSWD = ("root:x:0:0:root:/root:/bin/bash\n"
          f"garage:x:{os.getuid()}:{os.getgid()}::/var/lib/garage:"
          "/usr/sbin/nologin\n")


class StoreCase(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        self.secret = os.path.join(self.root, "garage-rpc")
        self.put("garage-rpc", SECRET + "\n", 0o600)
        self.put("etc/passwd", PASSWD)
        os.makedirs(self.at("etc/nginx/conf.d"))

    def at(self, relative: str) -> str:
        return os.path.join(self.root, relative)

    def put(self, relative: str, text, mode=0o644) -> None:
        os.makedirs(os.path.dirname(self.at(relative)), exist_ok=True)
        with open(self.at(relative), "wb" if isinstance(text, bytes)
                  else "w") as fob:
            fob.write(text)
        os.chmod(self.at(relative), mode)

    def doc(self, garage_state="enabled", section=True) -> dict:
        found = {"version": 1,
                 "installation": {"mode": "cloud_advanced"},
                 "overlays": {"garage": garage_state},
                 "network": {"overlay": {"wireguard": {
                     "address": f"{OWN}/64"}}}}
        if section:
            found["object_store"] = {
                "zone": "br1", "capacity": "2T",
                "rpc_secret": {"file": self.secret}, "peers": PEERS}
        return found

    def state(self, running=False, **changes):
        unit = UnitState(garage.UNIT, "enabled",
                         "active" if running else "inactive")
        with mock.patch.object(objectstore, "read_units",
                               return_value={garage.UNIT: unit}):
            found = observe_store(self.root, self.doc(), True)
        return dataclasses.replace(found, **changes)

    def plan(self, running=False, live=True, available=LIVE, **changes):
        steps = plan_object_store(self.state(running, **changes), live,
                                  available)
        self.assertEqual([step.field for step in steps], ["object_store"])
        return steps[0].actions

    def apply(self, actions) -> None:
        effects = Effects(self.root)
        for action in actions:
            if not isinstance(action, (Note, Run)):
                with mock.patch.object(effects, "run", return_value=None):
                    self.assertIsNone(effects.apply(action))


class TestObserve(StoreCase):
    def test_no_store_without_the_section_or_the_overlay(self):
        self.assertIsNone(observe_store(self.root, self.doc(section=False),
                                        False))
        self.assertIsNone(observe_store(self.root,
                                        self.doc(garage_state="disabled"),
                                        False))
        self.assertIsNone(plan_object_store(None, True, LIVE) or None)

    def test_the_node_ids_of_the_peers_are_derived(self):
        state = self.state()
        secret = bytes.fromhex(SECRET)
        self.assertEqual(state.node_key, garage.node_key(
            garage.node_seed(secret, OWN)))
        self.assertEqual(state.peer_ids[0], (
            "fd1e:f93c:cc96::2", garage.public_key(garage.node_seed(
                secret, "fd1e:f93c:cc96::2")).hex()))
        self.assertTrue(state.user and state.nginx)
        self.assertEqual(state.missing_dirs,
                         (garage.HOME, garage.META, garage.DATA))

    def test_under_a_root_the_unit_is_read_off_the_links(self):
        found = observe_store(self.root, self.doc(), False)
        self.assertFalse(found.unit.is_running)

    def test_a_secret_that_is_missing_or_not_hex_is_refused(self):
        os.remove(self.secret)
        self.assertEqual(self.plan(), (Refuse(
            f"rpc_secret: {self.secret}: secret file not found"),))
        self.put("garage-rpc", "short\n", 0o600)
        self.assertEqual(self.plan(), (Refuse(
            f"rpc_secret: {self.secret}: must hold 64 hexadecimal"
            " characters, as openssl rand -hex 32 writes them"),))

    def test_openssl_that_fails(self):
        with mock.patch.object(garage, "public_key",
                               side_effect=garage.GarageKeyError("gone")):
            self.assertEqual(self.plan(), (Refuse("the node keys: gone"),))


class TestPlan(StoreCase):
    def test_the_first_apply_writes_everything_then_starts_garage(self):
        actions = self.plan()
        kinds = [(type(action).__name__, getattr(action, "path", None)
                  or getattr(action, "argv", None)) for action in actions]
        self.assertEqual(kinds, [
            ("MakeDir", garage.HOME), ("MakeDir", garage.META),
            ("MakeDir", garage.DATA),
            ("WriteFile", garage.NODE_KEY), ("WriteFile", garage.NODE_PUB),
            ("WriteFile", garage.SECRET_COPY), ("WriteFile", garage.CONFIG),
            ("InstallNginxFile", garage.ENDPOINT),
            ("Run", ("systemctl", "reload", "nginx.service")),
            ("Run", ("systemctl", "start", garage.UNIT))])
        key = actions[3]
        self.assertEqual((key.mode, key.owner), (0o600, garage.USER))
        self.assertNotIn(SECRET, key.describe())
        self.assertNotIn(SECRET, actions[5].describe())

    def test_the_files_written_give_an_unchanged_step(self):
        self.apply(self.plan())
        with open(self.at(garage.NODE_KEY), "rb") as fob:
            self.assertEqual(len(fob.read()), 64)
        self.assertEqual(os.stat(self.at(garage.NODE_KEY)).st_mode & 0o777,
                         0o600)
        self.assertEqual(os.stat(self.at(garage.SECRET_COPY)).st_mode
                         & 0o777, 0o600)
        self.assertEqual(self.plan(running=True), (Note(
            "unchanged (/etc/garage.toml, the node key and"
            " garage.service)"),))

    def test_a_changed_configuration_restarts_garage(self):
        self.apply(self.plan())
        self.put(garage.CONFIG, "old\n")
        actions = self.plan(running=True)
        self.assertEqual([getattr(one, "argv", None) for one in actions],
                         [None, ("systemctl", "restart", garage.UNIT)])

    def test_a_changed_endpoint_reloads_nginx_only(self):
        self.apply(self.plan())
        self.put(garage.ENDPOINT, "old\n")
        actions = self.plan(running=True)
        self.assertEqual([getattr(one, "argv", None) for one in actions],
                         [None, ("systemctl", "reload", "nginx.service")])

    def test_under_a_root_nothing_runs(self):
        actions = self.plan(live=False)
        self.assertFalse([one for one in actions if isinstance(one, Run)])
        self.assertTrue(all(isinstance(one, (MakeDir, WriteFile))
                            for one in actions))

    def test_no_nginx_or_no_systemctl(self):
        actions = self.plan(available=frozenset(("systemctl",)))
        self.assertIn(Note("nginx or systemctl not found: Nginx reads the"
                           " endpoint at its next start"), actions)
        self.assertFalse([one for one in self.plan(available=frozenset())
                          if isinstance(one, Run)])

    def test_a_node_with_no_nginx_has_no_endpoint(self):
        os.rmdir(self.at("etc/nginx/conf.d"))
        actions = self.plan()
        self.assertIn(Note("no /etc/nginx/conf.d: no local endpoint on this"
                           " node, which serves no application"), actions)
        self.assertNotIn(garage.ENDPOINT,
                         [getattr(one, "path", None) for one in actions])

    def test_no_garage_user(self):
        self.put("etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
        self.assertEqual(self.plan(), (Refuse(
            "there is no garage user: keel-overlay-garage makes it and owns"
            " garage.service; install it, then apply again"),))


class TestNginxFile(StoreCase):
    def install(self, problem):
        effects = Effects(self.root)
        action = InstallNginxFile(garage.ENDPOINT, "new\n", "write it")
        self.assertIn("nginx -t", action.describe())
        with mock.patch.object(effects, "run",
                               return_value=problem) as ran:
            said = effects.apply(action)
        ran.assert_called_once_with(("nginx", "-t"))
        return said

    def read(self):
        with open(self.at(garage.ENDPOINT)) as fob:
            return fob.read()

    def test_a_file_nginx_accepts_stays(self):
        self.assertIsNone(self.install(None))
        self.assertEqual(self.read(), "new\n")
        self.assertEqual(os.stat(self.at(garage.ENDPOINT)).st_mode & 0o777,
                         0o644)

    def test_a_refused_new_file_is_removed(self):
        said = self.install("nginx exited 1: unknown directive coraza")
        self.assertEqual(said, (
            "nginx -t refused /etc/nginx/conf.d/keel-garage-endpoint.conf,"
            " which is put back as it was: nginx exited 1: unknown"
            " directive coraza"))
        self.assertFalse(os.path.exists(self.at(garage.ENDPOINT)))

    def test_a_refused_change_puts_the_old_file_back(self):
        self.put(garage.ENDPOINT, "old\n")
        self.assertIsNotNone(self.install("nginx exited 1"))
        self.assertEqual(self.read(), "old\n")


class TestNodeKey(StoreCase):
    def test_a_random_key_of_a_node_that_never_ran_is_replaced(self):
        self.put(garage.NODE_KEY, b"\1" * 64, 0o600)
        self.put(garage.NODE_PUB, b"\1" * 32)
        paths = [getattr(one, "path", None) for one in self.plan()]
        self.assertIn(garage.NODE_KEY, paths)
        self.assertIn(garage.NODE_PUB, paths)

    def test_another_key_of_a_node_that_ran_is_refused(self):
        self.put(garage.NODE_KEY, b"\1" * 64, 0o600)
        self.put(f"{garage.META}/db.sqlite", b"")
        actions = self.plan()
        self.assertEqual(len(actions), 1)
        self.assertIsInstance(actions[0], Refuse)
        self.assertIn("Garage ran on this node", actions[0].summary)

    def test_only_the_public_half_missing(self):
        self.apply(self.plan())
        os.remove(self.at(garage.NODE_PUB))
        actions = self.plan(running=True)
        self.assertEqual([getattr(one, "path", None) for one in actions],
                         [garage.NODE_PUB])


class TestDiff(StoreCase):
    def fields(self):
        return object_store_fields(self.doc(), self.root, False)

    def test_no_rows_without_a_store(self):
        self.assertEqual(object_store_fields(self.doc(section=False),
                                             self.root, False), [])

    def test_drift_until_the_files_are_written_then_the_same(self):
        found = self.fields()
        self.assertEqual(found[0].status, DRIFT)
        self.assertIn("/etc/garage.toml", found[0].note)
        self.assertNotIn(SECRET, found[0].line())
        self.apply(self.plan(live=False))
        self.assertEqual(self.fields()[0].status, SAME)

    def test_a_refusal_is_unknown(self):
        os.remove(self.secret)
        found = self.fields()
        self.assertEqual(found[0].status, UNKNOWN)
        self.assertIn("secret file not found", found[0].reason)


class TestOrder(unittest.TestCase):
    def test_the_store_is_the_last_step_of_the_plan(self):
        with open(sys.modules["keel.system.plan"].__file__) as fob:
            text = fob.read()
        self.assertLess(text.index("plan_overlay(state.overlay"),
                        text.index("plan_object_store(state.store"))

    def test_the_appliance_step_enables_garage_and_never_starts_it(self):
        unit = garage.UNIT
        state = ApplianceState(
            resolved=None, problems=(),
            units={unit: UnitState(unit, "disabled", "inactive")},
            monit_file=File("/r/" + MANIFEST_MONIT, problem="not present"),
            monit_link=None, monit_link_present=False,
            cycle=Cycle(30, "set daemon 30"), crowdsec=None, root="/")
        step = plan_overlay("garage", "enabled", (unit,), state, True,
                            frozenset(("systemctl",)))
        self.assertEqual([one.argv for one in step.actions
                          if isinstance(one, Run)],
                         [("systemctl", "enable", unit)])


if __name__ == "__main__":
    unittest.main()
