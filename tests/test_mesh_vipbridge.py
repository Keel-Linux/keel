# Copyright (c) 2026 KeelLinux maintainers
"""keel-vip.service split as keel#75 splits an invite: the root helper
and the unprivileged controller over their unix socket, in one process
(keel.mesh.vipbridge); the units themselves run in the netns test"""

import json
import os
import socket
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from unittest import mock

from vip_helpers import KEYS, MESH, VIP, Pair, address

from keel import exits
from keel.mesh import bridge, etcdstate, vipbridge, vipetcd, vipnode
from keel.mesh.bridge import BridgeError
from keel.mesh.channel import pem_fds
from keel.mesh.vipnode import VipError

NOW = datetime.now(timezone.utc)


class Recorder:
    def __init__(self):
        self.calls = []

    def __call__(self, argv):
        self.calls.append(argv)


class TestTheRootSide(Pair):
    def ask(self, ops, **message) -> dict:
        return vipbridge.answered(ops, json.dumps(message).encode())

    def test_every_operation_and_what_is_refused(self):
        self.nodes()
        ops = vipetcd.Ops(self.all[0])
        facts = self.ask(ops, op="facts")["ok"]
        self.assertEqual((facts["own_key"], facts["vip"]), (KEYS[0], VIP))
        self.assertEqual(self.ask(ops, op="held"), {"ok": []})
        signed = self.ask(ops, op="sign", vip=VIP, epoch=1)["ok"]
        self.assertIsNone(self.ask(ops, op="hold", raw=signed,
                                   lease="5")["ok"])
        held = self.ask(ops, op="held")["ok"]
        self.assertEqual(vipbridge.held_of(held[0]).lease, "5")
        self.assertIs(self.ask(ops, op="carried", vip=VIP)["ok"], False)
        self.assertIs(self.ask(ops, op="carry", vip=VIP, age=1.0)["ok"],
                      True)
        self.assertIsNone(self.ask(ops, op="drop", vip=VIP, fence=False,
                                   why="x")["ok"])
        self.assertIsNone(self.ask(ops, op="take", raw=signed)["ok"])
        # what the controller may not have
        self.assertIn("error", self.ask(ops, op="sign", vip=VIP, epoch=1))
        self.assertIn("error", self.ask(ops, op="nonsense"))
        self.assertIn("error", vipbridge.answered(ops, b"{"))
        self.assertIn("error", self.ask(ops, op="take", raw="!!"))
        self.assertIs(self.ask(ops, op="carry", vip=VIP, age=60.0)["ok"],
                      False)

    def test_the_doubt_of_the_lease_is_marked_and_cleared(self):
        """keel#195: the controller says when its lease has no renewal
        the majority confirmed for DOUBT s, and when it has one again;
        the root half marks it in the VIP's state directory, and refuses
        anything that is not a VIP"""
        from keel.mesh import vip as vipstate
        self.nodes()
        ops = vipetcd.Ops(self.all[0])
        root = self.all[0].root
        self.assertIsNone(self.ask(ops, op="doubt", vip=VIP, on=True)["ok"])
        self.assertTrue(vipstate.unconfirmed(root, VIP))
        self.assertIsNone(self.ask(ops, op="doubt", vip=VIP, on=False)["ok"])
        self.assertFalse(vipstate.unconfirmed(root, VIP))
        self.assertIn("error", self.ask(ops, op="doubt", vip="../../etc/x",
                                        on=True))
        # only this node's own VIP
        self.assertIn("error", self.ask(ops, op="doubt",
                                        vip="fd00:6b65:1::ffff:9", on=True))
        self.assertFalse(os.path.exists(os.path.join(root, "etc/x")))


class TestTheBridge(Pair):
    def test_the_controller_asks_the_root_side_over_its_socket(self):
        self.nodes()
        ours, theirs = socket.socketpair()
        self.addCleanup(ours.close)
        stop = threading.Event()
        ops = vipetcd.Ops(self.all[0])

        def root_side():
            with theirs:
                while (data := bridge.line(theirs)) is not None:
                    bridge.send(theirs, vipbridge.answered(ops, data))
        server = threading.Thread(target=root_side)
        server.start()
        remote = vipbridge.Remote(ours, stop)
        self.assertEqual(remote.facts().own_key, KEYS[0])
        made = remote.sign(VIP, 1)
        remote.hold(made.raw, "5")
        self.assertEqual(remote.held()[0].holder, KEYS[0])
        self.assertTrue(remote.carry(VIP, 1.0))
        self.assertTrue(remote.carried(VIP))
        remote.drop(VIP, True, "a test")
        self.assertIsNone(remote.take(made.raw))
        with self.assertRaises(VipError):
            remote.sign(VIP, 1)
        ours.shutdown(socket.SHUT_WR)
        server.join(10)
        with self.assertRaisesRegex(VipError, "gone"):
            remote.facts()
        self.assertTrue(stop.is_set())

    def test_a_socket_that_fails(self):
        ours, theirs = socket.socketpair()
        theirs.close()
        ours.close()
        stop = threading.Event()
        with self.assertRaisesRegex(VipError, "gone"):
            vipbridge.Remote(ours, stop).facts()


def connect(path: str) -> socket.socket:
    """A plain client of the helper's socket, retried until it binds"""
    for _ in range(200):
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            client.connect(vipbridge.address_of(path))
            return client
        except OSError:
            client.close()
            time.sleep(0.02)
    raise AssertionError(f"nothing at {path}")


class Started:
    """The controller's unit, as serve sees it; `trust` says which of the
    peers that connect are its MainPID"""

    def __init__(self, trust=(True,)):
        self.trust = list(trust)
        self.stopped = False

    def trusted(self, pid, uid):
        return self.trust.pop(0) if self.trust else True

    def stop(self):
        self.stopped = True


class TestServeAndControl(Pair):
    def setUp(self):
        super().setUp()
        self.nodes()
        here = self.all[0]
        etcdstate.make_root(here.root, MESH.hex(), address(0))
        self.run_dir = tempfile.mkdtemp(prefix="vb-", dir="/var/tmp")
        self.addCleanup(lambda: os.path.exists(self.run_dir) and
                        __import__("shutil").rmtree(self.run_dir))

    def controller(self, got: dict, where: str) -> None:
        with connect(where) as sock:
            message, fds, _, _ = socket.recv_fds(sock, 65536, 3)
            got["endpoint"] = json.loads(message)["endpoint"]
            got["fds"] = len(fds)
            got["tls"] = vipbridge.held_files(fds)
            with open(got["tls"].certificate) as fob:
                got["certificate"] = fob.read()
            for one in fds:
                os.close(one)
            got["facts"] = vipbridge.Remote(sock, threading.Event()).facts()

    def serve(self, here, started: Started, got: dict, path=None) -> int:
        threads = []

        def start(where):
            got["where"] = where
            thread = threading.Thread(target=self.controller,
                                      args=(got, where))
            thread.start()
            threads.append(thread)
            return started
        code = vipbridge.serve(here, threading.Event(), start=start,
                               path=path)
        for thread in threads:
            thread.join(10)
        return code

    def test_serve_hands_the_credentials_and_answers(self):
        here = self.all[0]
        vipnode.hold(here, vipnode.signed_claim(here, VIP, 1), True)
        self.assertTrue(self.carried(0))
        started, got = Started(), {}
        self.assertEqual(self.serve(here, started, got), exits.OK)
        self.assertEqual(got["fds"], 3)
        self.assertEqual(got["certificate"], etcdstate.read(
            here.root, etcdstate.MEMBER_CERT))
        self.assertEqual(len(got["tls"].fds), 3)
        self.assertTrue(got["tls"].key.startswith("/proc/self/fd/"))
        self.assertEqual(got["facts"].vip, VIP)
        self.assertIn("[::1]", got["endpoint"])
        self.assertTrue(got["where"].startswith("@keel-vip-"))
        self.assertEqual(len(got["where"]), len("@keel-vip-") + 32)
        self.assertTrue(started.stopped)
        # whatever ends it, the VIP is dropped
        self.assertFalse(self.carried(0))

    def test_the_old_fixed_name_taken_by_another_process(self):
        """someone sits on @keel-vip-control: the helper binds its own
        fresh name first, and the controller still reaches it"""
        squatter = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(squatter.close)
        squatter.bind(vipbridge.address_of(f"@{vipbridge.UNIT}"))
        squatter.listen(1)
        got = {}
        self.assertEqual(self.serve(self.all[0], Started(), got), exits.OK)
        self.assertEqual(got["facts"].vip, VIP)
        self.assertNotEqual(got["where"], f"@{vipbridge.UNIT}")

    def test_a_peer_that_is_not_the_controller_is_dropped(self):
        here = self.all[0]
        name = vipbridge.fresh_name()
        got = {}
        with vipbridge.bound(name) as server:
            stranger = connect(name)
            thread = threading.Thread(target=self.controller,
                                      args=(got, name))
            thread.start()
            with vipbridge.accepted(server, Started((False, True)),
                                    here.err) as conn:
                with pem_fds(*vipbridge.credentials(here.root)) as fds:
                    socket.send_fds(conn, [b'{"endpoint": "x"}\n'], fds)
                data = bridge.line(conn)
                bridge.send(conn, vipbridge.answered(vipetcd.Ops(here),
                                                     data))
            thread.join(10)
            stranger.close()
        self.assertIn("is not the controller", self.text(0))
        self.assertEqual(got["facts"].vip, VIP)
        with vipbridge.bound(vipbridge.fresh_name()) as server, \
                self.assertRaises(BridgeError):
            vipbridge.accepted(server, Started(), here.err, wait=0.1)

    def test_serve_without_credentials_or_a_controller(self):
        said = self.said[1]
        self.assertEqual(vipbridge.serve(self.all[1], threading.Event()),
                         exits.APPLY_FAILED)
        self.assertIn("no etcd client certificate", said[-1])

        def failing(where):
            raise BridgeError("systemd-run: no")
        self.assertEqual(vipbridge.serve(self.all[0], threading.Event(),
                                         start=failing),
                         exits.APPLY_FAILED)
        self.assertIn("the controller stopped", self.text(0))

    def test_renewed_credentials_written_into_the_controller_s_memfds(self):
        """keel#83: a renewal or keel mesh etcd reissue changes the
        member's certificate; the controller's next call reads the new
        one from the same descriptors"""
        here = self.all[0]
        texts = vipbridge.credentials(here.root)
        before = vipbridge.stamps(here.root)
        with pem_fds(*texts) as fds:
            tls = vipbridge.held_files(fds)
            renewed = texts[1].replace("A", "B", 1)
            etcdstate.write(here.root, etcdstate.MEMBER_CERT, renewed)
            self.assertNotEqual(vipbridge.stamps(here.root), before)
            self.assertTrue(vipbridge.refreshed(here.root, fds, here.err))
            with open(tls.certificate) as fob:
                self.assertEqual(fob.read(), renewed)
            # shorter: cut to its length
            etcdstate.write(here.root, etcdstate.MEMBER_CERT, "short\n")
            vipbridge.refreshed(here.root, fds, here.err)
            with open(tls.certificate) as fob:
                self.assertEqual(fob.read(), "short\n")
            os.remove(os.path.join(here.root, etcdstate.MEMBER_KEY))
            self.assertFalse(vipbridge.refreshed(here.root, fds, here.err))
            self.assertIsNone(vipbridge.stamps(here.root)[2])
            with self.assertRaisesRegex(ValueError, "not 3"):
                vipbridge.held_files(fds[:2])
        empty = os.memfd_create("x")
        self.addCleanup(os.close, empty)
        with self.assertRaisesRegex(ValueError, "empty"):
            vipbridge.held_files([empty, empty, empty])
        self.assertIn("credentials renewed", self.text(0))

    def test_serve_renews_the_credentials_between_messages(self):
        here = self.all[0]
        seen = []

        def controller(got, where):
            with connect(where) as sock:
                message, fds, _, _ = socket.recv_fds(sock, 65536, 3)
                tls = vipbridge.held_files(fds)
                remote = vipbridge.Remote(sock, threading.Event())
                remote.facts()
                etcdstate.write(here.root, etcdstate.MEMBER_CERT,
                                "renewed\n")
                remote.facts()
                with open(tls.certificate) as fob:
                    seen.append(fob.read())
                for one in fds:
                    os.close(one)
        threads = []

        def start(where):
            thread = threading.Thread(target=controller, args=({}, where))
            thread.start()
            threads.append(thread)
            return Started()
        vipbridge.serve(here, threading.Event(), start=start)
        for thread in threads:
            thread.join(10)
        self.assertEqual(seen, ["renewed\n"])

    def test_control_refuses_capabilities_and_bad_parameters(self):
        status = os.path.join(self.run_dir, "status")
        with open(status, "w") as fob:
            fob.write("CapEff:\t0000000000001000\n")
        said: list[str] = []
        self.assertEqual(vipbridge.control("@x", said.append, status),
                         exits.APPLY_FAILED)
        self.assertIn("without capabilities", said[0])
        with open(status, "w") as fob:
            fob.write("CapEff:\t0000000000000000\n")
        with mock.patch.object(vipbridge, "connected_to_helper",
                               return_value=None):
            self.assertEqual(vipbridge.control("@x", said.append, status),
                             exits.APPLY_FAILED)
        self.assertIn("no root helper", said[-1])
        ours, theirs = socket.socketpair()
        theirs.sendall(b"not json\n")
        theirs.close()
        with mock.patch.object(vipbridge, "connected_to_helper",
                               return_value=ours):
            self.assertEqual(vipbridge.control("@x", said.append, status),
                             exits.APPLY_FAILED)
        self.assertIn("nothing the controller can use", said[-1])

    def test_control_runs_the_controller_until_the_root_side_goes(self):
        status = os.path.join(self.run_dir, "status")
        with open(status, "w") as fob:
            fob.write("CapEff:\t0000000000000000\n")
        here = self.all[0]
        ours, theirs = socket.socketpair()
        texts = vipbridge.credentials(here.root)
        from keel.mesh.channel import pem_fds
        with pem_fds(*texts) as fds:
            socket.send_fds(theirs, [b'{"endpoint": "https://[::1]:9"}\n'],
                            fds)
        ops = vipetcd.Ops(here)

        def root_side():
            with theirs:
                for _ in range(2):
                    data = bridge.line(theirs)
                    if data is None:
                        return
                    bridge.send(theirs, vipbridge.answered(ops, data))
        server = threading.Thread(target=root_side)
        server.start()
        said: list[str] = []
        with mock.patch.object(vipbridge, "connected_to_helper",
                               return_value=ours), \
                mock.patch.object(vipetcd, "TICK", 0.05), \
                mock.patch.object(vipetcd, "HOLD_TICK", 0.05):
            self.assertEqual(vipbridge.control("@x", said.append, status),
                             exits.OK)
        server.join(10)
        self.assertIn("without capabilities", said[0])
        self.assertTrue(any("root side is gone" in one for one in said))


class TestTheUnit(Pair):
    def test_the_controller_s_unit(self):
        run = Recorder()
        with mock.patch.dict(os.environ, {"PYTHONPATH": "/opt/keel"}):
            found = vipbridge.start_unit("@keel-vip-ab", run,
                                         lambda argv: "")
        argv = run.calls[-1]
        self.assertEqual(run.calls[0], ("systemctl", "stop", vipbridge.UNIT))
        self.assertFalse(any("DynamicUser" in one for one in argv))
        for one in ("--property=User=_keel-vip",
                    "--property=RemoveIPC=yes",
                    "--property=CapabilityBoundingSet=",
                    f"--property=NetworkNamespacePath=/proc/{os.getpid()}"
                    "/ns/net", "--setenv=PYTHONPATH=/opt/keel"):
            self.assertIn(one, argv)
        self.assertEqual(argv[-3:], ("vip", "control", "@keel-vip-ab"))
        self.assertEqual(found.name, vipbridge.UNIT)
        failing = Recorder()
        with self.assertRaises(BridgeError):
            vipbridge.start_unit("/x", lambda argv: failing(argv) or (
                "no" if argv[0] == "systemd-run" else None),
                lambda argv: "")
        self.assertEqual(vipbridge.unit_name("/"), vipbridge.UNIT)
        self.assertTrue(vipbridge.unit_name("/r").startswith(
            "keel-vip-control-"))
        self.assertNotEqual(vipbridge.fresh_name(), vipbridge.fresh_name())

    def test_the_hold_stops_before_the_controller(self):
        # keel#383, D1: at a shutdown the controller stopped before the
        # hold of the files ended, so the VIP went early. The order is on
        # the transient unit: a unit file that names keel-vip-control
        # makes systemd load an object of that name, and systemd-run then
        # refuses to start it ("already loaded or has a fragment file")
        run = Recorder()
        vipbridge.start_unit("@keel-vip-ab", run, lambda argv: "")
        self.assertIn("--property=Before=keel-file-hold.service",
                      run.calls[-1])
        debian = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "debian")
        for name in os.listdir(debian):
            if name.endswith((".service", ".path", ".timer", ".socket")):
                with self.subTest(unit=name), \
                        open(os.path.join(debian, name)) as fob:
                    self.assertNotIn("keel-vip-control", fob.read())
        self.assertEqual(vipbridge.address_of("@x"), "\0x")
        self.assertEqual(vipbridge.address_of("/x"), "/x")
        self.assertIsNotNone(vipnode.boottime())


class TestTheControllerSide(unittest.TestCase):
    def test_the_controller_takes_root_alone_and_waits_for_it(self):
        name = vipbridge.fresh_name()
        with vipbridge.bound(name) as server:
            found = vipbridge.connected_to_helper(name, wait=2)
            if os.getuid() == 0:
                self.assertIsNotNone(found)
            else:
                # its peer is this test, not root: refused
                self.assertIsNone(found)
            if found is not None:
                found.close()
            server.accept()[0].close()
        self.assertIsNone(vipbridge.connected_to_helper(
            vipbridge.fresh_name(), wait=0.1, sleep=lambda s: None))


class TestNoNewPrivileges(unittest.TestCase):
    def test_set_when_the_unit_did_not(self):
        scratch = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, scratch)
        status = os.path.join(scratch, "status")
        said: list[str] = []
        with open(status, "w") as fob:
            fob.write("NoNewPrivs:\t1\n")
        self.assertTrue(vipbridge.no_new_privileges(said.append, status))
        self.assertEqual(said, [])
        with open(status, "w") as fob:
            fob.write("NoNewPrivs:\t0\n")
        asked = []
        self.assertTrue(vipbridge.no_new_privileges(
            said.append, status, lambda *args: asked.append(args) or 0))
        self.assertEqual(asked, [(38, 1, 0, 0, 0)])
        self.assertIn("NoNewPrivs 0", said[0])
