# Copyright (c) 2026 KeelLinux maintainers
"""A listener trusts root alone, and is not dumpable (keel#455)

Every listener of one function runs as the same system user
(keel.users). A sibling listener of that user must not take the place
of the root helper, and must not read another listener's memory or the
memfds of its key.
"""

import os
import shutil
import socket
import tempfile
import threading
import unittest
from unittest import mock

import pytest

from keel import exits
from keel.mesh import bridge, memberd, vipbridge


@pytest.mark.machine_rules
class TestTheRules(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        self.status = os.path.join(self.root, "status")
        with open(self.status, "w") as fob:
            fob.write("CapEff:\t0000000000000000\n")

    def test_the_helper_is_root_only(self):
        self.assertEqual(bridge.HELPER_UID, 0)
        if os.getuid() == 0:
            self.skipTest("as root, every peer is root")
        path = os.path.join(self.root, "bridge.sock")

        def sibling():
            # a process of the listener's own user, as a sibling is
            while not os.path.exists(path):
                threading.Event().wait(0.01)
            with socket.socket(socket.AF_UNIX) as client:
                client.connect(path)
                client.recv(1)
        threading.Thread(target=sibling, daemon=True).start()
        with mock.patch.object(bridge, "CONNECT_WAIT", 0.3):
            self.assertIsNone(bridge.helper(path, bridge.HELPER_UID))

    def test_undumpable_asks_prctl(self):
        calls = []
        self.assertTrue(bridge.undumpable(
            lambda *args: calls.append(args) or 0))
        self.assertEqual(calls, [(bridge.PR_SET_DUMPABLE, 0, 0, 0, 0)])
        self.assertFalse(bridge.undumpable(lambda *args: -1))

    def test_each_side_refuses_to_run_dumpable(self):
        said = []
        with mock.patch.object(bridge, "undumpable", return_value=False):
            self.assertEqual(bridge.listen("/nonexistent", None, said.append,
                                           self.status), exits.APPLY_FAILED)
            self.assertEqual(memberd.listen(
                "/nonexistent", None, said.append, self.status),
                exits.APPLY_FAILED)
            self.assertEqual(vipbridge.control("@x", said.append,
                                               self.status),
                             exits.APPLY_FAILED)
        self.assertEqual(len(said), 3)
        for line in said:
            self.assertIn("could not make itself not dumpable", line)

    def test_the_sandbox_denies_a_sibling_s_memory(self):
        self.assertIn("SystemCallFilter=~process_vm_readv"
                      " process_vm_writev", bridge.LISTENER_PROPERTIES)
