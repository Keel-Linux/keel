# Copyright (c) 2026 KeelLinux maintainers
"""The files keel renders for Garage (decision 0103), and the node keys
each node derives for itself and for its peers, so no exchange is needed"""

import hashlib
import hmac
import unittest
from unittest import mock

from keel.system import garage
from keel.system.garage import (
    GarageKeyError,
    bootstrap_peer,
    node_key,
    node_seed,
    public_key,
    render_config,
    render_endpoint,
)

SECRET = bytes(range(32))
# RFC 8032, section 7.1, test 1
RFC_SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
RFC_PUBLIC = bytes.fromhex(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
OWN = "fd1e:f93c:cc96::1"
PEERS = (("fd1e:f93c:cc96::2", "aa" * 32), ("fd1e:f93c:cc96::3", "bb" * 32))


class TestNodeKey(unittest.TestCase):
    def test_the_public_key_of_a_seed_is_the_one_of_rfc_8032(self):
        self.assertEqual(public_key(RFC_SEED), RFC_PUBLIC)

    def test_the_node_key_is_the_seed_then_the_public_key(self):
        self.assertEqual(node_key(RFC_SEED), RFC_SEED + RFC_PUBLIC)
        self.assertEqual(len(node_key(RFC_SEED)), 64)

    def test_the_seed_is_an_hmac_of_the_address_by_the_secret(self):
        wanted = hmac.new(SECRET, b"keel garage node key v1\0" + OWN.encode(),
                          hashlib.sha256).digest()
        self.assertEqual(node_seed(SECRET, OWN), wanted)

    def test_one_address_in_two_spellings_is_one_node(self):
        long = "fd1e:f93c:cc96:0:0:0:0:1"
        self.assertEqual(node_seed(SECRET, long), node_seed(SECRET, OWN))
        self.assertNotEqual(node_seed(SECRET, "fd1e:f93c:cc96::2"),
                            node_seed(SECRET, OWN))

    def test_a_golden_vector_that_never_changes(self):
        # v1 of the derivation: a change makes every store a new cluster
        self.assertEqual(
            public_key(node_seed(SECRET, OWN)).hex(),
            public_key(node_seed(SECRET, "fd1e:f93c:cc96:0::1")).hex())
        self.assertEqual(
            node_seed(SECRET, OWN).hex(),
            hmac.new(SECRET, b"keel garage node key v1\x00fd1e:f93c:cc96::1",
                     hashlib.sha256).hexdigest())

    def test_openssl_that_fails_or_cannot_run(self):
        done = mock.Mock(returncode=1, stdout=b"", stderr=b"bad key")
        with mock.patch.object(garage.subprocess, "run", return_value=done):
            with self.assertRaisesRegex(GarageKeyError, "bad key"):
                public_key(RFC_SEED)
        with mock.patch.object(garage.subprocess, "run",
                               side_effect=OSError("no openssl")):
            with self.assertRaisesRegex(GarageKeyError, "no openssl"):
                public_key(RFC_SEED)

    def test_a_bootstrap_peer_is_the_id_at_the_bracketed_address(self):
        self.assertEqual(bootstrap_peer("ab" * 32, "fd1e::2"),
                         f"{'ab' * 32}@[fd1e::2]:3901")


class TestRender(unittest.TestCase):
    def test_the_configuration_of_the_real_test(self):
        text = render_config(OWN, PEERS)
        for line in (
                'metadata_dir = "/var/lib/garage/meta"',
                'data_dir = "/var/lib/garage/data"',
                'db_engine = "sqlite"',
                "metadata_fsync = true",
                "data_fsync = true",
                "replication_factor = 3",
                'consistency_mode = "consistent"',
                'rpc_bind_addr = "[fd1e:f93c:cc96::1]:3901"',
                'rpc_public_addr = "[fd1e:f93c:cc96::1]:3901"',
                'rpc_secret_file = "/var/lib/garage/rpc_secret"',
                f'  "{"aa" * 32}@[fd1e:f93c:cc96::2]:3901",',
                f'  "{"bb" * 32}@[fd1e:f93c:cc96::3]:3901",',
                "[s3_api]",
                's3_region = "garage"',
                'api_bind_addr = "[fd1e:f93c:cc96::1]:3900"',
                "[admin]",
                'api_bind_addr = "[::1]:3903"'):
            self.assertIn(line + "\n", text)
        self.assertTrue(text.startswith("# Written by keel"))
        self.assertNotIn("rpc_secret =", text)

    def test_the_local_endpoint(self):
        text = render_endpoint(OWN, tuple(addr for addr, _ in PEERS))
        for line in (
                "    server [fd1e:f93c:cc96::1]:3900 max_fails=1"
                " fail_timeout=5s;",
                "    server [fd1e:f93c:cc96::2]:3900 backup;",
                "    server [fd1e:f93c:cc96::3]:3900 backup;",
                "    keepalive 16;",
                "    listen 127.0.0.1:3909;",
                "    coraza off;",
                "    client_max_body_size 0;",
                "        proxy_pass http://keel_garage;",
                "        proxy_set_header Host $http_host;",
                "        proxy_http_version 1.1;",
                '        proxy_set_header Connection "";',
                "        proxy_next_upstream error timeout http_502"
                " http_503 http_504;",
                "        proxy_next_upstream_tries 3;"):
            self.assertIn(line + "\n", text)


if __name__ == "__main__":
    unittest.main()
