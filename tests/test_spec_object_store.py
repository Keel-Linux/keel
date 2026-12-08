# Copyright (c) 2026 KeelLinux maintainers
"""The spec's object_store section (decision 0103)

Garage on the mesh: the zone and the capacity of this node, the RPC
secret that all nodes share as a declared file, and the other store
nodes with their zones. Only in the cloud modes, with the garage
overlay enabled, and with at least 3 zones, each one different.
"""

import os
import tempfile
import unittest

from helpers import spec

from keel.spec.validate_store import (
    own_address,
    secret_value_error,
    validate_object_store,
)

SECRET = "ab" * 32
WG = {"address": "fd1e:f93c:cc96::1/64", "private_key": {"file": "/etc/k"}}
PEERS = [{"address": "fd1e:f93c:cc96::2", "zone": "br2", "capacity": "200G"},
         {"address": "fd1e:f93c:cc96::3", "zone": "z3", "capacity": "1T"}]


def store(**fields) -> dict:
    found = {"zone": "br1", "capacity": "200G",
             "rpc_secret": {"file": "/etc/keel/secrets/garage-rpc"},
             "peers": [dict(peer) for peer in PEERS]}
    found.update(fields)
    return {key: value for key, value in found.items() if value is not None}


def doc(section=None, mode="cloud_advanced", garage="enabled", wg=WG):
    found = {"version": 1, "appliance": {"name": "nextcloud"},
             "installation": {"mode": mode},
             "overlays": {"garage": garage}}
    if wg is not None:
        found["network"] = {"overlay": {"wireguard": wg}}
    if section is not None:
        found["object_store"] = section
    return found


def check(section=None, **kwargs) -> list[str]:
    return validate_object_store(doc(section, **kwargs),
                                 check_secret_files=False)


class TestObjectStoreShape(unittest.TestCase):
    def test_a_full_section_is_valid_in_both_cloud_modes(self):
        for mode in ("cloud_simple", "cloud_advanced"):
            self.assertEqual(check(store(), mode=mode), [])

    def test_no_section_and_no_garage_is_valid(self):
        self.assertEqual(validate_object_store({"version": 1}), [])
        self.assertEqual(check(None, garage="disabled"), [])

    def test_garage_enabled_without_the_section_is_refused(self):
        self.assertEqual(check(None), [
            "overlays.garage: enabled needs an object_store section: Garage"
            " has no configuration without it (decision 0103)"])

    def test_the_section_needs_garage_enabled(self):
        self.assertEqual(check(store(), garage="disabled"), [
            "object_store: needs overlays.garage: enabled"])

    def test_the_simple_mode_keeps_the_data_directory(self):
        self.assertEqual(check(store(), mode="simple"), [
            "object_store: only in installation.mode cloud_simple or"
            " cloud_advanced; standalone keeps the data directory"
            " (decision 0103)"])

    def test_a_section_that_is_no_mapping(self):
        self.assertEqual(check("garage"),
                         ["object_store: must be a mapping"])

    def test_unknown_and_missing_keys(self):
        self.assertEqual(check(store(zone=None, bucket="x")), [
            "object_store.bucket: unknown key",
            "object_store.zone: required"])

    def test_zone_and_capacity(self):
        self.assertEqual(check(store(zone="BR 1", capacity="200")), [
            "object_store.zone: must be 1 to 32 of a-z, 0-9 and -",
            "object_store.capacity: must be a size in G or T, as 200G or"
            " 2T"])
        self.assertEqual(check(store(capacity="0G")), [
            "object_store.capacity: must be a size in G or T, as 200G or"
            " 2T"])

    def test_the_rpc_secret_is_a_file_reference(self):
        self.assertEqual(check(store(
            rpc_secret="file:/etc/keel/secrets/garage-rpc")), [
            "object_store.rpc_secret: must be a mapping: write"
            " {file: /etc/keel/secrets/garage-rpc}"])
        self.assertEqual(check(store(rpc_secret={"generate": True})), [
            "object_store.rpc_secret: only a file: every store node must"
            " hold the same secret, and a generated one differs on each"])
        self.assertEqual(check(store(rpc_secret={"vault": "x"})), [
            "object_store.rpc_secret.vault: unknown secret backend",
            "object_store.rpc_secret: exactly one of file, generate is"
            " required"])

    def test_the_mesh_address_is_required(self):
        self.assertEqual(check(store(), wg=None), [
            "object_store: needs network.overlay.wireguard.address: Garage"
            " binds to the mesh address of the node"])
        self.assertEqual(check(store(), wg={"address": "nonsense"}), [
            "object_store: needs network.overlay.wireguard.address: Garage"
            " binds to the mesh address of the node"])


class TestObjectStorePeers(unittest.TestCase):
    def test_peers_is_a_list_of_mappings(self):
        self.assertEqual(check(store(peers="fd1e::2")),
                         ["object_store.peers: must be a list"])
        self.assertEqual(check(store(peers=None)),
                         ["object_store.peers: required"])
        self.assertEqual(check(store(peers=[PEERS[0], "fd1e::3"])), [
            "object_store.peers[1]: must be a mapping of address, zone"
            " and capacity"])

    def test_at_least_two_peers(self):
        self.assertEqual(check(store(peers=[PEERS[0]])), [
            "object_store.peers: at least 2 peers: Garage keeps 3 copies,"
            " one in each of 3 zones (decision 0103)"])

    def test_peer_keys(self):
        peer = {"address": "fd1e:f93c:cc96::3", "site": "x"}
        self.assertEqual(check(store(peers=[PEERS[0], peer])), [
            "object_store.peers[1].site: unknown key",
            "object_store.peers[1].zone: required",
            "object_store.peers[1].capacity: required"])

    def test_peer_addresses(self):
        bad = [{**PEERS[0], "address": "10.0.0.2"},
               {**PEERS[1], "address": "fe80::1"},
               {"address": "fd1e:f93c:cc96:0::1", "zone": "z4",
                "capacity": "1T"},
               {"address": "fd1e:f93c:cc96::ffff:5", "zone": "z5",
                "capacity": "1T"},
               {"address": "fd1e:f93c:cc96::2", "zone": "z6",
                "capacity": "1T"},
               {"address": "fd1e:f93c:cc96::0:2", "zone": "z7",
                "capacity": "1T"}]
        self.assertEqual(check(store(peers=bad)), [
            "object_store.peers[0].address: must be an IPv6 address of"
            " the mesh",
            "object_store.peers[1].address: must be an IPv6 address of"
            " the mesh",
            "object_store.peers[2].address: fd1e:f93c:cc96::1 is the"
            " address of this node",
            "object_store.peers[3].address: fd1e:f93c:cc96::ffff:5 is in"
            " the VIP range: Garage binds to the address of a node, never"
            " to a VIP",
            "object_store.peers[5].address: fd1e:f93c:cc96::2 is there"
            " twice"])

    def test_zones_are_distinct(self):
        same = [{**PEERS[0], "zone": "br1"}, PEERS[1]]
        self.assertEqual(check(store(peers=same)), [
            "object_store.peers[0].zone: br1 is the zone of this node:"
            " two copies in one zone are lost together (decision 0103)"])
        twice = [PEERS[0], {**PEERS[1], "zone": "br2"}]
        self.assertEqual(check(store(peers=twice)), [
            "object_store.peers[1].zone: br2 is there twice: each store"
            " node is a zone of its own (decision 0103)"])
        bad = [{**PEERS[0], "zone": "BR2", "capacity": "2X"}, PEERS[1]]
        self.assertEqual(check(store(peers=bad)), [
            "object_store.peers[0].zone: must be 1 to 32 of a-z, 0-9"
            " and -",
            "object_store.peers[0].capacity: must be a size in G or T, as"
            " 200G or 2T"])


class TestObjectStoreSecretFile(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "garage-rpc")

    def write(self, text: str, mode=0o600) -> None:
        with open(self.path, "w") as fob:
            fob.write(text)
        os.chmod(self.path, mode)

    def validate(self) -> list[str]:
        return validate_object_store(
            doc(store(rpc_secret={"file": self.path})))

    def test_a_secret_of_64_hex_characters(self):
        self.write(SECRET + "\n")
        self.assertEqual(self.validate(), [])
        self.assertIsNone(secret_value_error(SECRET.upper()))

    def test_a_secret_that_is_not_32_bytes_of_hex(self):
        self.write("not hex\n")
        self.assertEqual(self.validate(), [
            "object_store.rpc_secret: must hold 64 hexadecimal"
            " characters, as openssl rand -hex 32 writes them"])

    def test_a_secret_file_anybody_can_read(self):
        self.write(SECRET, 0o644)
        self.assertEqual(self.validate(), [
            f"object_store.rpc_secret: {self.path}: secret file mode must"
            " be 0600 or stricter"])

    def test_the_whole_spec_validates_the_section(self):
        found = doc(store(rpc_secret={"file": self.path}),
                    garage="disabled")
        self.assertIn("object_store: needs overlays.garage: enabled",
                      spec.validate(found, check_secret_files=False))


class TestOwnAddress(unittest.TestCase):
    def test_the_address_without_its_prefix(self):
        self.assertEqual(own_address(doc()), "fd1e:f93c:cc96::1")
        self.assertIsNone(own_address({"network": {"overlay": None}}))
        self.assertIsNone(own_address({"network": "x"}))
        self.assertIsNone(own_address(doc(wg={"address": 7})))


if __name__ == "__main__":
    unittest.main()
