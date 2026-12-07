# Copyright (c) 2026 KeelLinux maintainers
"""keel.system.checktarget: each member of a pair under etcd publishes
the target its observers check (decision 0045, section 11; keel#372)"""

import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from keel.mesh import etcdstate, observer
from keel.mesh.etcdclient import EtcdError, Value
from keel.system import checktarget, dbpair, pairtoken

MESH = "00" * 16
VIP = "fd00:6b65:1::ffff:100"
OWN = "fd00:6b65:1::1"
TOKEN = "ab" * 16
FOUND = {"6": ["2001:db8:1::10"], "4": []}


class Store:
    def __init__(self):
        self.kvs = []
        self.puts = []
        self.refuse = None
        self.timeout = 10

    def prefix(self, key):
        if self.refuse:
            raise EtcdError(self.refuse)
        return [one for one in self.kvs if one.key.startswith(key)]

    def put(self, key, value):
        self.puts.append(key)
        self.kvs = [one for one in self.kvs if one.key != key]
        self.kvs.append(Value(key, value.encode(), 1, None))
        return 1


class Here:
    def __init__(self, store):
        self.store = store

    def local(self):
        return self.store

    def mesh_id(self):
        return MESH

    def own_address(self):
        return OWN


class TestTheTarget(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        etcdstate.write(self.root, etcdstate.CLUSTER, "{}\n")
        pairtoken.write(self.root, TOKEN)
        self.store = Store()
        self.doc = {"instance": {"hostname": "blog",
                                 "fqdn": "blog.example.org"}}

    def publish(self, role=dbpair.PRIMARY, doc=None, found=FOUND):
        said = []
        pair = dbpair.PairState(vip=VIP, own_key="k", role=role)
        with mock.patch("keel.mesh.etcdstate.cluster", return_value=object()):
            self.assertTrue(checktarget.publish(
                self.root, "spec", self.doc if doc is None else doc, pair,
                said.append, here=Here(self.store), found=found))
        return said

    def test_published_once_and_not_again_when_unchanged(self):
        said = self.publish()
        key = observer.target_key(MESH, VIP, OWN)
        self.assertEqual(self.store.puts, [key])
        value = json.loads(self.store.kvs[0].value)
        self.assertEqual(value, {"name": "blog.example.org", "token": TOKEN,
                                 "addresses": FOUND})
        self.assertIn("published", "\n".join(said))
        self.publish(dbpair.REPLICA)
        self.assertEqual(self.store.puts, [key])

    def test_a_changed_address_is_published_again(self):
        self.publish()
        self.publish(found={"6": ["2001:db8:1::11"], "4": ["192.0.2.1"]})
        self.assertEqual(len(self.store.puts), 2)

    def test_the_name_of_the_certificate_first(self):
        doc = dict(self.doc, tls={"acme": {"domains": ["www.example.org"]}})
        self.publish(doc=doc)
        self.assertEqual(json.loads(self.store.kvs[0].value)["name"],
                         "www.example.org")

    def test_nothing_without_a_role_a_token_or_a_name(self):
        self.publish(role=None)
        os.remove(os.path.join(self.root, pairtoken.TOKEN))
        self.publish()
        pairtoken.write(self.root, TOKEN)
        said = self.publish(doc={})
        self.assertEqual(self.store.puts, [])
        self.assertIn("no name", "\n".join(said))

    def test_nothing_outside_etcd(self):
        pair = dbpair.PairState(vip=VIP, own_key="k", role=dbpair.PRIMARY)
        with mock.patch("keel.mesh.etcdstate.cluster", return_value=None):
            checktarget.publish(self.root, "spec", self.doc, pair,
                                lambda line: None, here=Here(self.store),
                                found=FOUND)
        self.assertEqual(self.store.puts, [])

    def test_etcd_failing_is_said_and_never_fails_the_watch(self):
        self.store.refuse = "context deadline exceeded"
        said = self.publish()
        self.assertIn("not published", "\n".join(said))


class TestTheAddresses(unittest.TestCase):
    def test_only_global_ipv4(self):
        text = json.dumps([{"addr_info": [
            {"family": "inet", "local": "10.0.0.5", "scope": "global"},
            {"family": "inet", "local": "100.64.1.1", "scope": "global"},
            {"family": "inet", "local": "192.0.2.10", "scope": "global"},
            {"family": "inet", "local": "1.1.1.1", "scope": "global"}]}])
        self.assertEqual(checktarget.global_ipv4(text), ["1.1.1.1"])
        self.assertEqual(checktarget.global_ipv4("not json"), [])

    def test_the_node_s_addresses(self):
        import subprocess
        done = subprocess.CompletedProcess([], 0, json.dumps([{"addr_info": [
            {"local": "1.1.1.1"}, {"local": None}]}]), "")
        with mock.patch("subprocess.run", return_value=done), \
                mock.patch("keel.system.fwstate.global_addresses",
                           return_value=["2001:db8::1", "2606:4700::1"]):
            found = checktarget.public_addresses()
        self.assertEqual(found, {"6": ["2606:4700::1"], "4": ["1.1.1.1"]})
        with mock.patch("subprocess.run", side_effect=OSError("no ip")), \
                mock.patch("keel.system.fwstate.global_addresses",
                           return_value=[]):
            self.assertEqual(checktarget.public_addresses(),
                             {"6": [], "4": []})


if __name__ == "__main__":
    unittest.main()
