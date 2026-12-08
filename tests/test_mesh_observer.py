# Copyright (c) 2026 KeelLinux maintainers
"""keel.mesh.observer: the observers of a cloud advanced pair (decision
0045, section 11, point 2; keel#372)

An observer checks the check address of each member of each pair, on
each address family, and writes what it saw to etcd under its own keys,
on its own lease. The witness is one; a second one is no etcd member: it
reads and writes as a client of the voters, with a certificate whose
user may write only its own keys.
"""

import json
import os
import ssl
import subprocess
import tempfile
import threading
import unittest
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from etcd_helpers import KEYS, MESH, FakeEtcd, Mesh, address, voter
from pki_clock import NOW

from keel import exits
from keel.mesh import etcd, etcdauth, etcdform, etcdpki, etcdstate, observer
from keel.mesh.etcdclient import EtcdError, Value
from keel.mesh.etcdstate import StateError

VIP = "fd00:6b65:1::ffff:100"
PREFIX = f"/keel/{MESH.hex()}/"
TOKEN = "ab" * 16


class Leased(FakeEtcd):
    """FakeEtcd with the calls an observer makes: put, keepalive"""

    def __init__(self, members=()):
        super().__init__(members)
        self.alive: dict[str, bool] = {}
        self.granted = 0

    def put(self, key, value):
        self.check("put", key)
        self.kvs = [one for one in self.kvs if one.key != key]
        self.kvs.append(Value(key, value.encode() if isinstance(value, str)
                              else value, 1, None))
        return 1

    def grant(self, ttl):
        self.check("grant", ttl)
        self.granted += 1
        lease = str(70 + self.granted)
        self.alive[lease] = True
        return lease

    def keepalive(self, lease):
        self.check("keepalive", lease)
        return observer.LEASE_TTL if self.alive.get(lease) else 0

    def revoke(self, lease):
        self.check("revoke", lease)
        self.alive[lease] = False
        self.kvs = [one for one in self.kvs if one.lease != lease]

    def swap(self, compare, puts, deletes=()):
        self.check("swap", compare, puts)
        for key, value, lease in puts:
            self.kvs = [one for one in self.kvs if one.key != key]
            self.kvs.append(Value(key, value, 1, lease))
        self.kvs = [one for one in self.kvs if one.key not in deletes]
        return True


class TestTheRole(unittest.TestCase):
    def test_an_observer_reads_the_targets_and_writes_its_own_keys(self):
        found = etcdauth.wanted(MESH.hex(), (address(0), address(1),
                                             address(2)),
                                {VIP: (address(0), address(1))},
                                (address(2), address(3)))
        role = found.roles[etcdauth.observer_role(address(3))]
        self.assertEqual(role, {
            ("read", f"{PREFIX}check/"),
            ("readwrite", f"{PREFIX}observer/{address(3)}/")})
        # its own user, apart from the member's, even on the witness
        self.assertEqual(found.users[etcdstate.observer_name(address(2))],
                         {etcdauth.observer_role(address(2))})
        self.assertEqual(found.users[etcdstate.name(address(2))],
                         {etcdauth.MEMBER_ROLE})
        self.assertNotIn(etcdstate.name(address(3)), found.users)

    def test_the_observer_s_user_is_no_member_s(self):
        self.assertTrue(etcdstate.observer_name(address(1)).startswith(
            "keel-observer-"))
        self.assertNotEqual(etcdstate.observer_name(address(1)),
                            etcdstate.name(address(1)))

    def test_only_the_pair_writes_its_targets(self):
        found = etcdauth.wanted(MESH.hex(), (address(0), address(1),
                                             address(2)),
                                {VIP: (address(0), address(1))})
        self.assertIn(("readwrite", f"{PREFIX}check/{VIP}/"),
                      found.roles[f"keel-vip-{VIP}"])
        member = found.roles[etcdauth.MEMBER_ROLE]
        self.assertFalse(any(kind == "readwrite" and
                             f"{PREFIX}check/".startswith(key)
                             for kind, key in member))
        self.assertTrue(observer.target_key(MESH.hex(), VIP, address(0))
                        .startswith(f"{PREFIX}check/{VIP}/"))

    def test_an_observer_s_prefix_does_not_cover_another_s(self):
        one = etcdauth.observer_prefix(MESH.hex(), "fd00:6b65:1::1")
        other = etcdauth.observer_prefix(MESH.hex(), "fd00:6b65:1::10")
        self.assertFalse(other.startswith(one))


class Formed(Mesh):
    """a holds the root and formed the cluster of a, b and c; d is a
    fourth node of the mesh that is no etcd member"""

    def setUp(self):
        super().setUp()
        self.fake = Leased([voter(0), voter(1), voter(2)])
        self.a, self.b, self.c, self.d = self.members(4, etcd=self.fake)
        # marked before it joins, as on a real node: never enrolled
        observer.mark(self.d.root)
        etcdform.form(self.a, False, lambda line: None)


class TestTheCertificate(Formed):
    def test_a_marked_node_sends_no_etcd_request_at_its_join(self):
        self.assertIsNone(etcdstate.cluster(self.d.root))
        self.assertIsNone(etcd.join_request(self.d))
        self.assertIn("observer", self.text(3))
        observer.unmark(self.d.root)
        self.assertIsNotNone(etcd.join_request(self.d))

    def test_the_witness_marked_after_its_join_stays_a_voter(self):
        observer.mark(self.c.root)
        self.assertFalse(observer.client_only(self.c.root))
        self.assertTrue(observer.client_only(self.d.root))

    def test_the_holder_signs_it_and_adds_no_learner(self):
        self.fake.auth = True
        etcdauth.forget(self.a.root)
        etcdstate.write(self.d.root, etcdstate.HOLDER, address(0) + "\n")
        observer.mark(self.d.root)
        said = observer.ensure_certificate(self.d)
        self.assertIn("observer certificate", said)
        certificate = etcdstate.read(self.d.root, observer.CERT)
        self.assertEqual(etcdpki.subject(certificate),
                         etcdstate.observer_name(address(3)))
        self.assertEqual(etcdpki.addresses(certificate), (address(3),))
        self.assertNotIn("add_learner", [one[0] for one in self.fake.calls])
        self.assertEqual(etcdauth.observers(self.a.root), [address(3)])
        self.assertEqual(self.fake.users_[etcdstate.observer_name(
            address(3))], {etcdauth.observer_role(address(3))})
        self.assertEqual(observer.endpoints(self.d.root),
                         [address(0), address(1), address(2)])
        mode = os.stat(os.path.join(self.d.root, observer.KEY)).st_mode
        self.assertEqual(mode & 0o777, 0o600)
        # not due: nothing asked again
        calls = len(self.fake.calls)
        self.assertIsNone(observer.ensure_certificate(self.d))
        self.assertEqual(len(self.fake.calls), calls)

    def test_renewed_with_a_third_of_its_life_left(self):
        etcdstate.write(self.d.root, etcdstate.HOLDER, address(0) + "\n")
        observer.ensure_certificate(self.d)
        later = NOW + timedelta(days=etcdpki.LEAF_DAYS - 9)
        self.a.clock = self.d.clock = lambda: later
        self.assertIn("observer certificate",
                      observer.ensure_certificate(self.d))

    def test_the_holder_observes_with_a_certificate_it_signs_itself(self):
        said = observer.ensure_certificate(self.a)
        self.assertIn("observer certificate", said)
        self.assertEqual(etcdauth.observers(self.a.root), [address(0)])
        self.assertEqual(etcdpki.subject(etcdstate.read(
            self.a.root, observer.CERT)), etcdstate.observer_name(address(0)))

    def test_only_the_node_itself_asks_for_its_certificate(self):
        from keel.mesh import etcdmsg
        key = os.path.join(self.d.root, "x.key")
        with open(key, "w") as fob:
            fob.write(etcdpki.new_key())
        body = {"kind": "observer", "csr": etcdpki.request(key),
                "address": address(2), "public_key": KEYS[2]}
        with self.assertRaises(Exception) as caught:
            etcdmsg.loaded(etcd.said(self.d, etcdmsg.ISSUE, address(0),
                                     body))
        self.assertIn("refused", str(caught.exception))

    def test_no_holder_known(self):
        with mock.patch("keel.mesh.observer.learned_holder",
                        return_value=None):
            with self.assertRaises(StateError) as caught:
                observer.ensure_certificate(self.d)
        self.assertIn("holder", str(caught.exception))

    def test_a_removed_observer_loses_its_role(self):
        from keel.mesh import etcdserve
        self.fake.auth = True
        etcdauth.forget(self.a.root)
        etcdstate.write(self.d.root, etcdstate.HOLDER, address(0) + "\n")
        observer.ensure_certificate(self.d)
        self.fake.users_.setdefault(etcdstate.name(address(3)), set())
        etcdserve.removed_from_etcd(self.a, address(3))
        self.assertEqual(etcdauth.observers(self.a.root), [])
        self.assertNotIn(etcdstate.observer_name(address(3)),
                         self.fake.users_)


def target(member: str, v6=("2001:db8:1::10",), v4=(), token=TOKEN,
           name="pair.example.org") -> Value:
    key = observer.target_key(MESH.hex(), VIP, member)
    return Value(key, observer.target_value(name, {"6": list(v6),
                                                   "4": list(v4)},
                                            token).encode(), 1, None)


class TestTheTargets(unittest.TestCase):
    def test_parsed_and_a_damaged_one_left_out(self):
        values = [target(address(0)), target(address(1), v4=("192.0.2.1",)),
                  Value(observer.target_key(MESH.hex(), VIP, address(2)),
                        b"{not json", 1, None),
                  Value(f"{PREFIX}check/not-a-vip/x", b"{}", 1, None)]
        said = []
        found = observer.targets(values, MESH.hex(), said.append)
        self.assertEqual([(one.vip, one.member) for one in found],
                         [(VIP, address(0)), (VIP, address(1))])
        self.assertEqual(found[1].addresses, {"6": ("2001:db8:1::10",),
                                              "4": ("192.0.2.1",)})
        self.assertEqual(len(said), 2)

    def test_an_address_of_the_wrong_family_is_left_out(self):
        found = observer.targets([target(address(0), v6=("192.0.2.1",),
                                         v4=("2001:db8::1",))],
                                 MESH.hex(), lambda line: None)
        self.assertEqual(found[0].addresses, {"6": (), "4": ()})


class TestTheRound(unittest.TestCase):
    def setUp(self):
        self.fake = Leased()
        self.fake.kvs = [target(address(0)), target(address(1))]
        self.answers = {"2001:db8:1::10": observer.Result(
            observer.PRIMARY, 200, "")}
        self.said = []
        self.watch = observer.Observer(
            lambda: self.fake, MESH.hex(), address(2), self.probe,
            lambda: NOW, self.said.append)

    def probe(self, at, name, token):
        self.asked.append((at, name, token))
        return self.answers.get(at, observer.Result(observer.UNREACHED,
                                                    None, "timed out"))

    def written(self) -> dict:
        key = observer.result_key(MESH.hex(), address(2), VIP)
        found = [one for one in self.fake.kvs if one.key == key]
        self.assertEqual(len(found), 1)
        return json.loads(found[0].value)

    def test_each_member_and_family_checked_and_written_on_the_lease(self):
        self.asked = []
        self.watch.once()
        self.assertEqual(sorted(self.asked), [
            ("2001:db8:1::10", "pair.example.org", TOKEN)] * 2)
        found = self.written()
        self.assertEqual(found["observer"], address(2))
        self.assertEqual(found["every"], observer.EVERY)
        self.assertEqual(found["members"][address(0)]["6"]["result"],
                         observer.PRIMARY)
        self.assertEqual(found["members"][address(0)]["6"]["in_a_row"], 1)
        self.assertNotIn("4", found["members"][address(0)])
        key = observer.result_key(MESH.hex(), address(2), VIP)
        self.assertEqual([one.lease for one in self.fake.kvs
                          if one.key == key], ["71"])

    def test_the_count_in_a_row_and_its_reset(self):
        self.asked = []
        self.watch.once()
        self.watch.once()
        self.assertEqual(self.written()["members"][address(1)]["6"]
                         ["in_a_row"], 2)
        self.answers["2001:db8:1::10"] = observer.Result(
            observer.UNREACHED, None, "timed out")
        self.watch.once()
        found = self.written()["members"][address(1)]["6"]
        self.assertEqual((found["result"], found["in_a_row"]),
                         (observer.UNREACHED, 1))
        self.assertEqual(found["detail"], "timed out")

    def test_the_lease_is_kept_and_granted_again_when_gone(self):
        self.asked = []
        self.watch.once()
        self.watch.once()
        self.assertEqual(self.fake.granted, 1)
        self.fake.alive["71"] = False
        self.watch.once()
        self.assertEqual(self.fake.granted, 2)

    def test_a_pair_that_is_gone_loses_its_key(self):
        self.asked = []
        self.watch.once()
        self.fake.kvs = [one for one in self.fake.kvs
                         if "/check/" not in one.key]
        self.watch.once()
        self.assertEqual([one.key for one in self.fake.kvs
                          if "/observer/" in one.key], [])

    def test_etcd_failing_is_said_once_and_the_loop_goes_on(self):
        self.asked = []
        self.fake.refuse["prefix"] = "context deadline exceeded"
        stop = threading.Event()
        rounds = []

        def wait(seconds):
            rounds.append(seconds)
            if len(rounds) == 3:
                stop.set()
            return stop.is_set()
        self.watch.loop(stop, wait)
        self.assertEqual(len(rounds), 3)
        self.assertEqual(sum("context deadline" in one
                             for one in self.said), 1)

    def test_stopped_the_lease_is_revoked(self):
        self.asked = []
        self.watch.once()
        self.watch.close()
        self.assertEqual([one for one in self.fake.kvs
                          if "/observer/" in one.key], [])


def made_certificate(directory: str) -> tuple[str, str]:
    key = os.path.join(directory, "k.pem")
    cert = os.path.join(directory, "c.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec",
                    "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-keyout", key, "-out", cert, "-subj", "/CN=node",
                    "-days", "2"], check=True, capture_output=True)
    return cert, key


class TestTheProbe(unittest.TestCase):
    """A TLS server on ::1 as the node's front: what the check sends and
    how it reads the answer"""

    def setUp(self):
        self.directory = tempfile.mkdtemp()
        cert, key = made_certificate(self.directory)
        seen = self.seen = {}
        self.answer = (200, f"keel-primary {TOKEN}\n", {})
        test = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen["host"] = self.headers.get("Host")
                seen["path"] = self.path
                status, body, headers = test.answer
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body.encode())

            def log_message(self, *args):
                pass

        class V6(HTTPServer):
            address_family = __import__("socket").AF_INET6

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)

        def sni(sock, name, ctx):
            seen["sni"] = name
        context.sni_callback = sni
        self.server = V6(("::1", 0), Handler)
        self.server.socket = context.wrap_socket(self.server.socket,
                                                 server_side=True)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.addCleanup(__import__("shutil").rmtree, self.directory)

    def probe(self, token=TOKEN):
        return observer.probe("::1", "pair.example.org", token,
                              port=self.port)

    def test_the_token_is_the_primary_with_the_name_as_sni_and_host(self):
        found = self.probe()
        self.assertEqual((found.result, found.status), (observer.PRIMARY,
                                                        200))
        self.assertEqual(self.seen, {"host": "pair.example.org",
                                     "path": observer.PATH,
                                     "sni": "pair.example.org"})

    def test_a_503_is_an_answer_that_is_not_the_primary(self):
        self.answer = (503, "not the writable primary\n", {})
        found = self.probe()
        self.assertEqual((found.result, found.status),
                         (observer.ANSWERED, 503))

    def test_another_token_is_not_the_primary(self):
        found = self.probe("cd" * 16)
        self.assertEqual((found.result, found.status),
                         (observer.ANSWERED, 200))

    def test_a_redirect_is_never_followed(self):
        self.answer = (301, "", {"Location": "https://elsewhere/"})
        found = self.probe()
        self.assertEqual((found.result, found.status),
                         (observer.ANSWERED, 301))

    def test_nothing_listening_is_unreached(self):
        self.server.shutdown()
        self.server.server_close()
        found = self.probe()
        self.assertEqual(found.result, observer.UNREACHED)
        self.assertTrue(found.detail)


class TestTheCommands(Formed):
    def test_enable_marks_and_disable_unmarks(self):
        observer.unmark(self.d.root)
        out = []
        with mock.patch("keel.mesh.observer.start_unit") as start:
            self.assertEqual(observer.enable(self.d, out.append), exits.OK)
        self.assertTrue(observer.marked(self.d.root))
        start.assert_called_once()
        with mock.patch("keel.mesh.observer.stop_unit") as stop:
            self.assertEqual(observer.disable(self.d, out.append), exits.OK)
        self.assertFalse(observer.marked(self.d.root))
        stop.assert_called_once()

    def test_a_pair_member_is_no_observer(self):
        observer.unmark(self.d.root)
        path = self.d.node.path
        with open(path) as fob:
            text = fob.read()
        with open(path, "w") as fob:
            fob.write(text.replace("  name: core\n",
                                   f"  name: core\n  vip: {VIP}\n"))
        out = []
        self.assertNotEqual(observer.enable(self.d, out.append), exits.OK)
        self.assertIn("pair", "\n".join(out))
        self.assertFalse(observer.marked(self.d.root))

    def test_only_in_cloud_advanced(self):
        path = self.d.node.path
        with open(path) as fob:
            text = fob.read()
        with open(path, "w") as fob:
            fob.write(text.replace("mode: cloud_advanced",
                                   "mode: cloud_simple"))
        out = []
        self.assertNotEqual(observer.enable(self.d, out.append), exits.OK)
        self.assertIn("cloud_advanced", "\n".join(out))


class TestRunAndStatus(Formed):
    def certified(self):
        etcdstate.write(self.d.root, etcdstate.HOLDER, address(0) + "\n")
        observer.ensure_certificate(self.d)

    def test_the_client_uses_the_observer_s_certificate_and_the_voters(self):
        self.certified()
        found = observer.client(self.d.root)
        self.assertEqual(found.endpoints, tuple(
            etcdstate.client_url(address(i)) for i in range(3)))
        self.assertTrue(found.tls.certificate.endswith(observer.CERT))
        # the witness asks its own etcd first
        observer.ensure_certificate(self.c)
        self.assertEqual(observer.client(self.c.root).endpoints[0],
                         etcdstate.client_url("::1"))

    def test_no_certificate_or_no_voter_is_an_etcd_error(self):
        with self.assertRaises(EtcdError):
            observer.client(self.d.root)
        self.certified()
        os.remove(os.path.join(self.d.root, observer.ENDPOINTS))
        with self.assertRaises(EtcdError):
            observer.client(self.d.root)

    def test_the_voters_asked_again(self):
        self.certified()
        with mock.patch("keel.mesh.observer.client",
                        return_value=self.fake):
            self.fake.members_ = [voter(0), voter(2)]
            observer.refresh_endpoints(self.d.root)
        self.assertEqual(observer.endpoints(self.d.root),
                         [address(0), address(2)])

    def test_status_shows_the_certificate_and_the_results(self):
        self.certified()
        self.fake.kvs = [target(address(0)), target(address(1))]
        watch = observer.Observer(
            lambda: self.fake, MESH.hex(), address(3),
            lambda at, name, token: observer.Result(observer.PRIMARY, 200,
                                                    ""), lambda: NOW)
        watch.once()
        out = []
        with mock.patch("keel.mesh.observer.client",
                        return_value=self.fake):
            self.assertEqual(observer.status(self.d, out.append), exits.OK)
        text = "\n".join(out)
        self.assertIn("enabled, no etcd member", text)
        self.assertIn(etcdstate.observer_name(address(3)), text)
        self.assertIn(f"{address(0)} IPv6 2001:db8:1::10: primary", text)
        self.fake.refuse["prefix"] = "no leader"
        with mock.patch("keel.mesh.observer.client",
                        return_value=self.fake):
            self.assertEqual(observer.status(self.d, out.append),
                             exits.APPLY_FAILED)

    def test_run_tends_writes_and_revokes_at_the_end(self):
        self.certified()
        self.fake.kvs = [target(address(0))]
        stop = threading.Event()
        said = []

        def answer(at, name, token):
            stop.set()
            return observer.Result(observer.UNREACHED, None, "timed out")
        with mock.patch("keel.mesh.observer.client",
                        return_value=self.fake), \
                mock.patch("keel.mesh.observer.probe", answer):
            self.assertEqual(observer.run(self.d, stop, said.append),
                             exits.OK)
        self.assertIn(("revoke", "71"), self.fake.calls)

    def test_run_on_a_node_not_enabled_does_nothing(self):
        observer.unmark(self.d.root)
        said = []
        self.assertEqual(observer.run(self.d, threading.Event(),
                                      said.append), exits.OK)
        self.assertIn("not enabled", said[0])


class TestTheUnit(unittest.TestCase):
    def test_systemctl_failing_is_said(self):
        out = []
        done = subprocess.CompletedProcess([], 5, "", "Unit not found.")
        with mock.patch("subprocess.run", return_value=done):
            observer.start_unit(out.append)
        self.assertIn("Unit not found", out[0])
        with mock.patch("subprocess.run", side_effect=OSError("no")):
            observer.stop_unit(out.append)
        self.assertIn("could not run", out[1])

    def test_the_unit_runs_only_on_a_marked_node(self):
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "..", "debian",
                               "keel.keel-observer.service")) as fob:
            text = fob.read()
        self.assertIn("ConditionPathExists=/var/lib/keel/observer/enabled",
                      text)
        self.assertIn("ExecStart=/usr/bin/keel mesh observer run", text)
        self.assertIn("Restart=always", text)
        with open(os.path.join(here, "..", "debian", "rules")) as fob:
            self.assertIn("--name=keel-observer", fob.read())


class TestTheCli(unittest.TestCase):
    def test_the_commands_parse_and_need_root(self):
        from keel import cli
        parser = cli.build_parser()
        for verb in ("enable", "disable", "status", "run"):
            args = parser.parse_args(["mesh", "observer", verb])
            self.assertEqual(args.handler,
                             f"keel.mesh.observercli.observer_{verb}")
        from keel.mesh import observercli
        args = parser.parse_args(["mesh", "observer", "enable"])
        with mock.patch("keel.mesh.commands.as_root",
                        return_value=exits.APPLY_NEEDS_ROOT):
            for verb in ("enable", "disable", "run"):
                self.assertEqual(getattr(observercli, f"observer_{verb}")(
                    args), exits.APPLY_NEEDS_ROOT)
        with mock.patch("keel.mesh.commands.as_root",
                        return_value=exits.OK), \
                mock.patch("keel.mesh.commands.member"), \
                mock.patch("keel.mesh.observer.enable",
                           return_value=exits.OK) as enable, \
                mock.patch("keel.mesh.observer.disable",
                           return_value=exits.OK), \
                mock.patch("keel.mesh.observer.status",
                           return_value=exits.OK), \
                mock.patch("keel.mesh.observer.run",
                           return_value=exits.OK), \
                mock.patch("signal.signal"):
            for verb in ("enable", "disable", "status", "run"):
                self.assertEqual(getattr(observercli, f"observer_{verb}")(
                    args), exits.OK)
        enable.assert_called_once()


class TestTheEdges(Formed):
    def test_damaged_state_is_read_as_nothing(self):
        etcdstate.write(self.d.root, observer.ENDPOINTS, "{not json")
        self.assertEqual(observer.endpoints(self.d.root), [])
        etcdstate.write(self.d.root, observer.ENDPOINTS,
                        '["fd00:6b65:1::1", "nonsense"]')
        self.assertEqual(observer.endpoints(self.d.root), [address(0)])
        etcdstate.write(self.d.root, observer.CERT, "not a certificate")
        etcdstate.write(self.d.root, observer.CA, "x")
        self.assertTrue(observer.due(self.d.root, address(3), NOW))
        observer.unmark(self.d.root)
        observer.unmark(self.d.root)

    def test_a_holder_that_refuses_or_is_down(self):
        etcdstate.write(self.d.root, etcdstate.HOLDER, address(0) + "\n")
        self.down.add(address(0))
        with self.assertRaises(StateError) as caught:
            observer.ensure_certificate(self.d)
        self.assertIn("did not sign", str(caught.exception))
        self.down.clear()
        with mock.patch("keel.mesh.etcdmsg.grant", return_value=None):
            with self.assertRaises(StateError):
                observer.ensure_certificate(self.d)
        with mock.patch("keel.mesh.observer._checked",
                        return_value="the certificate is not one"):
            with self.assertRaises(StateError) as caught:
                observer.ensure_certificate(self.d)
        self.assertIn("not one", str(caught.exception))

    def test_a_grant_for_another_key_or_name_is_refused(self):
        etcdstate.write(self.d.root, etcdstate.HOLDER, address(0) + "\n")
        observer.ensure_certificate(self.d)
        other = os.path.join(self.d.root, "other.key")
        with open(other, "w") as fob:
            fob.write(etcdpki.new_key())
        grant = etcdstate.observer_grant(
            self.a.root, etcdpki.request(other), address(3))
        self.assertIn("another key", observer._checked(
            self.d.root, grant, address(3)))
        grant = etcdstate.observer_grant(
            self.a.root, etcdpki.request(os.path.join(
                self.d.root, observer.KEY)), address(2))
        self.assertIn("does not name", observer._checked(
            self.d.root, grant, address(3)))

    def test_the_holder_is_learned_from_the_rosters(self):
        def learned(node, own, mesh, err, now):
            etcdstate.write(self.d.root, etcdstate.HOLDER,
                            address(0) + "\n")
        with mock.patch("keel.mesh.rootholder.asked", learned):
            self.assertEqual(observer.learned_holder(self.d), address(0))
        os.remove(os.path.join(self.d.root, etcdstate.HOLDER))
        with mock.patch("keel.mesh.rootholder.asked",
                        side_effect=OSError("down")):
            self.assertIsNone(observer.learned_holder(self.d))

    def test_a_lease_not_revoked_is_said(self):
        fake = Leased()
        fake.kvs = [target(address(0))]
        said = []
        watch = observer.Observer(
            lambda: fake, MESH.hex(), address(3),
            lambda *a: observer.Result(observer.PRIMARY, 200, ""),
            lambda: NOW, said.append)
        watch.close()
        watch.once()
        fake.refuse["revoke"] = "no leader"
        watch.close()
        self.assertIn("not revoked", said[-1])

    def test_the_rounds_are_said_again_when_etcd_answers(self):
        fake = Leased()
        said = []
        watch = observer.Observer(lambda: fake, MESH.hex(), address(3),
                                  err=said.append)
        fake.refuse["prefix"] = "no leader"
        stop = threading.Event()
        rounds = []

        def wait(seconds):
            rounds.append(seconds)
            fake.refuse.clear()
            return len(rounds) == 2
        watch.loop(stop, wait)
        self.assertIn("written again", said[-1])


if __name__ == "__main__":
    unittest.main()


class TestMeshStatusOfAClient(Formed):
    """keel mesh status on an observer that is no etcd member (keel#379):
    it is an etcd client of the voters, never 'not formed'"""

    def certified(self):
        etcdstate.write(self.d.root, etcdstate.HOLDER, address(0) + "\n")
        observer.ensure_certificate(self.d)

    def test_the_text_names_the_client_and_the_voters(self):
        from keel.mesh import etcdcare
        self.certified()
        with mock.patch("keel.mesh.observer.client",
                        return_value=self.fake):
            found = "\n".join(etcdcare.status(self.d))
        self.assertNotIn("not formed", found)
        self.assertNotIn("etcd form", found)
        self.assertIn("an observer, no etcd member", found)
        self.assertIn("client of 3 voter(s)", found)
        for i in range(3):
            self.assertIn(f"{address(i)}: healthy", found)

    def test_a_voter_that_does_not_answer_is_named(self):
        from keel.mesh import etcdcare
        self.certified()
        self.fake.healthy[etcdstate.client_url(address(1))] = (
            False, "context deadline exceeded")
        with mock.patch("keel.mesh.observer.client",
                        return_value=self.fake):
            found = "\n".join(etcdcare.status(self.d))
        self.assertIn(f"{address(1)}: not healthy (context deadline"
                      " exceeded)", found)

    def test_before_the_certificate_the_text_says_it_waits(self):
        from keel.mesh import etcdcare
        found = "\n".join(etcdcare.status(self.d))
        self.assertNotIn("not formed", found)
        self.assertIn("an observer, no etcd member", found)
        self.assertIn("no observer certificate yet", found)

    def test_off_the_live_system_etcd_is_not_asked(self):
        from keel.mesh import etcdcare
        self.certified()
        with mock.patch("keel.mesh.observer.client",
                        side_effect=AssertionError("asked")):
            found = "\n".join(etcdcare.status(self.d, live=False))
        self.assertIn("client of 3 voter(s)", found)

    def test_the_witness_stays_a_member(self):
        from keel.mesh import etcdcare
        observer.mark(self.c.root)
        self.assertNotIn("no etcd member",
                         "\n".join(etcdcare.status(self.c, live=False)))

    def test_the_report_says_client_and_counts_the_voters(self):
        from keel.mesh import contract, etcdcare
        self.certified()
        self.fake.healthy[etcdstate.client_url(address(2))] = (False, "x")
        with mock.patch("keel.mesh.observer.client",
                        return_value=self.fake):
            found = etcdcare.report(self.d)
        self.assertEqual((found["state"], found["voters"],
                          found["healthy_voters"], found["learners"]),
                         ("client", 3, 2, 0))
        self.assertEqual([one["address"] for one in found["members"]],
                         [address(i) for i in range(3)])
        self.assertFalse(found["members"][2]["healthy"])
        mesh = {"in_mesh": True, "members": [{"reachable": True}],
                "etcd": found}
        self.assertFalse(contract.ready(mesh, "cloud_advanced"))
        self.fake.healthy.clear()
        with mock.patch("keel.mesh.observer.client",
                        return_value=self.fake):
            mesh["etcd"] = etcdcare.report(self.d)
        self.assertTrue(contract.ready(mesh, "cloud_advanced"))

    def test_the_report_before_the_certificate(self):
        from keel.mesh import etcdcare
        found = etcdcare.report(self.d)
        self.assertEqual(found["state"], "client")
        self.assertIn("no observer certificate yet", found["why"])
        self.assertEqual(found["healthy_voters"], None)
        found = etcdcare.report(self.d, live=False)
        self.assertEqual((found["state"], found["why"]), ("client", None))


class TestTheRoleInTheSpec(Formed):
    """installation.role decides voter or client, not the order of the
    mark and the join: an installer applies the spec before the join"""

    def role(self, member, role, etcd_state):
        path = member.node.path
        with open(path) as fob:
            text = fob.read()
        text = text.replace("mode: cloud_advanced\n",
                            f"mode: cloud_advanced\n  role: {role}\n")
        with open(path, "w") as fob:
            fob.write(text)

    def test_a_witness_marked_before_its_join_stays_a_voter(self):
        observer.unmark(self.d.root)
        self.role(self.d, "witness", "enabled")
        observer.mark(self.d.root)
        self.assertFalse(observer.client_only(self.d.root,
                                              self.d.node.document()))
        self.assertIsNotNone(etcd.join_request(self.d))

    def test_a_declared_observer_is_a_client_before_its_mark(self):
        observer.unmark(self.d.root)
        self.role(self.d, "observer", "disabled")
        self.assertTrue(observer.client_only(self.d.root,
                                             self.d.node.document()))
        self.assertIsNone(etcd.join_request(self.d))

    def test_disable_is_refused_while_the_spec_declares_the_role(self):
        self.role(self.d, "observer", "disabled")
        out = []
        with mock.patch("keel.mesh.observer.stop_unit") as stop:
            self.assertEqual(observer.disable(self.d, out.append),
                             exits.USAGE)
        stop.assert_not_called()
        self.assertTrue(observer.marked(self.d.root))
        self.assertIn("installation.role: observer", "\n".join(out))


class TestTheStatusOfADeclaredWitness(TestTheRoleInTheSpec):
    def test_a_witness_marked_before_its_join_is_never_shown_a_client(self):
        from keel.mesh import etcdcare
        observer.unmark(self.d.root)
        self.role(self.d, "witness", "enabled")
        observer.mark(self.d.root)
        found = "\n".join(etcdcare.status(self.d, live=False))
        self.assertNotIn("no etcd member", found)
        self.assertNotEqual(etcdcare.report(self.d, live=False)["state"],
                            "client")
