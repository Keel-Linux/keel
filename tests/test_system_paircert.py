# Copyright (c) 2026 KeelLinux maintainers
"""The certificate of a pair on its replica (decision 0045, section 12)

Keel gets a certificate by ACME http-01 only, and the challenge reaches
only the node that DNS gives: the primary. The replica asks the primary
for its certificate and key on the members' channel, as it asks for the
Anubis key, and keeps a copy that is valid for the names of the pair.
The renewal job runs on the primary only.

The certificates are made with openssl at test time: no key is kept in
the tree.
"""

import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from vip_helpers import KEYS, VIP, Pair, address

from keel.mesh import vipmsg
from keel.mesh.memberlink import LinkError
from keel.mesh.vipnode import VipError
from keel.system import dbpair, paircert, tls

NOW = datetime.now(timezone.utc)
DOMAINS = ["www.example.org", "example.org"]
PEER = "fd00:6b65:f1b::2"


def run(*argv: str, stdin: str | None = None) -> str:
    return subprocess.run(list(argv), input=stdin, capture_output=True,
                          text=True, check=True).stdout


class Pki:
    """A private CA and leaves it signs, in a scratch directory"""

    def __init__(self, where: str):
        self.where = where
        self.ca_key = self.key("ca")
        self.ca = os.path.join(where, "ca.crt")
        run("openssl", "req", "-x509", "-new", "-key", self.ca_key,
            "-subj", "/CN=Test CA", "-days", "30", "-out", self.ca,
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        self.count = 0

    def key(self, name: str, kind: str = "ec") -> str:
        out = os.path.join(self.where, f"{name}.key")
        if kind == "rsa":
            run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt",
                "rsa_keygen_bits:4096", "-out", out)
        else:
            run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                "ec_paramgen_curve:P-256", "-out", out)
        return out

    def leaf(self, names=tuple(DOMAINS), days: int = 80,
             start: datetime | None = None, kind: str = "ec",
             self_signed: bool = False) -> tuple[str, str]:
        """(the chain, leaf first, and the key) as PEM text"""
        self.count += 1
        key = self.key(f"leaf{self.count}", kind)
        csr = os.path.join(self.where, f"leaf{self.count}.csr")
        crt = os.path.join(self.where, f"leaf{self.count}.crt")
        ext = os.path.join(self.where, f"leaf{self.count}.ext")
        with open(ext, "w") as fob:
            fob.write("basicConstraints=CA:FALSE\nsubjectAltName="
                      + ",".join(f"DNS:{n}" for n in names) + "\n"
                      "subjectKeyIdentifier=hash\n"
                      + ("" if self_signed else
                         "authorityKeyIdentifier=keyid\n"))
        run("openssl", "req", "-new", "-key", key, "-subj",
            f"/CN={names[0]}", "-out", csr)
        start = start or NOW - timedelta(days=1)
        end = start + timedelta(days=days)
        stamp = "%Y%m%d%H%M%SZ"
        signer = ["-key", key] if self_signed else \
            ["-CA", self.ca, "-CAkey", self.ca_key]
        run("openssl", "x509", "-req", "-in", csr, *signer,
            "-not_before", start.strftime(stamp),
            "-not_after", end.strftime(stamp), "-extfile", ext,
            "-out", crt)
        with open(crt) as one, open(self.ca) as two, open(key) as three:
            return one.read() + two.read(), three.read()


PKI_DIR = tempfile.mkdtemp()
PKI: Pki | None = None


def setUpModule():
    global PKI
    PKI = Pki(PKI_DIR)


def tearDownModule():
    shutil.rmtree(PKI_DIR, ignore_errors=True)


def put(root: str, chain: str, key: str, dhparam: bool = True) -> None:
    for relative, text, mode in (
            (paircert.CHAIN, chain, 0o644), (paircert.KEYFILE, key, 0o600),
            (paircert.COMBINED, chain + key, 0o600)):
        target = os.path.join(root, relative)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                          mode), "w") as fob:
            fob.write(text)
        os.chmod(target, mode)
    if dhparam:
        with open(os.path.join(root, paircert.DHPARAM), "w") as fob:
            fob.write("-----BEGIN DH PARAMETERS-----\nAA==\n"
                      "-----END DH PARAMETERS-----\n")


def spec(acme: bool = True, domains=tuple(DOMAINS)) -> dict:
    found: dict = {"appliance": {"vip": VIP}}
    if acme:
        found["tls"] = {"acme": {"enabled": True, "domains": list(domains)}}
    return found


def pair(role: str | None) -> dbpair.PairState:
    return dbpair.PairState(VIP, "own-key", "peer-key", PEER, role=role)


class TestTheBundle(unittest.TestCase):
    def test_a_leaf_a_ca_issued_with_its_own_key_is_taken(self):
        chain, key = PKI.leaf()
        found, why = paircert.checked(chain + key, NOW)
        self.assertIsNone(why)
        self.assertEqual(found.chain, chain)
        self.assertEqual(found.key, key)
        self.assertIn("www.example.org", found.leaf.names)

    def test_a_self_signed_certificate_is_refused(self):
        chain, key = PKI.leaf(self_signed=True)
        found, why = paircert.checked(chain.split(
            "-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n"
            + key, NOW)
        self.assertIsNone(found)
        self.assertIn("self-signed", why)

    def test_an_expired_certificate_is_refused(self):
        chain, key = PKI.leaf(start=NOW - timedelta(days=100), days=90)
        found, why = paircert.checked(chain + key, NOW)
        self.assertIsNone(found)
        self.assertIn("expired", why)

    def test_a_key_of_another_certificate_is_refused(self):
        chain, _ = PKI.leaf()
        _, other = PKI.leaf()
        found, why = paircert.checked(chain + other, NOW)
        self.assertIsNone(found)
        self.assertIn("key does not belong", why)

    def test_a_chain_with_no_key_is_refused(self):
        chain, _ = PKI.leaf()
        found, why = paircert.checked(chain, NOW)
        self.assertIsNone(found)
        self.assertIn("no private key", why)

    def test_text_with_no_certificate_is_refused(self):
        found, why = paircert.checked("nothing here", NOW)
        self.assertIsNone(found)
        self.assertIn("no certificate", why)

    def test_a_certificate_openssl_cannot_read_is_refused(self):
        _, key = PKI.leaf()
        found, why = paircert.checked(
            "-----BEGIN CERTIFICATE-----\nAAAA\n"
            "-----END CERTIFICATE-----\n" + key, NOW)
        self.assertIsNone(found)
        self.assertIn("could not parse", why)

    def test_no_openssl_means_no_match(self):
        chain, key = PKI.leaf()
        real = subprocess.run

        def gone(argv, *args, **kwargs):
            if "-pubkey" in argv or "pkey" in argv:
                raise OSError("no openssl")
            return real(argv, *args, **kwargs)
        with mock.patch("keel.system.paircert.subprocess.run",
                        side_effect=gone):
            found, why = paircert.checked(chain + key, NOW)
        self.assertIsNone(found)
        self.assertIn("key does not belong", why)

    def test_text_over_the_limit_is_refused_before_openssl_reads_it(self):
        with mock.patch("keel.inspect.certificate.subprocess.run") as ran:
            found, why = paircert.checked(
                "x" * (paircert.MAX_VALUE + 1), NOW)
        self.assertIsNone(found)
        self.assertIn("larger than", why)
        ran.assert_not_called()

    def test_an_rsa_4096_chain_and_key_fit_the_limits(self):
        """A full chain and an RSA 4096 key are some KB: the size a pair
        shares for its Anubis key (vipmsg.MAX_SECRET, 256) is too small"""
        chain, key = PKI.leaf(kind="rsa")
        found, why = paircert.checked(chain + key, NOW)
        self.assertIsNone(why)
        answer = json.dumps({"value": found.value()}).encode()
        self.assertLess(len(answer), paircert.MAX_VALUE)
        from keel.mesh import bridge
        import base64
        self.assertLess(len(base64.b64encode(
            json.dumps({"value": "x" * paircert.MAX_VALUE}).encode()))
            + 1024, bridge.MAX_MESSAGE)
        self.assertGreater(len(found.value()), vipmsg.MAX_SECRET)

    def test_the_key_never_goes_on_a_command_line(self):
        chain, key = PKI.leaf()
        seen = []
        real = subprocess.run

        def spy(argv, *args, **kwargs):
            seen.append(" ".join(argv))
            return real(argv, *args, **kwargs)
        with mock.patch("keel.system.paircert.subprocess.run",
                        side_effect=spy):
            paircert.checked(chain + key, NOW)
        self.assertTrue(seen)
        body = key.split("\n")[1]
        self.assertFalse(any(body in line for line in seen))


class TestWhatTheNodeHolds(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)

    def test_a_ca_issued_certificate_is_given(self):
        chain, key = PKI.leaf()
        put(self.root, chain, key)
        self.assertEqual(paircert.give(self.root, NOW), chain + key)

    def test_a_self_signed_certificate_is_not_given(self):
        chain, key = PKI.leaf(self_signed=True)
        put(self.root, chain.split("-----END CERTIFICATE-----")[0]
            + "-----END CERTIFICATE-----\n", key)
        self.assertIsNone(paircert.give(self.root, NOW))

    def test_a_key_that_is_not_text_is_not_given(self):
        chain, _ = PKI.leaf()
        put(self.root, chain, "x")
        with open(os.path.join(self.root, paircert.KEYFILE), "wb") as fob:
            fob.write(b"\xff\xfe\x00")
        self.assertIsNone(paircert.give(self.root, NOW))

    def test_no_certificate_is_not_given(self):
        self.assertIsNone(paircert.give(self.root, NOW))

    def test_why_nothing_is_given_names_a_key_of_another_certificate(self):
        """keel#354: the reason goes in the 404 and in the giver's log"""
        chain, _ = PKI.leaf()
        _, other = PKI.leaf()
        put(self.root, chain, other)
        self.assertIsNone(paircert.give(self.root, NOW))
        self.assertEqual(paircert.withheld(self.root, NOW),
                         "the key does not belong to the certificate")

    def test_why_nothing_is_given_when_no_certificate_is_there(self):
        self.assertIn("no certificate and key",
                      paircert.withheld(self.root, NOW))

    def test_nothing_is_withheld_when_the_certificate_is_given(self):
        chain, key = PKI.leaf()
        put(self.root, chain, key)
        self.assertIsNone(paircert.withheld(self.root, NOW))


class TestTheChannel(Pair):
    def setUp(self):
        super().setUp()
        patcher = mock.patch("keel.system.dbpair.wgkeys.public",
                             side_effect=lambda path: (KEYS[int(
                                 path.split("/n")[1][0])], None))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_other_member_gets_the_certificate_and_its_key(self):
        self.nodes()
        chain, key = PKI.leaf()
        put(self.all[0].root, chain, key)
        found = paircert.ask(self.all[1], VIP, address(0))
        self.assertEqual(found, chain + key)
        self.assertIn("tls/certificate secret given to", self.text(0))
        self.assertNotIn(key.split("\n")[1], self.text(0))

    def test_a_member_outside_the_pair_gets_nothing(self):
        self.nodes()
        chain, key = PKI.leaf()
        put(self.all[0].root, chain, key)
        with self.assertRaisesRegex(paircert.Later, "did not answer"):
            paircert.ask(self.all[2], VIP, address(0))
        self.assertIn("not the other member", self.text(0))

    def test_a_node_with_no_ca_certificate_says_so(self):
        self.nodes()
        with self.assertRaisesRegex(paircert.Later, "holds no certificate"):
            paircert.ask(self.all[1], VIP, address(0))

    def test_a_key_of_another_certificate_is_said_on_both_nodes(self):
        """keel#354: the replica says the real reason, and the node with
        the fault logs it"""
        self.nodes()
        chain, _ = PKI.leaf()
        _, other = PKI.leaf()
        put(self.all[0].root, chain, other)
        with self.assertRaisesRegex(
                paircert.Later,
                "holds no certificate to give: the key does not belong to"
                " the certificate"):
            paircert.ask(self.all[1], VIP, address(0))
        self.assertIn("tls/certificate secret not given to", self.text(0))
        self.assertIn("the key does not belong to the certificate",
                      self.text(0))
        self.assertNotIn(other.split("\n")[1], self.text(0))

    def test_a_peer_of_0_23_119_that_holds_none_is_still_understood(self):
        here = mock.Mock()
        here.say.side_effect = LinkError(
            "[fd00::1]:51821 refused: this node holds no certificate that"
            " a certificate authority issued")
        with self.assertRaisesRegex(paircert.Later,
                                    "holds no certificate that a CA"):
            paircert.ask(here, VIP, PEER)

    def test_a_peer_with_an_older_keel_is_asked_again_later(self):
        """A keel before this change refuses the name with 400: during an
        upgrade of the pair that is no failure"""
        here = mock.Mock()
        here.say.side_effect = LinkError(
            "[fd00::1]:51821 refused: no shared secret is named"
            " 'tls/certificate'")
        with self.assertRaisesRegex(paircert.Later, "older keel"):
            paircert.ask(here, VIP, PEER)

    def test_an_answer_with_no_value_is_an_error(self):
        here = mock.Mock()
        here.say.return_value = b'{"value": 3}'
        with self.assertRaises(VipError):
            paircert.ask(here, VIP, PEER)

    def test_an_answer_that_is_not_json_is_an_error(self):
        here = mock.Mock()
        here.say.return_value = b"not json"
        with self.assertRaisesRegex(VipError, "answered no certificate"):
            paircert.ask(here, VIP, PEER)

    def test_this_node_speaks_as_the_anubis_key_ask_does(self):
        with mock.patch("keel.system.anubiskey.here_of",
                        return_value="here") as made:
            self.assertEqual(paircert.here_of("/r", "/r/spec"), "here")
        made.assert_called_once_with("/r", "/r/spec")

    def test_the_name_is_a_shared_secret(self):
        self.assertIn(paircert.NAME, vipmsg.SECRET_NAMES)


class TestTheFollow(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        self.out: list[str] = []
        self.ran: list[tuple] = []
        self.offered: str | None = None
        self.asked = 0
        self.alerts: list = []

    def runner(self, argv, **kwargs):
        self.ran.append(tuple(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")

    def ask(self, *args):
        self.asked += 1
        if isinstance(self.offered, Exception):
            raise self.offered
        return self.offered

    def follow(self, role, doc=None, now=NOW) -> bool:
        with mock.patch.object(paircert, "ask", side_effect=self.ask), \
                mock.patch.object(paircert, "here_of"), \
                mock.patch.object(paircert.alerting, "alert",
                                  return_value=True) as alerted:
            done = paircert.follow(
                self.root, spec() if doc is None else doc, "spec",
                pair(role), self.out.append, self.out.append, now=now,
                runner=self.runner)
        self.alerts += alerted.call_args_list
        return done

    def units(self, *names):
        where = os.path.join(self.root, "usr/lib/systemd/system")
        os.makedirs(where, exist_ok=True)
        for name in names:
            open(os.path.join(where, name), "w").close()

    def cron(self, mode: int | None = 0o755) -> str:
        target = os.path.join(self.root, tls.CRON)
        if mode is not None:
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "w") as fob:
                fob.write("#!/bin/bash\n")
            os.chmod(target, mode)
        return target

    def mode(self, relative) -> int:
        return stat.S_IMODE(os.stat(os.path.join(self.root, relative))
                            .st_mode)

    def read(self, relative) -> str:
        with open(os.path.join(self.root, relative)) as fob:
            return fob.read()

    def test_a_replica_with_a_self_signed_copy_takes_the_primary_s(self):
        own, own_key = PKI.leaf(self_signed=True)
        put(self.root, own, own_key)
        self.units("nginx.service")
        chain, key = PKI.leaf()
        self.offered = chain + key
        self.assertTrue(self.follow(dbpair.REPLICA))
        self.assertEqual(self.read(paircert.CHAIN), chain)
        self.assertEqual(self.read(paircert.KEYFILE), key)
        combined = self.read(paircert.COMBINED)
        self.assertTrue(combined.startswith(chain + key))
        self.assertIn("BEGIN DH PARAMETERS", combined)
        self.assertEqual(self.mode(paircert.KEYFILE), 0o600)
        self.assertEqual(self.mode(paircert.COMBINED), 0o600)
        self.assertEqual(self.mode(paircert.CHAIN), 0o644)
        self.assertIn(("systemctl", "try-reload-or-restart",
                       "nginx.service"), self.ran)
        self.assertIn("copied the primary's certificate", "\n".join(self.out))

    def test_a_replica_with_no_certificate_at_all_writes_new_files(self):
        chain, key = PKI.leaf()
        self.offered = chain + key
        self.assertTrue(self.follow(dbpair.REPLICA))
        self.assertEqual(self.mode(paircert.KEYFILE), paircert.KEY_MODE)
        self.assertEqual(self.read(paircert.COMBINED), chain + key)
        # no web server unit on this machine: nothing to reload
        self.assertEqual([r for r in self.ran if r[0] == "systemctl"], [])

    def test_a_copy_that_is_not_due_asks_nothing(self):
        chain, key = PKI.leaf(days=80)
        put(self.root, chain, key)
        self.assertTrue(self.follow(dbpair.REPLICA))
        self.assertEqual(self.asked, 0)

    def test_a_copy_inside_the_renewal_window_asks(self):
        chain, key = PKI.leaf(start=NOW - timedelta(days=70), days=90)
        put(self.root, chain, key)
        newer, newer_key = PKI.leaf(days=90)
        self.offered = newer + newer_key
        self.follow(dbpair.REPLICA)
        self.assertEqual(self.asked, 1)
        self.assertEqual(self.read(paircert.CHAIN), newer)

    def test_a_copy_that_lacks_a_declared_name_asks(self):
        chain, key = PKI.leaf(names=("www.example.org",))
        put(self.root, chain, key)
        newer, newer_key = PKI.leaf()
        self.offered = newer + newer_key
        self.follow(dbpair.REPLICA)
        self.assertEqual(self.read(paircert.CHAIN), newer)

    def test_the_replica_asks_at_most_once_an_hour(self):
        """keel database watch runs each 30 s: the private key does not
        cross the channel, and the primary logs no line, at each run"""
        self.offered = paircert.Later("the other node holds no"
                                      " certificate yet")
        self.follow(dbpair.REPLICA)
        self.follow(dbpair.REPLICA, now=NOW + timedelta(minutes=59))
        self.assertEqual(self.asked, 1)
        self.follow(dbpair.REPLICA, now=NOW + timedelta(minutes=61))
        self.assertEqual(self.asked, 2)

    def test_an_offer_older_than_the_copy_is_not_taken(self):
        chain, key = PKI.leaf(start=NOW - timedelta(days=70), days=90)
        put(self.root, chain, key)
        older, older_key = PKI.leaf(start=NOW - timedelta(days=75), days=90)
        self.offered = older + older_key
        self.assertTrue(self.follow(dbpair.REPLICA))
        self.assertEqual(self.read(paircert.CHAIN), chain)
        self.assertIn("not newer", "\n".join(self.out))

    def test_an_offer_that_lacks_a_declared_name_is_not_taken(self):
        self.offered = "".join(PKI.leaf(names=("www.example.org",)))
        self.assertTrue(self.follow(dbpair.REPLICA))
        self.assertFalse(os.path.exists(
            os.path.join(self.root, paircert.KEYFILE)))
        self.assertIn("example.org", "\n".join(self.out))

    def test_a_bad_offer_is_said_and_nothing_is_written(self):
        chain, _ = PKI.leaf()
        _, other = PKI.leaf()
        self.offered = chain + other
        self.assertTrue(self.follow(dbpair.REPLICA))
        self.assertFalse(os.path.exists(
            os.path.join(self.root, paircert.KEYFILE)))
        self.assertIn("key does not belong", "\n".join(self.out))

    def test_a_peer_that_cannot_give_one_yet_is_no_failure(self):
        self.offered = paircert.Later("the other node did not answer")
        self.assertTrue(self.follow(dbpair.REPLICA))
        self.assertIn("did not answer", "\n".join(self.out))
        self.assertEqual(self.alerts, [])

    def test_a_peer_error_is_said_and_is_no_failure(self):
        self.offered = VipError("the other node answered no certificate")
        self.assertTrue(self.follow(dbpair.REPLICA))
        self.assertIn("answered no certificate", "\n".join(self.out))

    def test_a_write_that_fails_is_a_failure(self):
        self.offered = "".join(PKI.leaf())
        with mock.patch.object(paircert, "write_like",
                               side_effect=OSError("disk full")):
            self.assertFalse(self.follow(dbpair.REPLICA))
        self.assertIn("disk full", "\n".join(self.out))

    def test_a_failed_write_leaves_no_temporary_file(self):
        target = os.path.join(self.root, paircert.KEYFILE)
        with mock.patch("keel.system.paircert.os.replace",
                        side_effect=OSError("read-only file system")):
            with self.assertRaises(OSError):
                paircert.write_like(self.root, paircert.KEYFILE, "x", 0o600)
        self.assertEqual(os.listdir(os.path.dirname(target)), [])

    def test_a_reload_that_fails_is_said(self):
        self.units("nginx.service")
        self.offered = "".join(PKI.leaf())

        def failed(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 1, "", "nginx: bad")
        with mock.patch.object(paircert, "ask", side_effect=self.ask), \
                mock.patch.object(paircert, "here_of"):
            self.assertTrue(paircert.follow(
                self.root, spec(), "spec", pair(dbpair.REPLICA),
                self.out.append, self.out.append, now=NOW, runner=failed))
        self.assertIn("reload of nginx.service failed: nginx: bad",
                      "\n".join(self.out))

    def test_a_state_file_that_cannot_be_written_is_a_failure(self):
        self.offered = paircert.Later("no answer")
        with mock.patch.object(paircert, "_save",
                               side_effect=OSError("read-only file system")):
            self.assertFalse(self.follow(dbpair.REPLICA))
        self.assertIn("could not be kept: read-only", "\n".join(self.out))

    def test_a_renewal_job_that_cannot_change_is_a_failure(self):
        self.cron(0o755)
        with mock.patch.object(paircert.os, "chmod",
                               side_effect=OSError("operation not"
                                                   " permitted")):
            self.assertFalse(self.follow(dbpair.REPLICA))

    def test_a_copy_that_is_not_text_is_no_copy(self):
        target = os.path.join(self.root, paircert.COMBINED)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as fob:
            fob.write(b"\xff\xfe\x00 not text")
        self.offered = "".join(PKI.leaf())
        self.assertTrue(self.follow(dbpair.REPLICA))
        self.assertIn("copied the primary's certificate",
                      "\n".join(self.out))

    def test_the_renewal_job_is_off_on_a_replica(self):
        target = self.cron(0o755)
        self.offered = paircert.Later("no answer")
        self.follow(dbpair.REPLICA)
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode) & 0o111, 0)
        self.assertIn("renewal job off", "\n".join(self.out))

    def test_the_renewal_job_is_on_on_the_primary(self):
        target = self.cron(0o644)
        chain, key = PKI.leaf()
        put(self.root, chain, key)
        self.follow(dbpair.PRIMARY)
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode) & 0o111,
                         0o111)
        self.assertEqual(self.asked, 0)

    def test_a_primary_with_no_renewal_job_gets_confconsole_s(self):
        source = os.path.join(self.root, paircert.CRON_SOURCE)
        os.makedirs(os.path.dirname(source), exist_ok=True)
        with open(source, "w") as fob:
            fob.write("#!/bin/bash\n# confconsole's\n")
        chain, key = PKI.leaf()
        put(self.root, chain, key)
        self.follow(dbpair.PRIMARY)
        target = os.path.join(self.root, tls.CRON)
        self.assertEqual(self.read(tls.CRON), "#!/bin/bash\n# confconsole's\n")
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o755)

    def test_a_primary_that_cannot_renew_alerts_once(self):
        """A replica that became the primary has no ACME account of its
        own: the renewal job cannot run there, and that is said"""
        chain, key = PKI.leaf(start=NOW - timedelta(days=70), days=90)
        put(self.root, chain, key)
        self.cron(0o755)
        self.follow(dbpair.PRIMARY)
        self.assertEqual(len(self.alerts), 1)
        self.assertIn("no ACME account", self.alerts[0].args[3])
        self.follow(dbpair.PRIMARY, now=NOW + timedelta(minutes=1))
        self.assertEqual(len(self.alerts), 1)

    def test_the_alert_comes_again_after_a_renewal(self):
        chain, key = PKI.leaf(start=NOW - timedelta(days=70), days=90)
        put(self.root, chain, key)
        self.follow(dbpair.PRIMARY)
        renewed, renewed_key = PKI.leaf(days=90)
        put(self.root, renewed, renewed_key)
        self.follow(dbpair.PRIMARY)
        self.assertNotIn("no_account", paircert._state(self.root))
        self.assertEqual(len(self.alerts), 1)

    def test_a_primary_with_a_valid_certificate_alerts_nothing(self):
        chain, key = PKI.leaf(days=80)
        put(self.root, chain, key)
        self.cron(0o755)
        self.follow(dbpair.PRIMARY)
        self.assertEqual(self.alerts, [])

    def test_a_spec_with_no_acme_does_nothing(self):
        target = self.cron(0o755)
        self.assertTrue(self.follow(dbpair.REPLICA, doc=spec(acme=False)))
        self.assertEqual(self.asked, 0)
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o755)
        self.assertEqual(self.out, [])

    def test_a_node_before_any_claim_does_nothing(self):
        self.assertTrue(self.follow(None))
        self.assertEqual(self.asked, 0)

    def test_a_replica_that_does_not_know_its_peer_waits(self):
        with mock.patch.object(paircert, "ask") as asked:
            done = paircert.follow(
                self.root, spec(), "spec",
                dbpair.PairState(VIP, "own-key", role=dbpair.REPLICA),
                self.out.append, self.out.append, now=NOW,
                runner=self.runner)
        self.assertTrue(done)
        asked.assert_not_called()
        self.assertIn("keel vip pair", "\n".join(self.out))


class TestTheRequestOnAReplica(unittest.TestCase):
    """An http-01 challenge reaches the primary only: a request on the
    replica fails, and each failure counts in the limit of the CA"""

    def state(self, role):
        from test_system_tls import state
        return state(live=True, acme_wrapper=True, acme_account=True,
                     now=NOW, pair_role=role)

    def test_the_replica_requests_nothing(self):
        steps = tls.plan_tls({"acme": {"enabled": True,
                                       "domains": DOMAINS}},
                             self.state(dbpair.REPLICA))
        actions = steps[0].actions
        self.assertFalse(any(type(a).__name__ == "Run" for a in actions))
        self.assertTrue(any("replica of its pair" in getattr(a, "summary", "")
                            for a in actions))

    def test_the_primary_still_requests(self):
        steps = tls.plan_tls({"acme": {"enabled": True,
                                       "domains": DOMAINS}},
                             self.state(dbpair.PRIMARY))
        self.assertTrue(any(type(a).__name__ == "Run"
                            for a in steps[0].actions))


if __name__ == "__main__":
    unittest.main()
