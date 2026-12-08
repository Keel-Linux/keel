# Copyright (c) 2026 KeelLinux maintainers
"""The observers of a cloud advanced pair (decision 0045, section 11,
point 2; keel#372)

An observer is a Keel Core node in `cloud_advanced` that is no member of
a pair. It checks the check address of section 10 A of each member of
each pair, on each address family, from outside the sites of the pair,
and writes what it saw to etcd. The move of the pair (0045, section 11,
point 3) reads it. An observer moves nothing itself.

Two forms, one role. The witness (0057) is an etcd voter and an
observer. A second observer is no etcd member: it is marked before it
joins the mesh (`keel mesh observer enable`), so its join sends no etcd
request (keel.mesh.etcd.join_request), it never takes etcd's one
learner place, and it never votes. It reads and writes as a client of
the voters, over the mesh. In production, until a third site exists, the
one small independent machine is the witness and the observer.

**What an observer may do in etcd.** The root's holder signs it a client
certificate, `keel-observer-<address>` (keel.mesh.etcdstate), which is
an etcd user of its own. Its one role (keel.mesh.etcdauth) reads the
check targets under `/keel/<mesh>/check/` and writes under
`/keel/<mesh>/observer/<address>/` only. On the witness too, the
observer uses this certificate, never the member's, so the observer's
process cannot write a key of the pair or of the mesh.

**The targets.** Each member of a pair under etcd writes its own target
to `/keel/<mesh>/check/<vip>/<member address>` (keel.system.
checktarget), which only the pair's two members may write (role
`keel-vip-<vip>`): the name, its public addresses per family, and the token
of the check address. The token is no secret: the body of the check
address is public.

**The check** is the DNS checker's (0045, section 10 A): a TCP
connection to the listed address on 443, the name as SNI and as `Host`,
no check of the certificate, no redirect followed, a timeout of 2 s. The
result for one member and one family:

| Result | What it means |
| --- | --- |
| `primary` | 200 with `keel-primary <token>`: the writable primary |
| `answered` | any other answer (503 from a replica, a redirect, another body), with its status |
| `unreached` | no answer: no connection, no TLS, or the timeout |

**The keys.** Each round (every 5 s) writes, in one transaction, one key
per pair, `/keel/<mesh>/observer/<address>/<vip>`: the observer, the
time of the round, the interval, and per member and family the address,
the result, its status, a detail, and how many rounds in a row gave that
result. The keys are on the observer's lease of 15 s, so the keys of an
observer that stops go away, and an old view never counts as one.
"""

import http.client
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from keel import exits
from keel.mesh import etcdauth, etcdclient, etcdpki, etcdstate, identity
from keel.mesh.etcdclient import Client, EtcdError
from keel.mesh.etcdpki import PkiError
from keel.mesh.etcdstate import StateError
from keel.network.marker import path, write_private

DIR = "var/lib/keel/observer"
MARK = f"{DIR}/enabled"
KEY = f"{DIR}/client.key"
CERT = f"{DIR}/client.crt"
CA = f"{DIR}/root.crt"
ENDPOINTS = f"{DIR}/endpoints.json"
UNIT = "keel-observer.service"
PATH = "/.well-known/keel/primary"
PORT = 443
# the DNS checker's numbers (0045, section 10 J)
EVERY = 5.0
TIMEOUT = 2.0
# three rounds: the keys of an observer that stops go away after that
LEASE_TTL = 15
# one etcdctl call to a voter over a link of 250 ms with loss
CALL_TIMEOUT = 4.0
# renewed with a third of its life left, as every leaf of the root
RENEW_WITH = timedelta(days=etcdpki.LEAF_DAYS / 3)
# the certificate and the voters' list looked at again
TEND_EVERY = 3600.0
MAX_BODY = 256
MAX_DETAIL = 120
PRIMARY, ANSWERED, UNREACHED = "primary", "answered", "unreached"
FAMILIES = {"6": ipaddress.IPv6Address, "4": ipaddress.IPv4Address}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def marked(root: str) -> bool:
    return os.path.exists(path(root, MARK))


def mark(root: str) -> None:
    write_private(root, MARK, "enabled\n")


def unmark(root: str) -> None:
    try:
        os.remove(path(root, MARK))
    except FileNotFoundError:
        pass


def client_only(root: str, doc: dict | None = None) -> bool:
    """A node that is no etcd member. A Patroni copy that is not the etcd
    voter of its centre is one, by the spec (one voter per centre,
    decision 0101, point 3; keel issue 391). Else the spec's
    installation.role decides: `observer` is one, `witness` (a voter) is
    not, whatever the order of the mark and the join. With no role (a
    node of before it): marked, and in no cluster; the witness is marked
    after it is in etcd, so it stays a voter"""
    from keel.spec import validate_patroni
    if validate_patroni.client_only(doc):
        return True
    from keel.spec.validate_appliance import OBSERVER, WITNESS, declared_role
    role = declared_role(doc or {})
    if role == OBSERVER:
        return True
    if role == WITNESS:
        return False
    return marked(root) and etcdstate.cluster(root) is None


# the targets


@dataclass(frozen=True)
class Target:
    """One member of one pair, as it published itself"""

    vip: str
    member: str
    name: str
    addresses: dict[str, tuple[str, ...]]
    token: str


def target_key(mesh_id: str, vip: str, member: str) -> str:
    return f"{etcdauth.check_prefix(mesh_id)}{vip}/{member}"


def target_value(name: str, addresses: dict[str, list[str]],
                 token: str) -> str:
    return json.dumps({"name": name, "token": token, "addresses": {
        family: list(addresses.get(family) or ()) for family in FAMILIES}},
        sort_keys=True)


def _family(found: object, family: str) -> tuple[str, ...]:
    if not isinstance(found, list):
        return ()
    kept = []
    for one in found:
        try:
            kept.append(str(FAMILIES[family](str(one))))
        except ValueError:
            continue
    return tuple(kept)


def targets(values: list, mesh_id: str,
            err: Callable[[str], None]) -> list[Target]:
    """The targets under the check prefix; a damaged one is said and left
    out"""
    from keel.system import pairtoken
    base = etcdauth.check_prefix(mesh_id)
    found = []
    for value in values:
        vip, _, member = value.key[len(base):].partition("/")
        try:
            vip = str(ipaddress.IPv6Address(vip))
            member = str(ipaddress.IPv6Address(member))
            raw = value.value.decode() if isinstance(value.value, bytes) \
                else value.value
            data = json.loads(raw)
            name = data["name"]
            token = data["token"]
            if not isinstance(name, str) or not name or len(name) > 253 \
                    or not pairtoken.valid(token):
                raise ValueError("no name or no token")
            addresses = data.get("addresses") or {}
            if not isinstance(addresses, dict):
                raise ValueError("the addresses are not a mapping")
        except (ValueError, KeyError, TypeError, UnicodeDecodeError) as e:
            err(f"observer: the check target at {value.key} is not taken:"
                f" {e}")
            continue
        found.append(Target(vip, member, name, {
            family: _family(addresses.get(family), family)
            for family in FAMILIES}, token))
    return sorted(found, key=lambda one: (one.vip, one.member))


# the check


@dataclass(frozen=True)
class Result:
    result: str
    status: int | None
    detail: str


class _Connection(http.client.HTTPSConnection):
    """A connection to `address` that sends `name` as SNI"""

    def __init__(self, address: str, name: str, port: int, timeout: float):
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        super().__init__(address, port, timeout=timeout, context=context)
        self._context_ = context
        self._sni = name

    def connect(self) -> None:
        sock = socket.create_connection((self.host, self.port), self.timeout)
        try:
            self.sock = self._context_.wrap_socket(
                sock, server_hostname=self._sni)
        except BaseException:
            sock.close()
            raise


def probe(address: str, name: str, token: str, timeout: float = TIMEOUT,
          port: int = PORT) -> Result:
    """The check address of the node at `address`, as the DNS checker
    asks it; never raises"""
    connection = _Connection(address, name, port, timeout)
    try:
        connection.request("GET", PATH, headers={
            "Host": name, "User-Agent": "keel-observer",
            "Connection": "close"})
        answer = connection.getresponse()
        body = answer.read(MAX_BODY).decode(errors="replace").strip()
        status = answer.status
    except (OSError, http.client.HTTPException, ValueError) as e:
        return Result(UNREACHED, None,
                      (str(e) or type(e).__name__)[:MAX_DETAIL])
    finally:
        connection.close()
    if status == 200 and body == f"keel-primary {token}":
        return Result(PRIMARY, status, "")
    return Result(ANSWERED, status, f"HTTP {status}")


# the rounds


def result_key(mesh_id: str, observer: str, vip: str) -> str:
    return f"{etcdauth.observer_prefix(mesh_id, observer)}{vip}"


def stamp(when: datetime) -> str:
    return when.astimezone(timezone.utc).isoformat(timespec="milliseconds")


class Observer:
    """The rounds of one observer: `client` gives its etcd client,
    `probe` checks one address"""

    def __init__(self, client: Callable[[], Client], mesh_id: str,
                 address: str, check: Callable[[str, str, str], Result]
                 = probe, clock: Callable[[], datetime] = utcnow,
                 err: Callable[[str], None] = print):
        self.client = client
        self.mesh_id = mesh_id
        self.address = address
        self.check = check
        self.clock = clock
        self.err = err
        self.lease: str | None = None
        self.counts: dict[tuple[str, str, str], tuple[str, int]] = {}
        self.written: set[str] = set()
        self.said: set[str] = set()
        self.failed: str | None = None

    def say_once(self, line: str) -> None:
        if line not in self.said:
            self.said.add(line)
            self.err(line)

    def checked(self, found: list[Target]) -> dict:
        asked = {(one.vip, one.member, family): (one.addresses[family][0],
                                                 one.name, one.token)
                 for one in found for family in FAMILIES
                 if one.addresses.get(family)}
        if not asked:
            return {}
        with ThreadPoolExecutor(max_workers=min(8, len(asked))) as pool:
            futures = {where: pool.submit(self.check, *what)
                       for where, what in asked.items()}
        return {where: (asked[where][0], future.result())
                for where, future in futures.items()}

    def documents(self, found: list[Target], results: dict) -> dict:
        at = stamp(self.clock())
        docs: dict[str, dict] = {}
        counts = {}
        for one in found:
            doc = docs.setdefault(one.vip, {
                "observer": self.address, "at": at, "every": EVERY,
                "members": {}})
            seen = doc["members"].setdefault(one.member, {})
            for family in FAMILIES:
                where = (one.vip, one.member, family)
                if where not in results:
                    continue
                address, result = results[where]
                before = self.counts.get(where)
                row = before[1] + 1 if before and \
                    before[0] == result.result else 1
                counts[where] = (result.result, row)
                seen[family] = {"address": address, "result": result.result,
                                "status": result.status,
                                "detail": result.detail, "in_a_row": row}
        self.counts = counts
        return docs

    def lease_for(self, etcd: Client) -> str:
        if self.lease is not None and etcd.keepalive(self.lease) > 0:
            return self.lease
        self.lease = etcd.grant(LEASE_TTL)
        return self.lease

    def once(self) -> dict:
        """One round: read the targets, check them, write the results;
        raises EtcdError"""
        etcd = self.client()
        found = targets(etcd.prefix(etcdauth.check_prefix(self.mesh_id)),
                        self.mesh_id, self.say_once)
        docs = self.documents(found, self.checked(found))
        puts = []
        if docs:
            lease = self.lease_for(etcd)
            puts = [(result_key(self.mesh_id, self.address, vip),
                     json.dumps(doc, sort_keys=True).encode(), lease)
                    for vip, doc in sorted(docs.items())]
        keys = {one[0] for one in puts}
        deletes = tuple(sorted(self.written - keys))
        if puts or deletes:
            etcd.swap([], puts, deletes)
        self.written = keys
        return docs

    def loop(self, stop: threading.Event,
             wait: Callable[[float], bool] | None = None,
             each: Callable[[], None] = lambda: None) -> None:
        """Rounds every EVERY seconds until `stop`; a failure is said once,
        and once when it ends"""
        wait = wait or stop.wait
        while not stop.is_set():
            started = time.monotonic()
            each()
            try:
                self.once()
                if self.failed is not None:
                    self.err("observer: the rounds are written again")
                    self.failed = None
            except (EtcdError, OSError, ValueError) as e:
                if self.failed is None:
                    self.err(f"observer: a round was not written: {e}")
                self.failed = str(e)
            if wait(max(0.0, EVERY - (time.monotonic() - started))):
                break

    def close(self) -> None:
        """The lease revoked, so the keys go at once"""
        if self.lease is None:
            return
        try:
            self.client().revoke(self.lease)
        except EtcdError as e:
            self.err(f"observer: the lease was not revoked ({e}); its keys"
                     f" go in {LEASE_TTL} s")
        self.lease = None


# the certificate and the client


def endpoints(root: str) -> list[str]:
    """The voters' overlay addresses the holder named"""
    try:
        found = json.loads(etcdstate.read(root, ENDPOINTS) or "[]")
    except ValueError:
        return []
    kept = []
    for one in found if isinstance(found, list) else ():
        try:
            kept.append(str(ipaddress.IPv6Address(str(one))))
        except ValueError:
            continue
    return kept


def keep_endpoints(root: str, found: list[str]) -> None:
    kept = [str(ipaddress.IPv6Address(one)) for one in found]
    if kept:
        write_private(root, ENDPOINTS, json.dumps(kept) + "\n")


def client(root: str) -> Client:
    """etcd as this observer: its own certificate, every voter it knows
    (this node's own etcd first when it is one); raises EtcdError"""
    tls = etcdclient.Tls(path(root, CA), path(root, CERT), path(root, KEY))
    if not all(os.path.exists(one) for one in
               (tls.ca, tls.certificate, tls.key)):
        raise EtcdError("this node holds no observer certificate yet")
    where = []
    if etcdstate.cluster(root) is not None:
        where.append(etcdstate.client_url(etcdstate.LOOPBACK))
    where += [etcdstate.client_url(one) for one in endpoints(root)]
    if not where:
        raise EtcdError("this observer knows no etcd voter yet")
    return Client(tuple(dict.fromkeys(where)), tls, CALL_TIMEOUT)


def due(root: str, address: str, now: datetime) -> bool:
    found = etcdpki.blocks(etcdstate.read(root, CERT) or "")
    if not found or not os.path.exists(path(root, CA)):
        return True
    try:
        return etcdpki.not_after(found[0]) - now < RENEW_WITH or \
            etcdpki.addresses(found[0]) != (address,)
    except PkiError:
        return True


def learned_holder(member) -> str | None:
    """The root's holder: known, or learned from the peers' rosters
    (keel.mesh.rootholder)"""
    found = etcdstate.holder(member.root)
    if found:
        return found
    from keel.mesh import etcd, rootholder
    try:
        mesh_id = identity.read(member.root)
        own = etcd.own_key(member)
        if mesh_id is None or own is None:
            return None
        rootholder.asked(member.node, own, mesh_id.hex(), member.err,
                         member.clock())
    except (ValueError, OSError) as e:
        member.err(f"observer: the root CA's holder was not learned: {e}")
        return None
    return etcdstate.holder(member.root)


def _asked(member, csr: str, address: str,
           own: str) -> tuple[etcdstate.Grant, list[str]]:
    from keel.mesh import etcd, etcdmsg
    from keel.mesh.memberlink import LinkError
    from keel.mesh.protocol import ProtocolError
    from keel.mesh.signing import SigningError
    at = learned_holder(member)
    if at is None:
        raise StateError("this node knows no holder of the mesh's root CA"
                         " to ask")
    try:
        found = etcdmsg.loaded(etcd.said(member, etcdmsg.ISSUE, at, {
            "kind": "observer", "csr": csr, "address": address,
            "public_key": own}))
        grant = etcdmsg.grant(found.get("grant"))
        voters = found.get("endpoints") or []
        if not isinstance(voters, list):
            raise ValueError("its endpoints are not a list")
        voters = [str(ipaddress.IPv6Address(str(one))) for one in voters]
    except LinkError as e:
        raise StateError(f"the root CA's holder at {at} did not sign the"
                         f" observer certificate ({e})") from None
    except (SigningError, ProtocolError, ValueError) as e:
        raise StateError(f"the answer from {at} holds no certificate:"
                         f" {e}") from None
    if grant is None:
        raise StateError(f"the answer from {at} holds no certificate")
    return grant, voters


def _checked(root: str, grant: etcdstate.Grant, address: str) -> str | None:
    try:
        if etcdpki.public(grant.certificate) != etcdpki.key_public(
                path(root, KEY)):
            return "the certificate certifies another key, not this node's"
        if etcdpki.is_ca(grant.certificate) or not etcdpki.verified(
                grant.certificate, [], grant.root):
            return "the certificate is not one the root signed"
        if etcdpki.subject(grant.certificate) != \
                etcdstate.observer_name(address):
            return f"the certificate does not name this node ({address})"
        from keel.mesh import rootholder
        held = rootholder.anchor(root)
        if held and etcdpki.fingerprint(held) != etcdpki.fingerprint(
                grant.root):
            return "the certificate is under another root than this node's"
    except PkiError as e:
        return str(e)
    return None


def ensure_certificate(member) -> str | None:
    """The observer's certificate made or renewed when due (`member` is
    this node, keel.mesh.etcd.Etcd); what changed, or None. Raises
    StateError"""
    from keel.mesh import etcd
    root = member.root
    address = etcd.own_address(member.node)
    if not due(root, address, member.clock()):
        return None
    own = etcd.own_key(member)
    if own is None:
        raise StateError("this node has no WireGuard key")
    if not os.path.exists(path(root, KEY)):
        write_private(root, KEY, etcdpki.new_key())
    try:
        csr = etcdpki.request(path(root, KEY))
        if etcdstate.holds_root(root):
            from keel.mesh import etcdserve
            grant, voters = etcdserve.observer_signed(member, csr, address,
                                                      own)
        else:
            grant, voters = _asked(member, csr, address, own)
        problem = _checked(root, grant, address)
    except PkiError as e:
        raise StateError(str(e)) from None
    if problem:
        raise StateError(problem)
    write_private(root, CA, grant.root)
    write_private(root, CERT, grant.certificate)
    keep_endpoints(root, voters)
    return (f"observer: the observer certificate for {address}, signed by"
            f" the mesh's root, until"
            f" {etcdpki.not_after(grant.certificate):%Y-%m-%d}")


def refresh_endpoints(root: str) -> None:
    """The voters asked of etcd again; raises EtcdError"""
    found = [one.address for one in client(root).members()
             if one.address and not one.learner]
    if found:
        keep_endpoints(root, found)


# the commands


def start_unit(out: Callable[[str], None]) -> None:
    _systemctl("start", out)


def stop_unit(out: Callable[[str], None]) -> None:
    _systemctl("stop", out)


def _systemctl(verb: str, out: Callable[[str], None]) -> None:
    try:
        done = subprocess.run(["systemctl", verb, UNIT], capture_output=True,
                              text=True, check=False, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        out(f"observer: systemctl {verb} {UNIT} could not run: {e}")
        return
    if done.returncode != 0:
        out(f"observer: systemctl {verb} {UNIT} failed:"
            f" {(done.stderr or '').strip()[:200]}")


def refusal(doc: dict) -> str | None:
    """Why this node cannot be an observer, or None"""
    from keel.mesh.etcd import MODE
    mode = (doc.get("installation") or {}).get("mode")
    if mode != MODE:
        return (f"an observer runs in {MODE} only, and installation.mode is"
                f" {mode or 'not declared'}")
    if (doc.get("appliance") or {}).get("vip"):
        return ("this node is a member of a pair (appliance.vip): an"
                " observer checks a pair from outside its sites")
    return None


def enable(member, out: Callable[[str], None]) -> int:
    """keel mesh observer enable"""
    doc = member.node.document()
    problem = refusal(doc)
    if problem:
        out(f"Error: {problem}")
        return exits.USAGE
    mark(member.root)
    out("observer: enabled" + (" (no etcd member: it joins etcd as a"
                               " client)" if client_only(member.root, doc)
                               else ""))
    if identity.read(member.root) is not None:
        try:
            said = ensure_certificate(member)
            if said:
                out(said)
        except StateError as e:
            out(f"observer: the certificate waits ({e});"
                f" {UNIT} asks again")
    start_unit(out)
    return exits.OK


def disable(member, out: Callable[[str], None]) -> int:
    """keel mesh observer disable: the rounds stop and the keys go; not
    while the spec declares the role, which apply would turn on again"""
    from keel.spec.validate_appliance import declared_role
    role = declared_role(member.node.document())
    if role is not None:
        out(f"Error: the spec declares installation.role: {role}, and keel"
            " spec apply --system would turn the observer on again: take"
            " the role out of the spec first")
        return exits.USAGE
    unmark(member.root)
    stop_unit(out)
    out("observer: disabled")
    return exits.OK


def status(member, out: Callable[[str], None]) -> int:
    """keel mesh observer status"""
    root = member.root
    out(f"observer: {'enabled' if marked(root) else 'disabled'}"
        + (", no etcd member" if client_only(root, member.node.document())
           else ""))
    found = etcdpki.blocks(etcdstate.read(root, CERT) or "")
    if found:
        out(f"certificate: {etcdpki.subject(found[0])}, until"
            f" {etcdpki.not_after(found[0]):%Y-%m-%d}")
    out(f"voters: {', '.join(endpoints(root)) or 'none known'}")
    if not found or identity.read(root) is None:
        return exits.OK
    from keel.mesh import etcd
    mesh_id = identity.read(root).hex()
    address = etcd.own_address(member.node)
    try:
        values = client(root).prefix(etcdauth.observer_prefix(mesh_id,
                                                              address))
    except EtcdError as e:
        out(f"results: etcd did not answer ({e})")
        return exits.APPLY_FAILED
    for value in values:
        doc = json.loads(value.value)
        out(f"{value.key.rsplit('/', 1)[-1]} at {doc.get('at')}:")
        for at, seen in sorted((doc.get("members") or {}).items()):
            for family, one in sorted(seen.items()):
                out(f"  {at} IPv{family} {one.get('address')}:"
                    f" {one.get('result')} ({one.get('detail') or 'ok'}),"
                    f" {one.get('in_a_row')} in a row")
    return exits.OK


def run(member, stop: threading.Event, err: Callable[[str], None]) -> int:
    """keel mesh observer run: what keel-observer.service runs"""
    from keel.mesh import etcd
    root = member.root
    if not marked(root):
        err("observer: not enabled here (keel mesh observer enable)")
        return exits.OK
    found = identity.read(root)
    if found is None:
        err("observer: this node is in no mesh yet")
        return exits.APPLY_FAILED
    watch = Observer(lambda: client(root), found.hex(),
                     etcd.own_address(member.node), probe, utcnow, err)
    tended = {"at": None}

    def tend() -> None:
        now = time.monotonic()
        if tended["at"] is not None and now - tended["at"] < TEND_EVERY \
                and os.path.exists(path(root, CERT)):
            return
        tended["at"] = now
        try:
            said = ensure_certificate(member)
            if said:
                err(said)
            refresh_endpoints(root)
        except (StateError, EtcdError) as e:
            watch.say_once(f"observer: the certificate or the voters wait:"
                           f" {e}")
    try:
        watch.loop(stop, each=tend)
    finally:
        watch.close()
    return exits.OK
