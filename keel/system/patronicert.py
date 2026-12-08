# Copyright (c) 2026 KeelLinux maintainers
"""Patroni's client certificate for etcd, and its etcd user (keel#391)

Patroni speaks only to etcd's JSON gateway (keel.mesh.etcdconf), which
refuses a client certificate with a common name. So the root's holder
signs for each copy a client certificate with no CN (its O is the etcd
user's name, its SAN the copy's address), and Patroni acts as the etcd
user `keel-patroni-<scope>` by its password, `patroni.etcd.secret` of
the spec. That user's one role holds the keys of its cluster alone
(keel.mesh.etcdauth).

`ensure`, from keel spec apply (the action EnsurePatroniCert), asks for
the certificate when it is missing, has a third of its life left, or was
asked with another password: the request carries the scope, the copies'
addresses and the password, and the holder sets the password on the
user each time it signs. The holder keeps the scope bound to the copies
of the first request, and signs only for one of them. keel mesh applies
the spec every 15 minutes, so the 30-day leaf is renewed with no person.

The files, under /etc/keel/patroni, which Patroni reads as postgres:
`<scope>.key` (0600), `<scope>.crt` and `ca.crt` (the mesh's root, so a
copy that is no etcd member has it too), and `<scope>.sent`, a keyed
hash of the password the holder was last given, never the password.
"""

import hashlib
import hmac
import os
import pwd
from collections.abc import Callable
from datetime import datetime, timedelta

from keel.mesh import etcdpki, etcdstate
from keel.mesh.etcdpki import PkiError
from keel.mesh.etcdstate import StateError
from keel.network.marker import path, write_private
from keel.system import patroniconf as conf

RENEW_WITH = timedelta(days=etcdpki.LEAF_DAYS // 3)
OWNER = "postgres"
PUBLIC_MODE = 0o644
DIR_MODE = 0o750

# csr, this copy's address, the copies' addresses, the scope, the
# password: the holder's grant
Sign = Callable[[str, str, tuple[str, ...], str, str], etcdstate.Grant]


def sent_path(scope: str) -> str:
    return f"{conf.CLIENT_DIR}/{scope}.sent"


def _rel(absolute: str) -> str:
    return absolute.lstrip("/")


def _sent(certificate: str, password: str) -> str:
    """A hash of the password keyed by the certificate: it changes with
    each new certificate, and says nothing of the password"""
    return hmac.new(certificate.encode(), password.encode(),
                    hashlib.sha256).hexdigest()


def due(root: str, patroni: dict, password: str, now: datetime) -> bool:
    """Whether the certificate is to be asked: missing, with a third of
    its life left, for another address, or given another password"""
    scope = str(patroni["scope"])
    found = etcdpki.blocks(etcdstate.read(
        root, _rel(conf.client_cert(scope))) or "")
    if not found or not all(os.path.exists(path(root, _rel(one))) for one in
                            (conf.client_key(scope), conf.ETCD_CA)):
        return True
    address = str(conf.own_copy(patroni)["address"])
    try:
        if etcdpki.not_after(found[0]) - now < RENEW_WITH or \
                etcdpki.addresses(found[0]) != (address,):
            return True
    except PkiError:
        return True
    return (etcdstate.read(root, sent_path(scope)) or "").strip() != \
        _sent(found[0], password)


def _checked(root: str, scope: str, grant: etcdstate.Grant,
             address: str) -> str | None:
    try:
        if etcdpki.public(grant.certificate) != etcdpki.key_public(
                path(root, _rel(conf.client_key(scope)))):
            return "the certificate certifies another key, not this copy's"
        if etcdpki.is_ca(grant.certificate) or not etcdpki.verified(
                grant.certificate, [], grant.root):
            return "the certificate is not one the root signed"
        if etcdpki.addresses(grant.certificate) != (address,):
            return f"the certificate does not name this copy ({address})"
        if etcdpki.subject(grant.certificate):
            return "the certificate has a common name, which etcd's" \
                " gateway refuses"
        from keel.mesh import rootholder
        held = rootholder.anchor(root)
        if held and etcdpki.fingerprint(held) != etcdpki.fingerprint(
                grant.root):
            return "the certificate is under another root than this node's"
    except PkiError as e:
        return str(e)
    return None


def _postgres(*paths: str) -> None:
    """Each path owned by postgres, where that user exists"""
    try:
        found = pwd.getpwnam(OWNER)
    except KeyError:
        return
    for one in paths:
        os.chown(one, found.pw_uid, found.pw_gid)


def ensure(root: str, patroni: dict, password: str, now: datetime,
           sign: Sign, owner: Callable[..., None] | None = None
           ) -> str | None:
    """The certificate asked and written when due; what changed, or
    None. Raises StateError"""
    if not due(root, patroni, password, now):
        return None
    scope = str(patroni["scope"])
    address = str(conf.own_copy(patroni)["address"])
    copies = tuple(str(one["address"]) for one in patroni["copies"])
    key = _rel(conf.client_key(scope))
    if not os.path.exists(path(root, key)):
        write_private(root, key, etcdpki.new_key())
    try:
        grant = sign(etcdpki.request(path(root, key)), address, copies,
                     scope, password)
    except PkiError as e:
        raise StateError(str(e)) from None
    problem = _checked(root, scope, grant, address)
    if problem:
        raise StateError(problem)
    for relative, text in ((_rel(conf.client_cert(scope)),
                            grant.certificate), (_rel(conf.ETCD_CA),
                                                 grant.root)):
        write_private(root, relative, text)
        os.chmod(path(root, relative), PUBLIC_MODE)
    write_private(root, sent_path(scope),
                  _sent(grant.certificate, password) + "\n")
    directory = path(root, conf.CLIENT_DIR)
    os.chmod(directory, DIR_MODE)
    (owner or _postgres)(directory, path(root, key),
                         path(root, _rel(conf.client_cert(scope))))
    return (f"Patroni's client certificate for etcd ({scope}, no common"
            f" name), signed by the mesh's root, until"
            f" {etcdpki.not_after(grant.certificate):%Y-%m-%d}; the etcd"
            f" user {etcdstate.patroni_name(scope)} has the spec's password")


def asked(member, csr: str, address: str, copies: tuple[str, ...],
          scope: str, password: str) -> etcdstate.Grant:
    """The holder's grant: signed here when this node holds the root,
    else asked over the members' channel (`member` is this node,
    keel.mesh.etcd.Etcd). Raises StateError"""
    from keel.mesh import etcd, etcdmsg, etcdserve
    from keel.mesh.memberlink import LinkError
    from keel.mesh.protocol import ProtocolError
    from keel.mesh.signing import SigningError
    own = etcd.own_key(member)
    if own is None:
        raise StateError("this node has no WireGuard key")
    if etcdstate.holds_root(member.root):
        return etcdserve.patroni_signed(member, csr, address, own, scope,
                                        copies, password)
    from keel.system import dbtls
    at = etcdstate.holder(member.root) or dbtls._learned(member)
    if at is None:
        raise StateError("this node knows no holder of the mesh's root CA"
                         " to ask")
    try:
        found = etcdmsg.loaded(etcd.said(member, etcdmsg.ISSUE, at, {
            "kind": "patroni", "csr": csr, "address": address,
            "public_key": own, "scope": scope, "copies": list(copies),
            "password": password}))
        grant = etcdmsg.grant(found.get("grant"))
    except LinkError as e:
        raise StateError(f"the root CA's holder at {at} did not sign"
                         f" Patroni's certificate ({e})") from None
    except (SigningError, ProtocolError, ValueError) as e:
        raise StateError(f"the answer from {at} holds no certificate:"
                         f" {e}") from None
    if grant is None:
        raise StateError(f"the answer from {at} holds no certificate")
    return grant
