# Copyright (c) 2026 KeelLinux maintainers
"""The statement that the holder of a pair commits alone (keel#366)

A PostgreSQL holder that commits with no standby acknowledges writes
that the other member may not have: after keel database promote
--old-primary-gone, after the expired lease of the old primary
(keel#165), after the take-back of keel#360, and in the fallback of
keel database watch (0054, amended 2026-11-06). If the other member
claims then, the old holder's rejoin (pg_rewind or the reseed) discards
those writes. Decision 0045, section 11, limit 2: the move waits until
the replica is caught up. The rule: keel never acknowledges a write that
a move it makes by itself can discard.

So the holder states in etcd that it commits alone before it empties
synchronous_standby_names, and the other member does not claim on the
end of the lease while the statement stands:

- the key is `/keel/<mesh id>/etcd/alone/<vip>`, under the keys that
  every member may write (keel.mesh.etcdauth), not under `/vip/<vip>/`,
  which keel.mesh.vipetcd.seen reads as claims, an older keel's too;
- its value is the holder's claim, byte for byte. A statement holds
  only while the counter holds that same claim: a statement of an older
  claim stops nothing, and the next holder removes it;
- the holder writes it in one transaction on the revision of the counter
  that it read with its own claim in it. A holder cut off from the
  majority cannot write it, so it never starts to commit alone while it
  is cut off (keel database watch's fallback included);
- the other member's controller reads it before it claims on the end of
  the lease (keel.mesh.vipetcd.fail_over), and its claim's transaction
  compares the revision it read: a statement written after that read
  makes the claim fail;
- the holder removes it once its standby flushed the position of the
  moment the synchronous line came back (keel.system.dbpgalone).

When the statement stops a claim, the old holder takes the VIP back when
it returns (keel#360: no node claimed after it), and if it never
returns, the operator runs keel database promote --old-primary-gone on
the other member, which claims with no regard to the statement.

A member's certificate may write this key, as the position record of a
MariaDB pair (keel.system.dbposition): a false statement makes a
failover wait for the operator, and never makes a node claim.
"""

from keel.mesh.etcdauth import own_prefix, vip_prefix
from keel.mesh.etcdclient import Client, absent, modified

EPOCH = "epoch"
# what fail_over says when a statement stops its claim
STOPPED_SAID = (
    "vip {vip}: the lease of epoch {epoch} is gone, but its holder stated"
    " that it commits alone, so this node may lack writes that it"
    " acknowledged: no claim (decision 0045, section 11, limit 2). The old"
    " holder takes the VIP back when it returns (keel#360); if it never"
    " returns, run keel database promote --old-primary-gone here"
)


def key(mesh_id: str, vip: str) -> str:
    return f"{own_prefix(mesh_id)}alone/{vip}"


def stated(client: Client, mesh_id: str, vip: str
           ) -> tuple[bytes | None, int]:
    """The statement of `vip` and its revision (None and 0 when there is
    none), read with the majority; raises EtcdError"""
    wanted = key(mesh_id, vip)
    for value in client.prefix(wanted):
        if value.key == wanted:
            raw = value.value
            return (raw if isinstance(raw, bytes) else str(raw).encode(),
                    value.mod_revision)
    return None, 0


def stops(statement: bytes | None, counter: bytes | None) -> bool:
    """Whether a statement stops a claim over the counter's claim: it
    states that same claim"""
    return statement is not None and counter is not None and \
        statement == counter


def state(client: Client, mesh_id: str, vip: str, own: bytes) -> str:
    """The statement written for the claim `own`, by one transaction on
    the counter's revision, only while the counter holds `own`; why
    not, or an empty string. Raises EtcdError"""
    counter = vip_prefix(mesh_id, vip) + EPOCH
    found = [one for one in client.prefix(counter) if one.key == counter]
    if not found:
        return "etcd holds no claim of the VIP"
    value = found[0].value
    value = value if isinstance(value, bytes) else str(value).encode()
    if value != own:
        return "the counter in etcd holds another claim"
    if client.swap([modified(counter, found[0].mod_revision)],
                   [(key(mesh_id, vip), own, None)]):
        return ""
    return "the counter in etcd moved while the statement was written"


def clear(client: Client, mesh_id: str, vip: str, revision: int) -> bool:
    """The statement removed, only when it is still the one read at
    `revision`; whether it was. Raises EtcdError"""
    wanted = key(mesh_id, vip)
    compare = [modified(wanted, revision)] if revision else [absent(wanted)]
    return client.swap(compare, [], deletes=(wanted,))
