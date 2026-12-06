# Copyright (c) 2026 KeelLinux maintainers
"""The PostgreSQL holder that commits alone (keel#366)

A holder commits with no standby when synchronous_standby_names is
empty: keel database follow writes that after --old-primary-gone, the
expired lease of the old primary or the take-back of keel#360, and keel
database watch writes it at its fallback (0054). Every write it then
acknowledges may be missing on the other member. Two rules keep a move
that keel makes by itself from discarding such a write:

1. **The statement first.** The holder states in etcd that it commits
   alone (keel.mesh.vipalone) before it empties the line, and the other
   member does not claim on the end of the lease while the statement
   stands. A holder that cannot write it (cut off from the majority, or
   no claim of its own in the counter) does not commit alone: its
   commits wait for the standby. The statement is removed once the
   synchronous line is back and the standby flushed what the holder
   wrote until then (settle).
2. **The doubt stops it.** A holder that commits alone and has had no
   renewal of its lease that the majority confirmed for
   keel.mesh.vipetcd.DOUBT s (the mark of keel#195) is stopped: a
   stopped server takes no writes, and PostgreSQL cannot be made read
   only while it runs. keel database follow does this first, before it
   asks anything of the other member or waits for a lock, as the
   twin of the MariaDB holder's read only (keel.system.dbfollow).
   It starts again once a renewal is confirmed.

The timing of rule 2, with t0 the send of the last renewal the majority
confirmed: the mark is at t0 + DOUBT (6 s), plus one turn and one call
(at most 2.2 s); the path unit starts keel database follow at once,
and the stop is its first step. The other member claims at the earliest
at t0 + GRACE (19 s, a lease revoked) or t0 + TTL (20 s, a lease that
expired): etcd counts a lease's time from a renewal it answered, which
is at or after its send. Rule 1 holds without rule 2: rule 2 keeps a cut
off holder from taking writes that only the take-back would keep.

Without etcd (no cluster) there is no claim on the end of a lease, so
there is nothing to state.
"""

import os
import subprocess
import time

from keel.mesh import etcdclient, etcdstate, identity, vipalone
from keel.mesh import vip as vipstate
from keel.mesh.etcdclient import EtcdError
from keel.system import dbpgpromote, dbpostgres
from keel.system.dbseed import _run

# the position the holder had written when the synchronous line came
# back: the statement goes once the standby flushed it
MARK = "var/lib/keel/database/alone-until"
ETCD_TIMEOUT = 5
# what the holder wrote, and the pair's standby that streams: what it
# flushed and whether its commits wait for it (sync_state)
POSITIONS_SQL = (
    "SELECT pg_current_wal_lsn(), coalesce(r.flush_lsn::text, ''),"
    " coalesce(r.sync_state, '') FROM (SELECT 1) AS one LEFT JOIN"
    " (SELECT flush_lsn, sync_state FROM pg_stat_replication"
    " WHERE application_name = 'keel' AND state = 'streaming'"
    " ORDER BY flush_lsn DESC NULLS LAST LIMIT 1) AS r ON true"
)
# how long one settle waits for the standby to be synchronous and to
# flush the mark: the line came back in the same run, so the statement
# goes in that run, not one or two watch runs later (a failover in
# between waited for nothing: CI of keel pull request 367)
SETTLE_WAIT = 10.0
SETTLE_POLL = 0.5
CLEARED_SAID = (
    "the statement that this primary commits alone is removed from etcd:"
    " the standby flushed every write it acknowledged alone (keel#366)"
)
OLD_SAID = (
    "a statement in etcd that an older claim committed alone is removed"
    " (keel#366)"
)
STATED_SAID = (
    "this primary commits alone, and etcd now holds that statement, so"
    " the other member does not claim on the end of its lease (keel#366)"
)
DOUBT_STOPPED = (
    "stopped: the lease of {vip} has had no renewal the majority"
    " confirmed, and this primary commits with no standby, so this node"
    " may be cut off and its writes may be missing on the other member."
    " A stopped server takes no writes; it starts again once a renewal is"
    " confirmed (keel#366)"
)


def with_etcd(root: str) -> bool:
    try:
        return etcdstate.cluster(root) is not None
    except (ValueError, OSError, etcdstate.StateError):
        return False


def _client(root: str):
    client = etcdclient.local(root)
    client.timeout = ETCD_TIMEOUT
    found = identity.read(root)
    if found is None:
        raise ValueError("this node holds no mesh identity")
    return client, found.hex()


def _own(root: str, vip: str) -> bytes | None:
    try:
        held = vipstate.read(root, vip)
    except ValueError:
        return None
    return held.claim.raw if held is not None and held.claim else None


def state(root: str, vip: str) -> str:
    """The statement written for this node's claim of `vip`; why not, or
    an empty string. Without etcd, nothing to state"""
    if not with_etcd(root):
        return ""
    own = _own(root, vip)
    if own is None:
        return "this node holds no claim of the VIP"
    try:
        client, mesh_id = _client(root)
        problem = vipalone.state(client, mesh_id, vip, own)
    except (EtcdError, ValueError, OSError) as e:
        return f"etcd did not take it ({e})"
    if not problem:
        _remove(root)
    return problem


def settle(root: str, vip: str, alone: bool, runner=subprocess.run,
           sleep=time.sleep, clock=time.monotonic) -> str | None:
    """One step of the statement's life on the holder; what to say, or
    None. `alone` is whether the pair drop-in has the holder commit
    alone. An older claim's statement is removed; one missing while the
    holder commits alone (written by an older keel) is written; once the
    line is back and the standby is synchronous, the position written
    then is the mark (every write acknowledged alone is below it), and
    the statement is removed when the standby flushed the mark, waited
    for up to SETTLE_WAIT s"""
    if not with_etcd(root):
        return None
    try:
        client, mesh_id = _client(root)
        statement, revision = vipalone.stated(client, mesh_id, vip)
        own = _own(root, vip)
        if alone:
            if statement is not None and statement == own:
                return None
            # a statement missing for this claim (an older keel, or a
            # claim made while the line was empty: the take-back after a
            # fallback, the claim after a revoked lease) is written now;
            # when it cannot be, the line comes back and commits wait
            problem = vipalone.state(client, mesh_id, vip, own) \
                if own is not None else "this node holds no claim of the VIP"
            if not problem:
                _remove(root)
                return STATED_SAID
            return _synchronous(root, runner, problem)
        if statement is not None and statement != own:
            vipalone.clear(client, mesh_id, vip, revision)
            _remove(root)
            return OLD_SAID
        if statement is None:
            _remove(root)
            return None
        if not _flushed_mark(root, runner, sleep, clock):
            return None
        if vipalone.clear(client, mesh_id, vip, revision):
            _remove(root)
            return CLEARED_SAID
    except (EtcdError, ValueError, OSError):
        return None
    return None


def _flushed_mark(root: str, runner, sleep, clock) -> bool:
    """Whether the standby flushed the mark: the position written once
    the standby was synchronous, kept in MARK; asked until SETTLE_WAIT
    s have passed"""
    until = _until(root)
    began = clock()
    while True:
        positions = _positions(runner)
        if positions is not None:
            written, flushed, state = positions
            if until is None and state == "sync":
                _write(root, written)
                until = dbpgpromote.lsn(written)
            if until is not None and flushed is not None and \
                    flushed >= until:
                return True
        if clock() - began >= SETTLE_WAIT:
            return False
        sleep(SETTLE_POLL)


def _synchronous(root: str, runner, problem: str) -> str:
    from keel.system import dbpgfollow
    failed, _ = dbpgfollow.synchronous_again(root, runner)
    return (f"the statement that this primary commits alone could not be"
            f" written to etcd ({problem}), so " + (
                f"the pair's synchronous line should come back, and it did"
                f" not ({failed})" if failed else
                "the pair's synchronous line is back and commits wait for"
                " the standby") + " (keel#366)")


def _positions(runner) -> tuple[str, tuple | None, str] | None:
    out: dict = {}
    if _run(runner, dbpostgres.CLIENT + ("--command", POSITIONS_SQL),
            output=out):
        return None
    columns = (out.get("stdout") or "").strip("\n").split("\t")
    if not columns or dbpgpromote.lsn(columns[0]) is None:
        return None
    flushed = dbpgpromote.lsn(columns[1]) if len(columns) > 1 else None
    state = columns[2].strip() if len(columns) > 2 else ""
    return columns[0], flushed, state


def _until(root: str) -> tuple | None:
    try:
        with open(os.path.join(root, MARK)) as fob:
            return dbpgpromote.lsn(fob.read().strip())
    except OSError:
        return None


def _write(root: str, position: str) -> None:
    path = os.path.join(root, MARK)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fob:
        fob.write(position + "\n")


def _remove(root: str) -> None:
    try:
        os.remove(os.path.join(root, MARK))
    except FileNotFoundError:
        pass


def asynchronous(root: str) -> bool:
    """Whether the pair drop-in has the holder commit with no standby"""
    try:
        _, _, dropdir, _ = dbpostgres.cluster_paths(root)
        with open(os.path.join(dropdir, dbpostgres.PAIR_DROPIN_NAME)) as fob:
            text = fob.read()
    except (OSError, FileNotFoundError):
        return False
    return dbpostgres.commits_alone(text) or dbpostgres.fell_back(text)


def in_doubt(root: str, vip: str) -> bool:
    """Whether this holder commits alone while the doubt of its lease is
    marked (rule 2)"""
    return vipstate.unconfirmed(root, vip) and asynchronous(root)


def fence_in_doubt(root: str, doc: dict, found, runner=subprocess.run
                   ) -> bool:
    """Rule 2, the first step of keel database follow: the holder that
    commits alone, in doubt, stopped; whether it was"""
    from keel.system import dbpair
    from keel.system.database import PRIMARY
    from keel.system.dbstate import declared_server
    server = declared_server(doc)
    if str(server.get("engine") or "") != "postgresql":
        return False
    pair = dbpair.observe_pair(root, doc)
    if pair is None or \
            dbpair.role_of(pair, str(server.get("role") or "")) != PRIMARY \
            or not in_doubt(root, pair.vip):
        return False
    problem = _run(runner, ("systemctl", "stop", dbpostgres.service(root)))
    if problem:
        found.fail(f"the server could not be stopped in the doubt of"
                   f" {pair.vip}: {problem}")
        return False
    found.say(DOUBT_STOPPED.format(vip=pair.vip))
    return True
