# Copyright (c) 2026 KeelLinux maintainers
"""The PostgreSQL database follows the VIP: the engine's rows of
keel.system.dbfollow's table (0020, 0031, 0049, 0054)

A standby refuses writes while it is in recovery, so what the MariaDB
twin builds from read_only, a role drop-in, the root lock and
READ_ONLY ADMIN is here a property of the server: a pg replica row is
the follow drop-in, a seed, or a confirmed reseed and nothing else.
The other rows:

| the VIP here | what is done |
| --- | --- |
| held, by this node's newest claim, and on wg0 | a standby drained and promoted (keel.system.dbpgpromote); a primary left alone |
| held by this node's newest claim, not on wg0 | a primary is stopped: pg cannot be made read only while it runs, and a stopped server takes no writes; a standby refuses them already |
| held by the other member | a standby of the holder left alone; a server that holds data and takes writes (an old primary) fenced first, a standby that follows nobody; then seeded from the holder, or reseeded once confirmed |

The rejoin (0054, amended 2026-10-18: pg_rewind when it can, else the
confirmed reseed): timelines answer whether the copy on disk is
the holder's history or one this node's own writes forked from — the
holder's is asked with the replication protocol (IDENTIFY_SYSTEM, the
replication privilege is enough for the pair's role) over TLS, this
node's from its current WAL file's name. A node holding no user
database is seeded without the confirmation: there is nothing of its
own to lose. A node holding data is dumped first (pg_dumpall, the
twin of the MariaDB twin's). Then keel.system.dbpgrewind tries
pg_rewind against the holder. When it cannot, the node reseeds only on
--destroy-local-database; until then the divergence is recorded, the
way dbfollow's GTID errancy is, under the same path, so inspect and
diff read either engine's record.
"""

import json
import os
import subprocess
import time
from datetime import datetime, timezone

from keel.mesh import vip as vipstate
from keel.monitor import alerting
from keel.spec.constants import DEFAULT_PORTS
from keel.spec.origins import canonical
from keel.system import dbpair, dbpgcost, dbpgkeep, dbpgpromote, \
    dbpgrewind, dbpgseed, dbpostgres, dbtls
from keel.system.actions import PromoteReplica
from keel.system.database import DRAIN_TIMEOUT, REPLICA
from keel.system.dbfollow import DIVERGED
from keel.system.dbseed import _run, spool
from keel.system.dbstate import DatabaseState

DIVERGED_TITLE = "the old primary diverged and stays read only"
DIVERGED_TEXT = (
    "{host}: this node was the primary of {vip} and came back with a"
    " history the new primary at {holder} is past (timeline {own}"
    " against {theirs}). It stays read only and is not connected."
    " Reseed it from the holder with `keel spec apply --system-only"
    " --destroy-local-database` (a dump of what it holds is kept under"
    " /{backups} first), or reconcile by hand and run `keel database"
    " follow`."
)
BACKUPS = "var/backups/keel/postgresql"
CHECK = "database-rejoin"
# this node's timeline as a number: a primary's from its current WAL
# file's name, a standby's (a fenced old primary) from its last
# checkpoint, since pg_walfile_name refuses during recovery
TIMELINE_SQL = (
    "SELECT CASE WHEN pg_is_in_recovery()"
    " THEN (SELECT timeline_id FROM pg_control_checkpoint())"
    " ELSE ('x' || substr(pg_walfile_name(pg_current_wal_lsn()), 1, 8))"
    "::bit(32)::int END"
)
IDENTIFY_SYSTEM = "IDENTIFY_SYSTEM"
# this node's system identifier, which initdb chooses and a base backup
# copies: two clusters with one never shared a history (keel#152)
SYSTEM_SQL = "SELECT system_identifier FROM pg_control_system()"
FENCED_REFUSED = (
    "this node holds the VIP as a fenced standby that follows nobody, and"
    " its copy may stand behind the pair's newest writes: it takes no"
    " writes. If the other member is gone, run keel database promote"
    " --old-primary-gone here; else move the VIP back with keel vip"
    " promote on the other member"
)


PairSeed = dbpgseed.PairAction


def follow(root: str, state: DatabaseState, server: dict, role: str,
           confirmed: bool, found, runner, proven, alone: bool = False,
           mode: str = "") -> bool:
    """The PostgreSQL rows; `proven` is the caller's wait for this
    node's own claim to carry, and the ROLE_FILE write stays with it
    (keel.system.dbfollow). Returns whether the ROLE_FILE may record
    the role: an unproven claim never does (keel#104), the way a
    MariaDB primary that is read only on a stale claim records nothing.
    `alone` is keel database promote --old-primary-gone: the holder
    then commits alone while no standby streams (_alone). `mode` is the
    spec's installation.mode, which the first pairing needs"""
    if role == dbpair.PRIMARY and not proven():
        _unproven(root, state, found, runner)
        return False
    if role == dbpair.PRIMARY:
        _primary(root, state, found, runner, alone)
    elif role == REPLICA:
        _replica(root, server, state, confirmed, found, runner, mode)
    else:
        found.fail(f"no role to follow: the VIP has no claim and the spec"
                   f" declares {role or 'none'}")
    return True


FIRST_CLAIM_SAID = (
    "not stopped: no node of the pair has claimed {vip} yet and this node"
    " never had a role in the pair, so its server runs until its first"
    " claim (keel spec apply takes the VIP)"
)


def before_first_claim(root: str, pair) -> bool:
    """Whether this node waits for the pair's first claim: it took no
    claim, its own or another node's, and it never had a role in the
    pair (no dbpair.ROLE_FILE, which each follow that proves a role
    writes). No other node holds the VIP then, so nothing written here
    can be lost to another holder, and the server is not stopped: a
    stopped server made the Take the VIP step of keel spec apply fail
    when the replica joined late (BR1 9365, keel 0.23.85). A node that
    had a role and lost its VIP state is still stopped (keel#104)"""
    return pair is not None and not pair.claimed and \
        not os.path.exists(os.path.join(root, dbpair.ROLE_FILE))


def _unproven(root: str, state: DatabaseState, found, runner) -> None:
    """This node's own claim, not proven: a primary is stopped (a
    stopped server takes no writes), a standby refuses them already,
    until the VIP is on wg0 (keel#104)"""
    if state.reading.role.value == REPLICA:
        found.say("in recovery: this node takes no writes until"
                  f" {state.pair.vip} is proven on wg0")
        return
    if before_first_claim(root, state.pair):
        found.say(FIRST_CLAIM_SAID.format(vip=state.pair.vip))
        return
    problem = _run(runner, ("systemctl", "stop", dbpostgres.service(root)))
    if problem:
        found.fail(f"this node's claim of {state.pair.vip} is not proven"
                   f" (the VIP is not on wg0) and the server could not be"
                   f" stopped: {problem}")
        return
    found.say(f"stopped: this node's claim of {state.pair.vip} is not"
              " proven (the VIP is not on wg0), and a server that is not"
              " a standby can only be kept from writes by stopping it;"
              " it is seeded from the holder once the VIP decides")


DOUBT_NOT_PROMOTED = (
    "not promoted: the lease of {vip} has had no renewal the majority"
    " confirmed, so this node may be cut off, and a holder in doubt takes"
    " no write; keel database follow tries again once a renewal is"
    " confirmed (keel#370)"
)
DOUBT_NOT_ALONE = (
    "does not commit alone: the lease of {vip} has had no renewal the"
    " majority confirmed, so its commits wait for a standby; keel database"
    " follow tries again once a renewal is confirmed (keel#370)"
)


def _ready_to_promote(root: str, vip: str, found, runner) -> bool:
    """Just before a promotion (keel#370): the doubt read again, since
    the follow may have started before the mark; and the pair's
    synchronous line back when an earlier claim or fallback left the
    drop-in empty, so the promoted server acknowledges no write before
    _alone wrote the statement to etcd"""
    if vipstate.unconfirmed(root, vip):
        found.fail(DOUBT_NOT_PROMOTED.format(vip=vip))
        return False
    from keel.system import dbpgalone
    if dbpgalone.asynchronous(root):
        problem, _ = synchronous_again(root, runner)
        if problem:
            found.fail(problem)
            return False
    return True


def _primary(root: str, state: DatabaseState, found, runner,
             alone: bool = False) -> None:
    """The holder: recovery ended, replicating from nobody"""
    vip = state.pair.vip
    if state.reading.role.value == REPLICA and _fenced(root, state):
        why = _fenced_may_write(root, alone)
        if why is None:
            found.fail(FENCED_REFUSED)
            return
        if not _ready_to_promote(root, vip, found, runner):
            return
        action = PromoteReplica(DRAIN_TIMEOUT, engine="postgresql")
        problem = dbpgpromote.promote(root, action, runner, drain=False)
        if problem:
            found.fail(problem)
            return
        found.say("promoted with no drain: this node holds the VIP as a"
                  f" fenced standby that follows nobody, and {why}; it"
                  " takes writes")
    elif state.reading.role.value == REPLICA:
        if not _ready_to_promote(root, vip, found, runner):
            return
        action = PromoteReplica(DRAIN_TIMEOUT, engine="postgresql")
        problem = dbpgpromote.promote(root, action, runner, say=found.say)
        if problem:
            found.fail(problem)
            return
        found.say("drained and promoted: this node replicates from nobody"
                  " and takes writes")
    else:
        found.say("unchanged (the primary, writable)")
    _ensure_slot(found, runner)
    if found.problem is None:
        _alone(root, state.pair.vip, alone, found, runner)
        _ensure_grants(found, runner)
    _forget_divergence(root)


FENCED_PROMOTE = (
    "refused: this node's PostgreSQL is a fenced standby that follows"
    " nobody: it has not rejoined the holder, and it may lack the writes"
    " the other member took. Holding the VIP, it would take no writes,"
    " and the pair would have no writable server. Wait until keel"
    " database follow rejoins it (keel database status), or, when the"
    " other member is gone, run keel database promote --old-primary-gone"
)


def promote_refusal(root: str, doc: dict, alone: bool) -> str | None:
    """Why `keel vip promote` may not take the VIP here, or None: this
    node's PostgreSQL is a standby that follows nobody (_fence), which
    follow would leave refused as the holder (_fenced_may_write). An
    old primary claimed the VIP back before it rejoined (BR1 9368 and
    BR2 9369, keel 0.23.84). `alone` is --old-primary-gone of keel
    database promote. A server that cannot be read is not refused: the
    promote then does what it did before"""
    server = (doc.get("database") or {}).get("server") or {}
    if not isinstance(server, dict) or server.get("engine") != "postgresql":
        return None
    from keel.system.dbstate import observe_database
    try:
        state = observe_database(root, doc)
    except (OSError, ValueError):
        return None
    if state is None or state.down or \
            state.reading.role.value != REPLICA or \
            not _fenced(root, state):
        return None
    return FENCED_PROMOTE if _fenced_may_write(root, alone) is None else None


def _fenced(root: str, state: DatabaseState) -> bool:
    """Whether this standby follows nobody: no primary in its reading
    and no follow drop-in, what _fence leaves"""
    if state.reading.primary.value:
        return False
    try:
        _, _, dropdir, _ = dbpostgres.cluster_paths(root)
    except FileNotFoundError:
        return False
    return not os.path.exists(os.path.join(
        dropdir, dbpostgres.FOLLOW_DROPIN_NAME))


def _fenced_may_write(root: str, alone: bool) -> str | None:
    """Why a fenced standby that holds the VIP may take writes, or None

    A fenced standby receives nothing, so the drain of a promotion
    cannot prove that it holds the pair's newest writes (keel#152: both
    new nodes were fenced, and no keel command made the holder
    writable). It takes writes only when that loses nothing of the
    pair, or when the operator says the other member is gone:

    - keel database promote --old-primary-gone;
    - the VIP controller's statement that this node took its own claim
      back (keel#360): no node claimed after it, so no node took a
      write after it, and the other member did not claim;
    - its divergence record names two system identifiers: the two
      clusters never shared a history (two initdb runs);
    - no divergence record and no role file: this node never had a role
      in the pair.
    """
    if alone or gone_said(root):
        return ("keel database promote --old-primary-gone, or the expired"
                " lease of the old primary, says the other member is gone")
    if taken_back_said(root):
        return TAKEN_BACK_WHY
    try:
        with open(os.path.join(root, DIVERGED)) as fob:
            recorded = json.load(fob)
    except FileNotFoundError:
        recorded = None
    except (OSError, ValueError):
        return None
    if isinstance(recorded, dict):
        own = str(recorded.get("own_system") or "")
        theirs = str(recorded.get("holder_system") or "")
        if own and theirs and own != theirs:
            return (f"its copy never shared a history with the other"
                    f" member (system identifier {own} against {theirs})")
        return None
    if recorded is None and \
            not os.path.exists(os.path.join(root, dbpair.ROLE_FILE)):
        return ("this node never had a role in the pair, so nothing of"
                " the pair is lost")
    return None


# the pair's standby, streaming: whatever its sync_state, which is
# async while the primary commits alone
STREAMING_SQL = (
    "SELECT count(*) FROM pg_stat_replication"
    " WHERE application_name = 'keel' AND state = 'streaming'"
)
ALONE_TEXT = (
    "commits alone: {reason}, so this primary takes commits with no"
    " standby (synchronous_standby_names empty, reloaded) until a standby"
    " streams again (0054)"
)
# why the holder commits alone: each statement names its own (keel#365)
OPERATOR_REASON = ("keel database promote --old-primary-gone says the old"
                   " primary is gone")
EXPIRED_REASON = ("the lease of the old primary expired at its due time,"
                  " so the old primary is gone (keel#165)")
TAKEN_BACK_REASON = ("the VIP controller took this node's own claim back:"
                     " no node claimed after it, so it holds every write"
                     " (keel#360)")
ALONE_SAID = ALONE_TEXT.format(reason=OPERATOR_REASON)
NOT_ALONE = (
    "does not commit alone: the statement that it does could not be"
    " written to etcd ({problem}), so the other member could claim and"
    " discard its writes; its commits wait for a standby, and keel"
    " database follow tries again (keel#366)"
)
SYNCHRONOUS_SAID = (
    "synchronous again: a standby streams, so the pair's line is back"
    " (FIRST 1 (keel), reloaded) and each commit waits for it (0054)"
)


# the operator's statement that the old primary is gone, written by keel
# database promote --old-primary-gone before it moves the VIP: the follow
# that keel-database-follow.path runs the moment the claim is written
# reads it too, so the new primary commits alone at its promotion, not
# when the command's own follow comes round (seconds later: the
# command's observation asks the gone primary first)
ALONE_MARK = vipstate.GONE_MARK


def mark_alone(root: str) -> None:
    _write(root, ALONE_MARK, "keel database promote --old-primary-gone\n",
           0o600)


TAKEN_BACK_WHY = (
    "the VIP controller took its claim back: no node claimed after this"
    " node's claim, so no node took a write after it, and the other member"
    " did not claim (keel#360)"
)


def gone_said(root: str) -> bool:
    """Whether a statement that the old primary is gone stands for this
    node's newest claim: the operator's (ALONE_MARK, no epoch), or the
    VIP controller's for the epoch of that claim (vip.GONE_NOTE,
    keel#165). A statement for another epoch is stale, and it is
    removed unused"""
    return _said(root, (ALONE_MARK, vipstate.GONE_NOTE))


def taken_back_said(root: str) -> bool:
    """Whether the VIP controller's statement that this node took its
    own claim back stands for this node's newest claim (vip.TAKEN_NOTE,
    keel#360); a statement for another epoch is removed unused"""
    return _said(root, (vipstate.TAKEN_NOTE,))


def _said(root: str, relatives: tuple[str, ...]) -> bool:
    said = False
    for relative in relatives:
        try:
            with open(os.path.join(root, relative)) as fob:
                text = fob.read()
        except OSError:
            continue
        epoch = vipstate.gone_epoch(text)
        if epoch is None or epoch == _newest_epoch(root):
            said = True
            continue
        _remove(root, relative)
    return said


def _newest_epoch(root: str) -> int:
    try:
        return max((one.epoch for one in vipstate.held_all(root)),
                   default=0)
    except (OSError, ValueError):
        return 0


def unmark_alone(root: str) -> None:
    for relative in (ALONE_MARK, vipstate.GONE_NOTE, vipstate.TAKEN_NOTE):
        _remove(root, relative)


def _remove(root: str, relative: str) -> None:
    try:
        os.remove(os.path.join(root, relative))
    except FileNotFoundError:
        pass


def alone_reason(root: str, alone: bool) -> str | None:
    """Why this holder commits alone, or None: the operator's flag or
    mark, the controller's statement that the old primary's lease
    expired, or its statement of the take-back (keel#365)"""
    if alone or _said(root, (ALONE_MARK,)):
        return OPERATOR_REASON
    if _said(root, (vipstate.GONE_NOTE,)):
        return EXPIRED_REASON
    if taken_back_said(root):
        return TAKEN_BACK_REASON
    return None


def _alone(root: str, vip: str, alone: bool, found, runner) -> None:
    """The one exception to the pair's no-fallback rule (0054): with
    --old-primary-gone and no standby streaming, the holder commits
    alone, once etcd holds its statement that it does (keel#366); once
    a standby streams, the synchronous line is back"""
    from keel.system import dbpgalone
    reason = alone_reason(root, alone)
    streaming = standbys_streaming(runner)
    if streaming is None:
        return
    if reason and not streaming:
        problem = dbpgalone.state(root, vip)
        if problem:
            # a drop-in left empty by an earlier claim: commits wait again
            synchronous_again(root, runner)
            found.fail(NOT_ALONE.format(problem=problem))
            return
        if vipstate.unconfirmed(root, vip):
            # the doubt came during the run (keel#370): the statement
            # stands, and the other member does not claim; commits wait
            synchronous_again(root, runner)
            found.fail(DOUBT_NOT_ALONE.format(vip=vip))
            return
        problem = commit_alone(root, runner)
        if problem:
            found.fail(problem)
            return
        unmark_alone(root)
        found.say(ALONE_TEXT.format(reason=reason))
        return
    unmark_alone(root)
    if streaming:
        problem, changed = synchronous_again(root, runner)
        if problem:
            found.fail(problem)
        elif changed:
            found.say(SYNCHRONOUS_SAID)
    said = dbpgalone.settle(root, vip, dbpgalone.asynchronous(root), runner)
    if said:
        found.say(said)


def standbys_streaming(runner) -> int | None:
    """How many standbys of the pair stream from this server, or None
    when it did not answer"""
    out: dict = {}
    if _run(runner, dbpostgres.CLIENT + ("--command", STREAMING_SQL),
            output=out):
        return None
    found = (out.get("stdout") or "").strip()
    return int(found) if found.isdigit() else None


def _pair_dropin(root: str) -> str:
    _, _, dropdir, _ = dbpostgres.cluster_paths(root)
    return os.path.join(dropdir, dbpostgres.PAIR_DROPIN_NAME)


def commit_alone(root: str, runner) -> str:
    """The pair drop-in with an empty synchronous_standby_names, and the
    server reloaded: never restarted, the clients stay connected and
    the waiting commits are released; why not, or an empty string"""
    return _rewrite(root, dbpostgres.alone_text, runner)[0]


def fall_back(root: str, runner) -> str:
    """The fallback of 0054's amendment (2026-11-06): the pair drop-in
    with an empty synchronous_standby_names, reloaded, written by keel
    database watch when no standby acknowledged in time; why not, or an
    empty string. The waiting commits finish at the reload"""
    return _rewrite(root, dbpostgres.fallback_text, runner)[0]


def fell_back(root: str) -> bool:
    """Whether the pair drop-in says that the watch fell back"""
    try:
        with open(_pair_dropin(root)) as fob:
            return dbpostgres.fell_back(fob.read())
    except OSError:
        return False


def synchronous_again(root: str, runner) -> tuple[str, bool]:
    """The pair's synchronous line back, reloaded, when the drop-in has
    the primary committing alone; why not, and whether it changed"""
    return _rewrite(root, dbpostgres.synchronous_text, runner)


def _rewrite(root: str, change, runner) -> tuple[str, bool]:
    try:
        path = _pair_dropin(root)
        with open(path) as fob:
            text = fob.read()
    except OSError as e:
        return (f"the pair drop-in cannot be read: {e.strerror or e}",
                False)
    wanted = change(text)
    if wanted == text:
        return "", False
    try:
        _write(root, os.path.relpath(path, root), wanted, 0o644)
    except OSError as e:
        return (f"the pair drop-in cannot be written: {e.strerror or e}",
                False)
    problem = _run(runner, dbpostgres.CLIENT
                   + ("--command", "SELECT pg_reload_conf()"))
    if problem:
        return f"the server did not reload the pair drop-in: {problem}", True
    return "", True


def _ensure_slot(found, runner) -> None:
    """The pair's slot on the holder, made when it is not there

    A base backup copies no replication slot (pg_basebackup leaves
    pg_replslot out), so a standby promoted to the holder has none, and
    the reseed of the old primary, whose follow drop-in names the slot,
    would never stream (found when the pair's cases (b) to (e) were
    built, on PostgreSQL 17). The statement is idempotent and commits without the
    standby (keel.system.dbpostgres.slot_statements)."""
    statements = dbpostgres.slot_statements()
    problem = _run(runner, dbpostgres.CLIENT, text=statements.text)
    if problem:
        found.fail(f"{statements.summary} failed: {problem}")
        return


def _ensure_grants(found, runner) -> None:
    """The grants that the rewind of an old primary reads through
    (keel.system.dbpgrewind), which a holder of an older keel lacks.
    They come after the commit alone: the writes of the new primary
    resume before this statement (keel#148 bounds them at 5 s). They only
    help a later rewind, which falls back to the reseed without them, so a
    failure here never fails the follow"""
    grants = dbpostgres.rewind_statements()
    problem = _run(runner, dbpostgres.CLIENT, text=grants.text)
    if problem:
        found.say(f"{grants.summary} failed: {problem}")


def _replica(root: str, server: dict, state: DatabaseState,
             confirmed: bool, found, runner, mode: str = "") -> None:
    """The other node: a standby of the holder, seeded or reseeded"""
    pair = state.pair
    host = dbpair.primary_host(pair, server)
    port = int(((server.get("replication") or {}).get("primary") or {})
               .get("port") or DEFAULT_PORTS["postgresql"])
    if host is None:
        found.fail("the holder's address is not known")
        return
    if _following(state, host, port):
        found.say(f"unchanged (a standby of [{host}]:{port})")
        _forget_divergence(root)
        _prune(root, found)
        _unfence(root, state, host, port, found, runner)
        return
    if dbpgrewind.broken(root) and not confirmed:
        found.fail(dbpgrewind.unusable(root))
        return
    held = dbpostgres.user_databases((state.schemas.text or "").splitlines())
    if held and state.reading.role.value != REPLICA and \
            not _fence(root, found, runner):
        return
    if not state.credential.known:
        found.fail(state.credential.problem)
        return
    if not state.tls_ready:
        found.fail("the database certificate is not in place yet"
                   " (database.server.tls)")
        return
    if not held:
        _seed(root, host, port, state, found, runner)
        if found.problem is None:
            _unfence(root, state, host, port, found, runner)
        return
    if not confirmed and _first_pairing(root, mode):
        _first_seed(root, host, port, state, held, found, runner)
        return
    own = _own_timeline(root, runner)
    identified = _holder_identity(root, host, port, state, runner)
    theirs = identified[1] if identified else None
    if theirs is None:
        found.fail(f"the holder at [{host}]:{port} did not answer its"
                   " timeline over TLS; nothing else was changed")
        return
    kept = _kept_dump(root)
    if kept:
        found.say(f"the dump of what this node holds is kept at {kept}"
                  " (this node took no write since: it is in recovery)")
    else:
        kept = _dump(root, runner)
        if kept.startswith("not kept"):
            found.fail(f"a dump of what this node holds was {kept};"
                       " nothing else was changed")
            return
        found.say(f"a dump of what this node holds is kept at {kept}")
    if not confirmed:
        chosen = _cheaper(root, host, port, state, own, theirs, found,
                          runner)
        if chosen == "wait":
            return
        if chosen == "reseed":
            _auto_reseed(root, host, port, state, own, theirs, kept, found,
                         runner, systems=(_own_system(runner),
                                          identified[0]))
            return
        dbpgrewind.keep(root, kept)
        outcome = dbpgrewind.rejoin(
            root, host, port, state.credential.value,
            dbtls.options_lines(root, "postgresql"), found, runner)
        if outcome.halt:
            return
        if outcome.rejoined:
            _forget_divergence(root)
            _unfence(root, state, host, port, found, runner)
            return
        _diverged(root, state, host, own, theirs, kept, found,
                  systems=(_own_system(runner), identified[0]))
        return
    found.say("confirmed with --destroy-local-database: what this node"
              f" holds is discarded (timeline {own or 'unknown'} against"
              f" the holder's {theirs})")
    _seed(root, host, port, state, found, runner, keep=True)
    if found.problem is None:
        _unfence(root, state, host, port, found, runner)


UNFENCED_SAID = (
    "the VIP fence is cleared: this standby is the holder's copy and"
    " received everything the holder flushed, so it may take the VIP"
    " again when the lease of the holder expires (keel#166)"
)


def _unfence(root: str, state: DatabaseState, host: str, port: int,
             found, runner) -> None:
    """The VIP fence of this node's old loss cleared once its copy is
    the holder's and caught up (keel#166). The fence keeps an old
    primary from claiming by itself (0049); after the confirmed reseed
    the node holds nothing the holder lacks. Caught up, not only
    streaming: the position the holder flushed, asked first, is at or
    below what this standby received or replayed, so no commit the holder
    acknowledged alone is missing here"""
    pair = state.pair
    if pair is None or not pair.fenced:
        return
    identified = _holder_identity(root, host, port, state, runner)
    flushed = dbpgpromote.lsn(identified[2]) \
        if identified and len(identified) > 2 else None
    if flushed is None:
        return
    _, replayed, received, problem = dbpgpromote.positions(runner)
    # what the node replayed is on the node whatever the walreceiver
    # reports: after a rewind the receiver starts at the start of its
    # segment and an idle holder sends nothing more
    have = max((one for one in (replayed, received) if one is not None),
               default=None)
    if problem or have is None or have < flushed:
        return
    if vipstate.unfenced(root, pair.vip, pair.own_key):
        found.say(UNFENCED_SAID)


def _fence(root: str, found, runner) -> bool:
    """An old primary made a standby that follows nobody; whether it is

    The other member holds the VIP, and this server takes writes and
    holds data: an old primary that came back. A PostgreSQL server
    cannot be made read only while it runs, and a stopped one is
    started again by the next follow, so the fence is recovery itself:
    standby.signal in the data directory, no follow drop-in, a restart.
    The server then refuses every write, serves the dump below, and
    connects to nobody until the confirmed reseed replaces its copy
    (found when the pair's cases (b) to (e) were built: the diverged
    old primary stayed a writable primary)."""
    try:
        _, _, dropdir, datadir = dbpostgres.cluster_paths(root)
        signal = os.path.join(datadir, dbpostgres.STANDBY_SIGNAL)
        fd = os.open(signal, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o644)
        os.close(fd)
        dbpgseed._as_postgres(signal)
        try:
            os.remove(os.path.join(dropdir, dbpostgres.FOLLOW_DROPIN_NAME))
        except FileNotFoundError:
            pass
    except OSError as e:
        found.fail(f"this node holds data and takes writes, and it could"
                   f" not be made a standby: {e.strerror or e}")
        return False
    problem = _run(runner, ("systemctl", "restart",
                            dbpostgres.service(root)))
    if problem:
        found.fail(f"this node holds data and takes writes, and the"
                   f" restart that makes it a standby failed: {problem}")
        return False
    found.say("fenced: the other member holds the VIP and this server"
              " held data and took writes, so it is a standby that"
              " follows nobody now (standby.signal, no follow drop-in):"
              " it refuses every write until it is reseeded")
    return True


QUIESCE_TIMEOUT = 20
"""The budget for the whole quiesce: CHECKPOINT, standby.signal, and
the restart that makes the server a standby. The asker's answer
timeout is 30 s (keel.mesh.memberlink.ANSWER_TIMEOUT), so this must
finish well inside it. Killing the systemctl client does not cancel
the systemd job; when the restart times out the server restarts
anyway, and the fallback is the divergence and a later pg_rewind."""


def quiesce(root: str, runner=subprocess.run) -> str | None:
    """A PostgreSQL primary made a standby before the VIP goes; None,
    or why not

    A fast shutdown aborts in-flight transactions, so unlike the
    MariaDB path (keel.system.dbreadonly.quiesce) the commits in flight
    are not drained. What this does is stop the server cleanly, so the
    standby replays the shutdown checkpoint WAL before it promotes, and
    the old primary can rejoin by pg_rewind with nothing to copy. Without
    it, the shutdown checkpoint of a stopped primary creates WAL the new
    primary does not have, and the old primary diverges.

    Order: CHECKPOINT flushes dirty buffers so the restart is fast, then
    standby.signal and the restart. A slow CHECKPOINT leaves the server
    untouched (the release goes on and the divergence is handled later).
    """
    try:
        _, _, dropdir, datadir = dbpostgres.cluster_paths(root)
    except FileNotFoundError:
        return "no PostgreSQL cluster is installed"
    if os.path.exists(os.path.join(datadir, dbpostgres.STANDBY_SIGNAL)):
        return None
    # CHECKPOINT with half the budget: it flushes dirty buffers so the
    # restart's own shutdown checkpoint is fast
    half = QUIESCE_TIMEOUT // 2
    try:
        done = runner(list(dbpostgres.CLIENT + ("--command", "CHECKPOINT")),
                      stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                      check=False, timeout=half)
    except subprocess.TimeoutExpired:
        return f"CHECKPOINT did not finish within {half} s"
    except OSError as e:
        return f"cannot run psql: {e.strerror or e}"
    if done.returncode != 0:
        detail = (done.stderr or b"").decode(errors="replace").strip()
        return f"CHECKPOINT failed: {detail or f'exited {done.returncode}'}"
    # standby.signal so the restart comes up in recovery
    signal = os.path.join(datadir, dbpostgres.STANDBY_SIGNAL)
    try:
        fd = os.open(signal, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW,
                     0o644)
        os.close(fd)
        dbpgseed._as_postgres(signal)
        try:
            os.remove(os.path.join(dropdir,
                                   dbpostgres.FOLLOW_DROPIN_NAME))
        except FileNotFoundError:
            pass
    except OSError as e:
        return f"standby.signal could not be written: {e.strerror or e}"
    # restart with the remaining budget; killing the systemctl client
    # does not cancel the systemd job, so the server restarts anyway
    remaining = QUIESCE_TIMEOUT - half
    try:
        done = runner(["systemctl", "restart", dbpostgres.service(root)],
                      stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                      check=False, timeout=remaining)
    except subprocess.TimeoutExpired:
        # the systemd job is still running; the server will restart,
        # but the walsender may not have sent the shutdown checkpoint
        # yet, so the caller should not claim the server is a standby
        return (f"the restart client timed out after {remaining} s"
                " (the systemd job runs; the server restarts anyway)")
    except OSError as e:
        return f"cannot run systemctl: {e.strerror or e}"
    if done.returncode != 0:
        detail = (done.stderr or b"").decode(errors="replace").strip()
        return f"the restart failed: {detail or f'exited {done.returncode}'}"
    return None


def is_standby(root: str) -> bool:
    """Whether the data directory holds standby.signal"""
    try:
        _, _, _, datadir = dbpostgres.cluster_paths(root)
    except FileNotFoundError:
        return False
    return os.path.exists(os.path.join(datadir, dbpostgres.STANDBY_SIGNAL))


def unquiesce(root: str, runner=subprocess.run) -> str | None:
    """A quiesce undone, when the VIP could not be released and this node
    stays the holder: without it the holder is a standby that follows
    nobody, and follow refuses to promote it. None, or why not"""
    try:
        _, _, _, datadir = dbpostgres.cluster_paths(root)
        os.remove(os.path.join(datadir, dbpostgres.STANDBY_SIGNAL))
    except FileNotFoundError:
        return None
    except OSError as e:
        return f"standby.signal could not be removed: {e.strerror or e}"
    try:
        done = runner(["systemctl", "restart", dbpostgres.service(root)],
                      stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                      check=False, timeout=QUIESCE_TIMEOUT)
    except subprocess.TimeoutExpired:
        return (f"the restart client timed out after {QUIESCE_TIMEOUT} s"
                " (the systemd job runs)")
    except OSError as e:
        return f"cannot run systemctl: {e.strerror or e}"
    if done.returncode != 0:
        detail = (done.stderr or b"").decode(errors="replace").strip()
        return f"the restart failed: {detail or f'exited {done.returncode}'}"
    return None


def _kept_dump(root: str) -> str | None:
    """The dump the recorded divergence names, when it is still there:
    a fenced node is in recovery and takes no write, so that dump still
    holds what the node holds, and a run of follow or watch every 30 s
    does not dump it again"""
    try:
        with open(os.path.join(root, DIVERGED)) as fob:
            recorded = json.load(fob)
    except (OSError, ValueError):
        return dbpgrewind.kept(root)
    path = recorded.get("dump") if isinstance(recorded, dict) else None
    if isinstance(path, str) and os.path.isfile(path):
        return path
    return dbpgrewind.kept(root)


def _following(state: DatabaseState, host: str, port: int) -> bool:
    """Whether this node is already the holder's standby: in recovery,
    and its walreceiver's connection names the holder (a walreceiver
    that fails retries forever, so a standby is left to retry on its
    own — the way MariaDB's stopped SQL thread is not one row here)"""
    if state.reading.role.value != REPLICA:
        return False
    current = state.reading.primary.value or {}
    was_host = str(current.get("host") or "")
    was_port = int(current.get("port") or 0)
    return canonical(was_host) == canonical(host) and was_port == port


def _seed(root: str, host: str, port: int, state: DatabaseState, found,
          runner, keep: bool = False) -> None:
    action = PairSeed(host, port, state.credential.value,
                      dbtls.options_lines(root, "postgresql"))
    action.keep = keep
    problem = dbpgseed.seed(root, action, runner)
    if problem:
        found.fail(problem)
        return
    found.say(f"seeded from [{host}]:{port} and streaming from it over"
              " TLS (the pair's slot keeps the primary's WAL while this"
              " node is away)")
    _forget_divergence(root)
    if action.kept:
        _kept_said(root, action.kept, host, found)
    _prune(root, found)


KEPT_TITLE = "the old data of this node is kept"
KEPT_TEXT = (
    "{host}: this node was reseeded from {holder}. Its old data directory"
    " is kept at {path}. keel keeps the newest copy, and deletes the others"
    " after 7 days or when the free space is low. Delete it by hand when"
    " you do not need it."
)
KEPT_CHECK = "database-kept-copy"


def _kept_said(root: str, path: str, holder: str, found) -> None:
    found.say(f"the old data directory is kept at {path}")
    alerting.alert(root, lambda line: found.say(line), KEPT_TITLE,
                   KEPT_TEXT.format(host=os.uname().nodename, path=path,
                                    holder=holder), KEPT_CHECK)


def _prune(root: str, found) -> None:
    try:
        datadir = dbpostgres.cluster_paths(root)[3]
    except FileNotFoundError:
        return
    for path in dbpgkeep.prune(datadir):
        found.say(f"the kept copy {path} is deleted: it is old, or the"
                  " free space is low")


def _cheaper(root: str, host: str, port: int, state: DatabaseState,
             own: str | None, theirs: str, found, runner):
    """"reseed" when the estimate says it costs less than the rewind,
    "rewind", or "wait" when the reason for no estimate passes (the run
    failed, and the unit asks again: keel#364); the estimate rides in
    _ESTIMATES for the reseed. Each choice is said"""
    if own is None or not own.isdigit() or not theirs.isdigit():
        found.say(f"no estimate of the rejoin (this node's timeline"
                  f" {own or 'unknown'}, the holder's {theirs}): pg_rewind,"
                  " as before")
        return "rewind"
    estimate = dbpgcost.measure(
        root, host, port, state.credential.value,
        dbtls.options_lines(root, "postgresql"), int(own), theirs, runner)
    if isinstance(estimate, dbpgcost.NoEstimate):
        return _no_estimate(root, host, port, estimate, found)
    chosen = dbpgcost.choose(estimate.rewind, estimate.reseed,
                             estimate.speed)
    if not estimate.speed:
        found.say("no estimate of the rejoin (the speed of the link could"
                  " not be measured): pg_rewind, as before")
        return "rewind"
    seconds = estimate.rewind / estimate.speed
    costs = (f"pg_rewind would copy about {estimate.rewind // 1048576} MB,"
             f" which is {seconds:.0f} s at {estimate.speed / 1024:.0f}"
             f" kB/s, and the reseed about {estimate.reseed // 1048576} MB")
    if chosen == "rewind":
        found.say(f"the rewind is chosen: {costs}")
        return "rewind"
    found.say(f"the reseed is cheaper than the rewind: {costs}")
    _ESTIMATES[root] = estimate
    return chosen


def _no_estimate(root: str, host: str, port: int,
                 estimate: dbpgcost.NoEstimate, found) -> str:
    """"wait" for a reason that passes, else "rewind", said"""
    if not estimate.wait:
        found.say(f"no estimate of the rejoin ({estimate.why}): pg_rewind,"
                  " as before")
        return "rewind"
    found.say(estimate.why)
    if "is itself a standby" in estimate.why:
        dbpgrewind.waiting(root, host, port, found)
    else:
        found.fail("no estimate of the rejoin: the holder did not answer;"
                   " nothing was changed, and keel-database-follow.service"
                   " asks again in 30 s")
    return "wait"


_ESTIMATES: dict = {}


def _auto_reseed(root, host, port, state, own, theirs, kept, found, runner,
                 systems) -> None:
    """The reseed that keel picks by the estimate, with no flag. The proof
    is the one of the rewind: this node is a fenced standby that follows
    nobody, and the holder answered over TLS as a primary and holds the
    newest claim of the VIP. The old data is kept; with no room to keep it,
    the flag is required"""
    estimate = _ESTIMATES.pop(root)
    datadir = dbpostgres.cluster_paths(root)[3]
    if not state.pair.claimed:
        found.say("no automatic reseed: the VIP has no claim that names the"
                  " holder")
    elif not dbpgkeep.can_keep(datadir, estimate.databases):
        found.say("no automatic reseed: there is no room to keep the old"
                  " data")
    else:
        found.say("reseeding with no flag: the holder holds the newest"
                  " claim, this node is fenced, and its old data is kept")
        _seed(root, host, port, state, found, runner, keep=True)
        if found.problem is None:
            _unfence(root, state, host, port, found, runner)
        return
    _diverged(root, state, host, own, theirs, kept, found, systems=systems)


def _own_timeline(root: str, runner) -> str | None:
    """This node's timeline as a number, the way IDENTIFY_SYSTEM gives
    the holder's, or None when the server did not answer"""
    out: dict = {}
    problem = _run(runner, dbpostgres.CLIENT
                   + ("--command", TIMELINE_SQL), output=out)
    if problem:
        return None
    found = (out.get("stdout") or "").strip()
    return found if found.isdigit() else None


def _own_system(runner) -> str:
    """This node's system identifier, or an empty string"""
    out: dict = {}
    if _run(runner, dbpostgres.CLIENT + ("--command", SYSTEM_SQL),
            output=out):
        return ""
    found = (out.get("stdout") or "").strip()
    return found if found.isdigit() else ""


def _holder_identity(root: str, host: str, port: int,
                     state: DatabaseState, runner) -> tuple | None:
    """The holder's system identifier and timeline, asked as the
    replication role over TLS with the replication protocol; None when
    it did not answer"""
    try:
        with spool(root) as directory:
            pgpass = dbpgseed.write_pgpass(directory, host, port,
                                           state.credential.value)
            out: dict = {}
            problem = _run(runner, dbpostgres.CLIENT + (
                dbpgseed.conninfo(host, port, pgpass,
                                  dbtls.options_lines(root, "postgresql"))
                + " replication=database",
                "--command", IDENTIFY_SYSTEM), output=out)
    except OSError:
        return None
    if problem:
        return None
    columns = (out.get("stdout") or "").strip().split("\t")
    return tuple(columns[:3]) if len(columns) > 1 else None


def _diverged(root: str, state: DatabaseState, holder: str, own: str | None,
              theirs: str, kept: str, found,
              systems: tuple = ("", "")) -> None:
    first = not os.path.exists(os.path.join(root, DIVERGED))
    _write(root, DIVERGED, json.dumps({
        "own_timeline": own, "holder_timeline": theirs, "holder": holder,
        "own_system": systems[0], "holder_system": systems[1],
        "dump": kept,
        "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},
        sort_keys=True) + "\n", 0o600)
    found.fail(
        f"diverged: this node holds transactions the holder at {holder}"
        f" lacks (timeline {own or 'unknown'} against the holder's"
        f" {theirs}). It stays read only and is not connected; keel spec"
        " apply --system-only --destroy-local-database reseeds it from"
        " the holder, the dump above kept")
    if first:
        alerting.alert(root, lambda line: found.say(line), DIVERGED_TITLE,
                       DIVERGED_TEXT.format(
                           host=os.uname().nodename, vip=state.pair.vip,
                           holder=holder, own=own or "unknown",
                           theirs=theirs, backups=BACKUPS), CHECK)


def for_reseed(root: str, state: DatabaseState, server: dict,
               spec: str) -> DatabaseState:
    """The state of a node whose server does not start, for the
    confirmed reseed of a copy that pg_rewind half copied: the
    credential and the certificate, which an observation of a server
    that does not answer leaves out"""
    from dataclasses import replace
    from keel.system import dbstate
    return replace(
        state, credential=dbstate.credential(server, root, state.pair,
                                             False, spec),
        tls_ready=dbtls.present(root, "postgresql"))


def _forget_divergence(root: str) -> None:
    dbpgrewind.forget(root)
    try:
        os.remove(os.path.join(root, DIVERGED))
    except FileNotFoundError:
        pass


CLOUD_MODES = ("cloud_simple", "cloud_advanced")
FIRST_BOOT_DUMP = "first-boot-schemas"


def _first_pairing(root: str, mode: str) -> bool:
    """Whether this standby, which holds databases, is at its first
    pairing in a cloud mode: it never had a role in the pair, so it
    holds only what its own first boot wrote

    The headless first boot of a cloud mode runs the application's hooks
    before the role is known (Odoo makes its database), and the nodes of
    one image share the cluster's system identifier, so the node reads
    as a diverged old primary of the same history (BR2 9361, keel
    0.23.84). The role file (dbpair.ROLE_FILE) is written by each follow
    that proved a role, primary or standby, so its absence is the proof
    that this node was never a member of the pair; the holder's row uses
    the same proof (_fenced_may_write). The twin of the MariaDB rule
    (keel.system.dbfollow._first_pairing), which reads GTIDs instead"""
    if mode not in CLOUD_MODES:
        return False
    return not os.path.exists(os.path.join(root, dbpair.ROLE_FILE))


def _first_seed(root: str, host: str, port: int, state: DatabaseState,
                held: list[str], found, runner) -> None:
    """The first pairing: a dump of everything this node holds, kept
    (0020), then the base backup of the holder"""
    kept = _kept_dump(root) or _dump(root, runner, FIRST_BOOT_DUMP)
    if kept.startswith("not kept"):
        found.fail(f"a dump of what this node holds was {kept}; nothing"
                   " else was changed")
        return
    line = (f"first pairing: this standby never had a role in the pair,"
            f" so its first-boot databases ({', '.join(held)}) are"
            f" replaced by a copy of [{host}]:{port}; the dump of them is"
            f" kept at {kept}")
    found.say(line)
    from keel.system import dbfollow as mariadb_follow
    mariadb_follow._journal(f"database.server.role: {line}")
    _seed(root, host, port, state, found, runner)
    if found.problem is None:
        _unfence(root, state, host, port, found, runner)


def _dump(root: str, runner, name: str = "rejoin") -> str:
    """A dump of everything this node holds, compressed, under BACKUPS;
    where it is, or `not kept (why)`. The kernel stops it at the room on
    the disk (keel.system.dbdump)"""
    from keel.system import dbdump
    directory = os.path.join(root, BACKUPS)
    try:
        os.makedirs(directory, mode=0o700, exist_ok=True)
        problem, limit = dbdump.rejoin_guard(directory)
    except OSError as e:
        return f"not kept ({e.strerror})"
    if problem:
        return f"not kept ({problem})"
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    plain = os.path.join(directory, f"{name}-{stamp}.sql")
    try:
        fd = os.open(plain, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fob:
            done = runner(dbpostgres.AS_POSTGRES + ("pg_dumpall",),
                          stdout=fob, stderr=subprocess.PIPE, check=False,
                          preexec_fn=limit)
        if done.returncode != 0:
            os.remove(plain)
            return "not kept (pg_dumpall exited" \
                f" {done.returncode}: {(done.stderr or b'').decode()[-200:]})"
        packed = runner(["zstd", "-q", "--rm", plain], capture_output=True,
                        check=False)
        if packed.returncode != 0:
            return plain
    except OSError as e:
        return f"not kept ({e.strerror or e})"
    return plain + ".zst"


def _write(root: str, relative: str, text: str, mode: int) -> None:
    target = os.path.join(root, relative)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as fob:
        fob.write(text)
    os.chmod(target, mode)
