# Copyright (c) 2026 KeelLinux maintainers
"""The database follows the VIP: keel database follow (0020, 0031, 0049)

Everything that depends on the role follows the elected role (0020), and
on a pair the role is the VIP's (0049): the holder is the primary. This
is the one place that acts on it, run by apply's FollowVip action, by
keel database promote once the VIP moved, and by
keel-database-follow.service when the VIP's state changes or at boot.
The rows below are MariaDB's; a PostgreSQL standby refuses writes in
recovery on its own, so the engine's rows are keel.system.dbpgfollow's
(0054) and read_only, the role drop-in, the root lock and GTID errancy
have no twin there:

| the VIP here | what is done |
| --- | --- |
| held, by this node's newest claim, and on wg0 | the server made writable: a replica that lacks nothing the old primary's record names (keel.system.dbposition, keel#271) drained and promoted (keel.system.dbreadonly), read_only off, READ_ONLY ADMIN back; a server that replicates from nobody and is read only (restarted, or fenced) first waits up to REPLICA_WAIT for its replica (keel#242) |
| held, by this node's newest claim, and not on wg0 | read_only on, the root lock; nothing else (keel#104) |
| no claim, on a paired node | the same: read only until a claim is proven (keel#104) |
| held by the other member; released or fenced here | read_only on at once, the root lock, then replication from the holder: a fresh server seeded, one already following it left alone (or reseeded when its SQL thread stopped on error 1062 or 1032 right after a rejoin of this holder, keel#387), a replica of a cloud mode at its first pairing (it never replicated and logged no write of its own) seeded with its first-boot schemas dropped after a dump, an old primary rejoined by GTID when it holds nothing the holder lacks, else left read only, reported and alerted |
| no claim yet, declared replica | the replica's row above, from the other member (0020) |

A claim of this node's own is not a proof that it holds the VIP now: a
node that crashed and booted keeps its last claim in its file, while the
other member was promoted at a newer epoch (keel#104: writable 31 s on a
real pair, until keel vip check learned the newer epoch). The proof is
the VIP on wg0. keel puts it there only after a proof: keel vip promote
after its fresh claim, keel vip check once a peer answered and none
knows a newer claim, and with etcd the controller only after a renewal
of its lease the majority confirmed, for what is left of the release
time (the kernel's valid_lft removes it then). A boot removes it. So
the server is read only from its first second (the role's drop-in) and
read_only goes off only when the address is on wg0. Follow waits up to
PROOF_WAIT for it, since a promote records its claim before it carries
the VIP; keel.mesh.vipnode.carry_held writes the VIP's state again when
it carries the address, so follow runs again then.

Without etcd, nothing else ran keel vip check: keel-vip-check.timer is
part of keel-vip.service, which needs etcd (keel#154: a returned old
primary never learned the newer claim). So follow asks the other members
first, the way keel vip check does, when this node's newest claim is
its own and the VIP is not on wg0: a newer claim is taken, and the node
follows the holder in the same run. When a peer answers and none knows
a newer claim, the holder carries the VIP again. With etcd, the
controller tells, and follow asks nobody. A PostgreSQL server of a claim
that stays unproven is not started: follow would stop it again (a
primary takes writes until the stop).

The rejoin (0049, "The old primary coming back", MariaDB): the node's
`@@gtid_binlog_state` against the holder's, read over the overlay as the
replication account under TLS (keel.system.dbgtid). None errant: a dump
of what the node holds is kept first (0020), `gtid_slave_pos` is set to
its own `gtid_binlog_pos`, and it follows the holder. Some: it stays
read only, unconnected; the errant GTIDs are recorded for inspect, diff
and status, and alerted once; the operator reseeds with
`--destroy-local-database` (the dump kept first) or reconciles by hand
and runs follow again.

keel's statements go through the server's `mysql` account
(keel.system.dbmariadb.CLIENT): root has no READ_ONLY ADMIN on a replica.
"""

import json
import os
import subprocess
import sys
import syslog
import threading
import time
from collections.abc import Callable
from datetime import datetime, timezone

from keel.inspect.dbreading import field_lines
from keel.inspect.tree import File
from keel.mesh import vip as vipstate
from keel.mesh import vipnet
from keel.mesh.node import Node, NodeError
from keel.monitor import alerting
from keel.network import live, wireguard
from keel.spec.constants import DEFAULT_PORTS
from keel.system import dbgtid, dbpair, dbpgrewind, dbposition, dbreadonly
from keel.system import dbseed, dbsemisync, dbtls
from keel.system import dbmariadb as mariadb
from keel.system.actions import PromoteReplica, SeedReplica
from keel.system.database import DRAIN_TIMEOUT, PRIMARY, REPLICA
from keel.system.dbstate import (
    DatabaseState,
    declared_server,
    POSITION_LOST,
    observe_database,
    position_lost,
    replicates_from,
    sql_stopped,
)

DIVERGED = "var/lib/keel/database/diverged"
# the doubt's semi-synchronous values are in the server (keel#377)
SEMI_SYNC_HELD = "var/lib/keel/database/semi-sync-held"
# the rejoin's last dump and the GTID state it holds: a read-only node's
# state does not move, so the watch's follow each 30 s does not dump again
REJOIN_DUMP = "var/lib/keel/database/rejoin-dump"
# the rejoin that connected this node to its holder, and the dump kept
# before it (keel#387): a SQL thread that then stops on a row the node
# already holds, or lacks, is reseeded from the holder with no person
REJOINED = "var/lib/keel/database/rejoined"
# the errors of a row this node holds and the holder's event adds again
# (1062, a duplicate key), or lacks and the event changes (1032): the
# binary log of a crashed primary lost a tail that InnoDB kept
RESEED_ERRORS = ("1062", "1032")
FOLLOW_LOCK = dbreadonly.REPLICATION_LOCK
BACKUPS = "var/backups/keel/mariadb"
DROPIN_MODE = 0o644
GTID_QUESTION = mariadb.QUIET_CLIENT + (
    "--execute", "SELECT @@gtid_binlog_state, @@gtid_binlog_pos")
LOG_BIN_QUESTION = mariadb.QUIET_CLIENT + ("--execute", "SELECT @@log_bin")
READ_ONLY_QUESTION = mariadb.QUIET_CLIENT + ("--execute",
                                           "SELECT @@read_only")
# what the first pairing asks of this server (keel 0.23.84): its server
# id, its current position and its slave position
OWN_QUESTION = mariadb.QUIET_CLIENT + (
    "--execute", "SELECT @@server_id, @@gtid_current_pos, @@gtid_slave_pos")
CLOUD_MODES = ("cloud_simple", "cloud_advanced")
FIRST_BOOT_DUMP = "first-boot-schemas"
REJOIN_DUMP_NAME = "rejoin"
WAITS_FOR_BINARY_LOG = (
    "this server writes no binary log yet, so the copy of the holder waits:"
    " keel spec apply writes the pair's configuration and then copies it"
)
HOLDER_GTID_SQL = "SELECT @@gtid_binlog_state, @@gtid_slave_pos"
# keel#415: whether the holder is writable. A claim whose promotion was
# refused (keel#287) stays read only and can replicate from this node; a
# reseed from it then copies this node's own replica
HOLDER_WRITABLE_SQL = "SELECT @@read_only"
# what this replica applied: its binary log (log_slave_updates) and its
# slave position, which a reseed sets from the dump (keel#192)
APPLIED_QUESTION = mariadb.QUIET_CLIENT + (
    "--execute", "SELECT @@gtid_binlog_state, @@gtid_slave_pos")
UNFENCED_SAID = (
    "the VIP fence is cleared: this replica applied everything the holder"
    " logged, so it may take the VIP again when the lease of the holder"
    " expires (keel#192)"
)
CHECK = "database-rejoin"
# how long follow waits for this node's own claim to be proven, the VIP
# on wg0, before it leaves the server read only: keel vip promote's own
# wait for the controller to carry it (keel.mesh.vippromote.CARRY_WAIT)
PROOF_WAIT = 15.0
# how often follow looks for the VIP on wg0 while it waits (keel#118)
PROOF_POLL = 0.2
# how long a holder that is read only and replicates from nobody (its
# server restarted, or fenced) waits for its replica before it takes
# writes (keel#242): with wait_no_slave OFF a commit with no replica
# connected is acknowledged with no copy. The fallback's wait of a held
# holder (keel#409), so a restarted primary does that no sooner than a
# running one does
REPLICA_WAIT = float(dbsemisync.FALLBACK_S)
REPLICA_POLL = 0.5
SEMI_SYNC_QUESTION = mariadb.QUIET_CLIENT + (
    "--execute", "SHOW GLOBAL STATUS WHERE Variable_name IN"
    " ('Rpl_semi_sync_master_status', 'Rpl_semi_sync_master_clients')")
NO_REPLICA = (
    "the replica did not connect within {wait:g} s, so this node takes"
    " writes without it: until it connects, a commit is acknowledged with"
    " no copy on the replica (Rpl_semi_sync_master_status OFF)"
)
NO_PAIR = ("this node declares no appliance.vip: there is no VIP for the"
           " database to follow (keel spec apply converges a declared role)")
NO_SERVER = ("this node declares no database.server: there is no server to"
             " follow the VIP")
# what --needed exits with: systemd skips a unit whose ExecCondition
# exits 1 to 254, and the unit is then neither failed nor run
OK = 0
NOT_NEEDED = 1
UNDECLARED_MARKER = "var/lib/keel/database/filesync-undeclared"
UNDECLARED_TITLE = "file replication is off for this pair"
UNDECLARED_TEXT = (
    "{host}: the database role changed, but the files are not replicated:"
    " {problem}. Fix the spec and run `keel spec apply --system-only`.")
DIVERGED_TITLE = "the old primary diverged and stays read only"
DIVERGED_TEXT = (
    "{host}: this node was the primary of {vip} and came back holding"
    " transactions the new primary at {holder} lacks: {errant}. It stays"
    " read only and is not connected. Reseed it from the holder with"
    " `keel spec apply --system-only --destroy-local-database` (a dump of"
    " what it holds is kept under /{backups} first: {dump}), or reconcile"
    " by hand and run `keel database follow`."
)
UNACKED_TITLE = ("the old primary was reseeded: its errant writes were"
                 " never acknowledged")
UNACKED_TEXT = (
    "{host}: this node was the primary of {vip} and came back holding"
    " transactions the new primary at {holder} lacks: {errant}. They were"
    " never acknowledged to a client: {why} (keel#387, D10). It is"
    " reseeded from the new primary with no person; what it held is kept"
    " in the dump {dump}."
)

RESEEDED_TITLE = "the old primary was reseeded from the new primary"
RESEEDED_TEXT = (
    "{host}: this node rejoined the new primary at {holder} of {vip}, and"
    " its SQL thread stopped at once on a row it already held or lacked"
    " (error {errno}): its binary log lost a tail that InnoDB kept, in a"
    " crash (keel#387). It is reseeded from the new primary with no"
    " person. What it held before the rejoin is kept in the dump {dump}."
)


class Followed:
    """What one run said, and whether it failed"""

    def __init__(self, out: Callable[[str], None] | None = None):
        self.lines: list[str] = []
        self.out = out
        self.problem: str | None = None
        # keel database follow, run by keel-database-follow.service, sets
        # this: a node with no appliance.vip, the witness of a pair, has
        # nothing to follow, and that is no failure (keel#211). A spec apply
        # that declares a role leaves it off, and still refuses.
        self.nothing_without_vip = False
        # the spec the follow reads: the seed's members' channel
        # (decision 0104) speaks as the node it names
        self.spec = ""

    def say(self, line: str) -> None:
        self.lines.append(line)
        if self.out:
            self.out(line)

    def fail(self, problem: str) -> None:
        self.problem = self.problem or problem
        self.say(f"refused: {problem}")


def needed(root: str, spec: str, say: Callable[[str], None]) -> int:
    """`keel database follow --needed`, the ExecCondition of
    keel-database-follow.service: NOT_NEEDED on a node whose spec
    declares no appliance.vip (the witness of a pair, 0057), which
    systemd then skips, so the unit is never failed there (keel#211).
    A spec that cannot be read is OK here: the follow says why"""
    try:
        if vipstate.declared(Node(root, spec).document()) is not None:
            return OK
    except (NodeError, ValueError):
        return OK
    say(f"nothing to follow: {NO_PAIR}")
    return NOT_NEEDED


def followed(root: str, spec: str, confirmed: bool = False,
             out: Callable[[str], None] | None = None,
             alone: bool = False) -> str | None:
    """Carry out a FollowVip; None on success, else what went wrong.
    `alone` is keel database promote --old-primary-gone (PostgreSQL)"""
    found = Followed(out or (lambda line: print(
        f"database.server.role: {line}", file=sys.stderr)))
    follow(root, spec, confirmed, found, alone=alone)
    return found.problem


def follow(root: str, spec: str, confirmed: bool, found: Followed,
           runner=subprocess.run, output=live.output,
           wait: float = PROOF_WAIT, sleep=time.sleep,
           alone: bool = False) -> None:
    """One run at a time: keel-database-follow.service and keel database
    watch never interleave between the proof and SET read_only OFF"""
    found.spec = spec
    _fence_in_doubt(root, spec, found, runner)
    _alert_stopped(root, spec, found)
    try:
        with dbreadonly.replication_locked(root):
            _follow(root, spec, confirmed, found, runner, output, wait, sleep,
                    alone)
    except TimeoutError as e:
        found.fail(str(e))


# how many more runs keel database follow makes when the VIP's state
# changed during a run (keel#370): keel-database-follow.path starts no run
# for a change that comes while the unit is active, and the follow itself
# writes there (the fence cleared, a statement used), so the runs are few
AGAIN = 2


def follow_settled(root: str, spec: str, confirmed: bool, found: Followed,
                   follow_once: Callable[..., None] | None = None) -> None:
    """keel database follow as keel-database-follow.service runs it: once,
    and again while the VIP's state directory changed during the run (a
    doubt marked, a claim taken), at most AGAIN more times. The result is
    the last run's"""
    once = follow_once or follow
    for turn in range(AGAIN + 1):
        before = vipstate.signature(root)
        found.problem = None
        once(root, spec, confirmed, found)
        if vipstate.signature(root) == before or turn == AGAIN:
            return
        found.say("the VIP's state changed during this run: following"
                  " again (keel#370)")


def _alert_stopped(root: str, spec: str, found: Followed) -> None:
    """The alert of keel#368, before the lock and before any ask of the
    holder, which is gone: the holder's statement that it commits alone
    stopped this node's claim (keel.system.dbstopped)"""
    from keel.system import dbstopped
    try:
        doc = Node(root, spec).document()
        dbstopped.alert(root, doc, found.say)
    except (NodeError, ValueError, OSError) as e:
        found.say(f"{dbstopped.CHECK}: no alert ({e})")


def _fence_in_doubt(root: str, spec: str, found: Followed, runner) -> None:
    """The holder in doubt fenced first: before the lock, which keel
    database watch may hold, and before any ask of the other member,
    which waits on a cut mesh (keel#366: the follow of the doubt took
    13 s, and a PostgreSQL holder that committed alone took writes 57 s
    into the cut). A PostgreSQL holder that commits alone is stopped; a
    MariaDB holder is made read only with its clients ended (keel#195,
    keel#186), well before its dump thread to a cut replica ends (about
    12.6 s after the cut). The rest of the follow runs as before"""
    from keel.system import dbpgalone
    try:
        doc = Node(root, spec).document()
    except (NodeError, ValueError):
        return
    if dbpgalone.fence_in_doubt(root, doc, found, runner):
        return
    server = declared_server(doc)
    if str(server.get("engine") or "") != "mariadb":
        return
    pair = dbpair.observe_pair(root, doc)
    if pair is None:
        return
    if pair.role == REPLICA:
        _fence_moved(root, doc, pair, found, runner)
    holder = dbpair.role_of(pair, str(server.get("role") or "")) == PRIMARY
    if not vipstate.unconfirmed(root, pair.vip) or not holder:
        _semi_sync_back(root, found, runner, holder)
        return
    # keel#377: the commits held first, then READ_ONLY ADMIN taken, then
    # read_only while the clients are killed: no commit is released alone
    # when the dump thread to a cut replica ends, and no account writes
    # through read_only before the root lock of the rest of the run
    _write(root, SEMI_SYNC_HELD, "held\n", 0o644)
    problem = dbreadonly.send(runner, mariadb.SEMI_SYNC_HOLD)
    if problem:
        found.say(f"the commits could not be held in the doubt of"
                  f" {pair.vip}: {problem}")
    problem = dbreadonly.lock(root, runner)
    if not problem and not vipstate.unconfirmed(root, pair.vip):
        # keel#409: the hold and the lock take time on a loaded node; a
        # doubt that ended meanwhile is not fenced. In the real test a
        # doubt of 2.2 s from a slow etcd member fenced a holder 1 s
        # after it ended, and the node refused writes for 5 s more. The
        # hold stays (keel#413); the rest of the run gives READ_ONLY
        # ADMIN back
        _semi_sync_back(root, found, runner, holder)
        found.say(f"the doubt of {pair.vip} ended before the fence: not"
                  " made read only (keel#409)")
        return
    problem = problem or dbreadonly.fence(runner)
    if problem:
        found.fail(f"the server could not be made read only in the doubt"
                   f" of {pair.vip}: {problem}")
        return
    found.say(f"read only first: the lease of {pair.vip} has had no renewal"
              " the majority confirmed (keel#195, keel#366); every commit"
              " waits for the replica and READ_ONLY ADMIN is taken first"
              " (keel#377)" + FENCED)


def _fence_moved(root: str, doc: dict, pair, found: Followed,
                 runner) -> None:
    """The #386 comment (load 40 to 74): the old holder knew the other
    member's claim 16 s after it dropped the VIP, and its server stayed
    writable until the follow behind the lock of keel database watch
    made it read only, 2 min 23 s in all; a background job of the
    application committed there through the local socket, and the node
    diverged. A node whose VIP state names another holder (or that
    released, or was fenced) and whose server is writable is made read
    only with its clients ended here, before the lock and before any
    ask. A server that is read only already, or that does not answer,
    is left to the rest of the run: no kill of the clients each 30 s.
    The VIP's state is read again after the server's answer: a claim of
    this node taken meanwhile, whose promotion made the server writable,
    is never fenced on the older read"""
    if (_ask(runner, READ_ONLY_QUESTION) or "").strip() != "0":
        return
    again = dbpair.observe_pair(root, doc)
    if again is None or again.role != REPLICA:
        return
    problem = dbreadonly.fence(runner)
    if problem:
        found.fail(f"the server could not be made read only after the move"
                   f" of {pair.vip}: {problem}")
        return
    found.say(f"read only first: another member holds {pair.vip}, and this"
              " server was writable" + FENCED)


def _semi_sync_back(root: str, found: Followed, runner,
                    holder: bool = False) -> None:
    """The configured semi-synchronous values back, once the doubt is
    gone or the node is no longer the holder (keel#377), before the rest
    of the run makes it writable or has it replicate. The client
    connections are killed first: a commit still held gets no OK. A
    holder whose doubt ended keeps the hold: its commits wait for the
    replica, and only keel database watch lets it commit alone
    (keel#413, keel.system.dbsemisync)"""
    if not os.path.exists(os.path.join(root, SEMI_SYNC_HELD)):
        return
    if holder:
        try:
            os.remove(os.path.join(root, SEMI_SYNC_HELD))
        except FileNotFoundError:
            pass
        found.say("the doubt ended; the commits go on waiting for the"
                  " replica (keel#413)")
        return
    dbreadonly.kill_clients(runner)
    problem = dbreadonly.send(runner, mariadb.SEMI_SYNC_BACK)
    if problem:
        found.say(f"the semi-synchronous values could not be put back:"
                  f" {problem}; the next follow tries again")
        return
    try:
        os.remove(os.path.join(root, SEMI_SYNC_HELD))
    except FileNotFoundError:
        pass
    found.say("the semi-synchronous values of the pair are back after the"
              " doubt (keel#377)")


class Flip:
    """What the file folders need from a follow, whichever way it ends:
    the document and the pair once they are known, and the role once the
    database proved it. A follow that proved no role pauses the folders
    (0050's amendment, point 5), in one place, at every exit"""

    def __init__(self):
        self.doc: dict | None = None
        self.pair = None
        self.role: str | None = None


def _follow(root: str, spec: str, confirmed: bool, found: Followed,
            runner, output, wait: float, sleep,
            alone: bool = False) -> None:
    flip = Flip()
    try:
        _follow_proof(root, spec, confirmed, found, runner, output, wait,
                      sleep, alone, flip)
    finally:
        if flip.doc is not None:
            _filesync_flip(root, flip.doc, flip.pair, flip.role, found,
                           runner, spec)


def _follow_proof(root: str, spec: str, confirmed: bool, found: Followed,
                  runner, output, wait: float, sleep, alone: bool,
                  flip: Flip) -> None:
    try:
        doc = Node(root, spec).document()
    except (NodeError, ValueError) as e:
        found.fail(str(e))
        return
    _warn_undeclared(root, doc, found)
    flip.doc = doc
    _learn(root, spec, doc, found, output)
    proof = _early_proof(root, doc, output, wait, sleep)
    ahead = _record_ahead(root, spec, doc)
    state = observe_database(root, doc, start=proof is not False,
                             spec=spec)
    if state is None:
        from keel.system import filefollow
        if filefollow.applies(root, doc):
            # a pair of files only (0076): the folders follow the VIP
            flip.pair, flip.role = filefollow.follow(
                root, doc, found,
                lambda: _proven(root, doc, output, wait, sleep))
            return
        declared = (doc.get("appliance") or {}).get("vip")
        if not declared and found.nothing_without_vip:
            found.say(f"nothing to follow: {NO_PAIR}")
            return
        found.fail(NO_SERVER if declared else NO_PAIR)
        return
    if state.pair is None:
        if found.nothing_without_vip:
            found.say(f"nothing to follow: {NO_PAIR}")
            return
        found.fail(NO_PAIR)
        return
    pair = state.pair
    flip.pair = pair
    if state.down and proof is False:
        found.say(f"not started: this node's claim of {pair.vip} is not"
                  " proven (the VIP is not on wg0), so its server stays"
                  " stopped until the VIP decides")
        return
    # a copy that pg_rewind half copied may not start: only the confirmed
    # reseed replaces it, and it needs no answer from the server
    reseed_down = bool(state.down) and confirmed and \
        state.engine == "postgresql" and dbpgrewind.broken(root)
    if state.down and not reseed_down:
        found.fail(f"the server is not answering ({state.down})")
        return
    if not reseed_down and not state.reading.role.known:
        found.fail(f"the server could not be asked what it is"
                   f" ({state.reading.role.problem})")
        return
    if pair.problem or pair.peer_address is None:
        found.fail(pair.problem or "the other member of the pair is not"
                   " known (keel vip pair)")
        return
    server = declared_server(doc)
    role = dbpair.role_of(pair, str(server.get("role") or ""))
    record_role = True
    if reseed_down:
        from keel.system import dbpgfollow
        state = dbpgfollow.for_reseed(root, state, server, spec)
    if state.engine == "postgresql":
        # the engine's rows (0054): read_only, the role drop-in, the
        # root lock and GTID errancy are MariaDB's; a standby's
        # read-only-ness is recovery-inherent for PostgreSQL
        from keel.system import dbpgfollow
        record_role = dbpgfollow.follow(
            root, state, server, role, confirmed, found, runner,
            proven=lambda: proof if proof is not None else _proven(
                root, doc, output, wait, sleep),
            alone=alone,
            mode=str((doc.get("installation") or {}).get("mode") or ""))
    elif role == PRIMARY and vipstate.unconfirmed(root, pair.vip):
        # the holder's doubt (keel#195): read only and fenced until a
        # renewal of its lease is confirmed; the role file is left
        _in_doubt(root, state, pair.vip, found, runner)
        return
    elif role == PRIMARY and not _proven(root, doc, output, wait, sleep):
        # a paired node (it has a pair record: the other member is known)
        # with no claim at all is not proven either: its state file may have
        # been removed (keel#104)
        _unproven(root, state, found, runner)
        return
    elif role == PRIMARY:
        if not _primary(root, state, found, runner, sleep,
                        lambda: _proven(root, doc, output, 0, sleep),
                        lambda replicating=True: _lags(
                            root, spec, state, found, runner, ahead,
                            own_record_passes=not replicating)):
            _unproven(root, state, found, runner)
            return
    elif role == REPLICA:
        _replica(root, doc, server, state, confirmed, found, runner)
    else:
        found.fail(f"no role to follow: the VIP has no claim and the spec"
                   f" declares {role or 'none'}")
        return
    if record_role and found.problem is None:
        from keel.system import filesync
        _write(root, dbpair.ROLE_FILE, dbpair.role_text(
            role, pair.vip, files=filesync.replicates_files(root, doc)),
            0o644)
        flip.role = role
    # else PostgreSQL unproven, or the engine's follow failed: flip.role
    # stays None and the folders pause until a flip is proven, as the
    # database does (0050's amendment, point 5)


def _warn_undeclared(root: str, doc: dict, found: Followed) -> None:
    """The spec does not write overlays.syncthing out (keel#224): the
    pair has its files not replicated. The database role change is never
    blocked for it; it is said at each follow, and alerted once while
    the condition lasts"""
    from keel.system import filesync
    marker = os.path.join(root, UNDECLARED_MARKER)
    problem = filesync.undeclared_problem(root, doc)
    if problem is None:
        if os.path.exists(marker):
            os.unlink(marker)
        return
    found.say(f"WARNING: file replication is off for this pair: {problem}")
    if os.path.exists(marker):
        return
    _write(root, UNDECLARED_MARKER, "", 0o600)
    alerting.alert(root, lambda line: found.say(line), UNDECLARED_TITLE,
                   UNDECLARED_TEXT.format(host=os.uname().nodename,
                                          problem=problem), CHECK)


def _filesync_flip(root: str, doc: dict, pair, role: str | None, found,
                   runner, spec: str) -> None:
    """The file folders' direction with the database role's, in the same
    operation (0050's amendment, point 5); `role` None pauses them, of
    a node in doubt or not proven. A failure is said, never raised: the
    database flip this rides on is never undone"""
    from keel.system import filesync
    filesync.follow_flip(root, doc, pair, role, found, runner,
                         here=_here(root, spec))


def _here(root: str, spec: str):
    """This node on the members' channel (keel.mesh.vipnode.Here)"""
    from keel.mesh.vipnode import Here
    return Here(Node(root, spec), lambda: datetime.now(timezone.utc),
                lambda line: print(line, file=sys.stderr))


def _learn(root: str, spec: str, doc: dict, found: Followed,
           output) -> None:
    """keel vip check for the pair's VIP, without etcd, when this node's
    newest claim is its own and the VIP is not on wg0 (keel#154)

    Each peer that does not answer costs the channel's timeout, so the
    other members are asked only then: a holder that carries the VIP,
    and a node that knows another node's claim, ask nobody.

    keel#428: the VIP can land while the asks wait for a dead peer (the
    promote of a cloud_simple pair writes its claim before it carries
    the VIP): the asks run in a thread, and the wait ends when the VIP
    is on wg0, which proves the claim. Only the carry makes the server
    writable, so a wait that ends early takes nothing."""
    pair = dbpair.observe_pair(root, doc)
    if pair is None or pair.role != PRIMARY:
        return
    overlay = ((doc.get("network") or {}).get("overlay") or {}).get(
        "wireguard") or {}
    if vipnet.carried(wireguard.interface(overlay), pair.vip,
                      output) is not False:
        return
    from keel.mesh import vipnode, vippromote
    from keel.mesh.vipnode import VipError
    iface = wireguard.interface(overlay)
    try:
        here = _here(root, spec)
        if vippromote.with_etcd(here):
            return
        answers = _asked(lambda: vipnode.epochs(here, pair.vip),
                         lambda: vipnet.carried(iface, pair.vip, output))
        if answers is None:
            found.say(f"this node carries {pair.vip} now: its claim is"
                      " proven, the other members' answers are not waited"
                      " for (keel#428)")
            return
        if isinstance(answers, Exception):
            raise answers
        vippromote.checked(here, pair.vip, False, found.say,
                           answers=answers)
    except (VipError, NodeError, ValueError, OSError) as e:
        found.say(f"the other members could not be asked for a newer"
                  f" claim of {pair.vip}: {e}")


# how often _learn reads whether the VIP landed while it waits (keel#428)
LEARN_POLL_S = 0.2


def _asked(ask, carried, poll: float = LEARN_POLL_S):
    """`ask()` in a daemon thread: its result (or its exception), or
    None once `carried()` is true first. A daemon thread: a late answer
    is not waited for when the follow ends"""
    found: list = []

    def run() -> None:
        try:
            found.append(ask())
        except Exception as e:  # noqa: BLE001 - given to the caller
            found.append(e)
    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    while True:
        worker.join(poll)
        if found:
            return found[0]
        if carried() is True:
            return None


def _early_proof(root: str, doc: dict, output, wait: float,
                 sleep) -> bool | None:
    """For a PostgreSQL primary, whether its claim is proven, asked
    before the server is started; None for every other node

    A PostgreSQL server cannot be read only while it runs, so the follow
    of an unproven claim stops it. A start before that stop let it take
    writes for the time between (keel#154: each watch run did it)."""
    server = declared_server(doc)
    if str(server.get("engine") or "") != "postgresql":
        return None
    pair = dbpair.observe_pair(root, doc)
    if pair is None or \
            dbpair.role_of(pair, str(server.get("role") or "")) != PRIMARY:
        return None
    from keel.system import dbpgfollow
    if dbpgfollow.before_first_claim(root, pair):
        # the node that makes the mesh, before its first claim: its
        # server runs for the Take the VIP step (BR1 9365, keel 0.23.85)
        return None
    from keel.system import dbpgalone
    if dbpgalone.in_doubt(root, pair.vip):
        # a holder that commits alone, in doubt: not started (keel#366)
        return False
    return _proven(root, doc, output, wait, sleep)


def _proven(root: str, doc: dict, output, wait: float, sleep) -> bool:
    """Whether this node holds the VIP now: its newest claim its own,
    neither fenced nor released, and the VIP on wg0, waited for up to
    `wait` seconds"""
    overlay = ((doc.get("network") or {}).get("overlay") or {}).get(
        "wireguard") or {}
    iface = wireguard.interface(overlay)
    for turn in range(int(wait / PROOF_POLL) + 1):
        if turn:
            sleep(PROOF_POLL)
        pair = dbpair.observe_pair(root, doc)
        # no claim, or another node's: nothing to wait for
        if pair is None or pair.role != PRIMARY:
            return False
        if vipnet.carried(iface, pair.vip, output):
            return True
    return False


def _in_doubt(root: str, state: DatabaseState, vip: str, found: Followed,
              runner) -> None:
    """The holder's lease has had no renewal the majority confirmed for
    keel.mesh.vipetcd.DOUBT s: read only, every client connection ended
    (the fence of keel#186), until one is confirmed. A write that waits
    for a cut replica would otherwise return OK when the dump thread to
    it ends, about 12.6 s after the cut, before the release (keel#195)"""
    if not _read_only(root, state, found, runner, replica=False):
        return
    found.say(f"read only: the lease of {vip} has had no renewal the"
              " majority confirmed, so this node may be cut off; it takes"
              " writes again once a renewal is confirmed (keel#195)")


def _unproven(root: str, state: DatabaseState, found: Followed,
              runner) -> None:
    """This node's own claim, not proven: read only and locked, and
    nothing else, until the VIP is on wg0 (keel#104)"""
    if not _read_only(root, state, found, runner, replica=False):
        return
    what = "this node's claim of" if state.pair.claimed else \
        "this node holds no claim of"
    found.say(f"read only: {what} {state.pair.vip}, not proven (the VIP is"
              " not on wg0). It takes writes once keel vip check, keel vip"
              " promote or, with etcd, the controller carries the VIP; a"
              " newer claim makes it a replica")


DOUBT_CAME = (
    "the lease of the VIP has had no renewal the majority confirmed since"
    " this run began (keel#195): the server stays read only (keel#384)"
)
FENCED = (
    "; every client connection was ended, so no write that waited for"
    " the replica is acknowledged after this (keel#186)"
)


def _read_only(root: str, state: DatabaseState, found: Followed,
               runner, replica: bool = True) -> bool:
    """read_only on, the drop-in, the root lock; whether all went. With
    `replica`, the replica's statements too: the commits an old holder
    held woken, and REPLICA_DURABLE. A holder in doubt and an unproven
    claim are no replica: they keep the hold the doubt engaged and
    sync_binlog 1 (keel#420)"""
    if state.reading.read_only.value is not True:
        # the fence (keel#186): read_only while the client connections
        # are killed, so a write that waits for the ACK gets no OK
        statements = mariadb.set_read_only(True)
        problem = dbreadonly.fence(runner)
        if problem:
            found.fail(f"{statements.summary} failed: {problem}")
            return False
        found.say(statements.summary + FENCED)
    _write(root, mariadb.ROLE_DROPIN, mariadb.role_dropin_text(),
           DROPIN_MODE)
    problem = dbreadonly.lock(root, runner)
    if problem:
        found.fail(problem)
        return False
    if not replica:
        return True
    # before REPLICA_DURABLE, which puts wait_no_slave OFF: the hold is
    # still seen
    _wake_held(found, runner)
    # keel#387: a replica's apply does not sync its binary log at each
    # transaction (keel.system.dbmariadb.REPLICA_DURABLE)
    problem = _send(runner, mariadb.REPLICA_DURABLE)
    if problem:
        found.say(f"sync_binlog 0 could not be set on the replica:"
                  f" {problem}; its apply is slower")
    return True


def _wake_held(found: Followed, runner) -> None:
    """keel#413: the commits an old holder held wait for an ACK that
    never comes (the real F8 run: 498 s, its client gone), and a reseed's
    DROP DATABASE waits behind them for its metadata lock. A timeout set
    again does not wake a commit that already waits; semi-synchronous
    replication turned off and on does. read_only is on and the clients
    were killed before, so no client gets an OK: what such a commit adds
    is this node's own errant tail, kept in the dump of the rejoin"""
    semi = dbsemisync.read(runner)
    if semi is None or not (semi.held or semi.waiting):
        return
    dbreadonly.kill_clients(runner)
    problem = dbsemisync.send(mariadb.SEMI_SYNC_FALLBACK, runner)
    if problem:
        found.say(f"the commits this node held as the holder could not be"
                  f" woken: {problem}; the next follow tries again"
                  " (keel#413)")
        return
    found.say("the commits this node held as the holder were woken:"
              " semi-synchronous replication turned off and on, read only"
              " and with the clients ended (keel#413)")


def _primary(root: str, state: DatabaseState, found: Followed,
             runner, sleep=time.sleep, proven=lambda: True,
             lags=lambda replicating=True: False) -> bool:
    """The holder: writable, replicating from nobody. False when the VIP
    was no longer proven after the wait for the replica. A read-only
    server that replicates from nobody is checked too (keel#287): an old
    primary that took the VIP back before it rejoined lacks what the
    other member logged in between"""
    replicating = bool(state.status.lines())
    read_only = state.reading.read_only.value is True
    if (replicating or read_only) and lags(replicating):
        return True

    def may_write() -> str | None:
        """keel#384: the doubt of keel#195 or the loss of the claim can
        come during a long drain or the wait for the replica; read just
        before read_only goes off"""
        if state.pair is not None and \
                vipstate.unconfirmed(root, state.pair.vip):
            return DOUBT_CAME
        if not proven():
            return "this node's claim of the VIP is no longer proven (keel#384)"
        return None

    # keel#387: the binary log synced at each commit before the server
    # takes a write, so a crash never leaves InnoDB ahead of it. Sent in
    # the client of read_only OFF, after the drain: set before it, each
    # event the drain applied synced the binary log
    if replicating:
        unproven: list[str] = []

        def gate() -> str | None:
            why = may_write()
            if why:
                unproven.append(why)
            return why
        problem = dbreadonly.promote(root, PromoteReplica(DRAIN_TIMEOUT),
                                     runner, may_write=gate,
                                     before_writes=mariadb.HOLDER_DURABLE)
        if unproven:
            found.say(problem or unproven[0])
            return False
        if problem:
            found.fail(problem)
            return True
        found.say("drained and promoted: this node replicates from nobody"
                  " and takes writes")
    elif read_only:
        alone = not _replica_back(runner, sleep)
        why = may_write()
        if why:
            found.say(why)
            return False
        if alone:
            # keel#426: the wait for the replica took the fallback's
            # FALLBACK_S (REPLICA_WAIT), so the hold of keel#413 ends here, as the
            # watch's fallback ends it. Kept, a commit waited until the
            # next watch's fallback. In doubt (keel#420) the hold stays:
            # may_write() said why above
            problem = _send(runner, mariadb.SEMI_SYNC_FALLBACK)
            if problem:
                found.fail(f"the hold of the commits could not be ended"
                           f" before the server takes writes alone:"
                           f" {problem}")
                return True
            found.say(NO_REPLICA.format(wait=REPLICA_WAIT))
        # nothing replicates here, so nothing is applied: a client of
        # its own, just before read_only OFF
        problem = _send(runner, mariadb.HOLDER_DURABLE)
        if problem:
            found.fail(f"sync_binlog 1 could not be set before the server"
                       f" takes writes: {problem}")
            return True
        statements = mariadb.set_read_only(False)
        problem = _send(runner, statements.text)
        if problem:
            found.fail(f"{statements.summary} failed: {problem}")
            return True
        found.say(statements.summary)
    else:
        found.say("unchanged (the primary, writable)")
    # keel#413: the commits wait for a replica that is caught up, with
    # no fallback of the engine
    said = dbsemisync.hold(runner)
    if said:
        found.say(said)
    # read only at the next boot too: follow lifts it on the holder
    _write(root, mariadb.ROLE_DROPIN, mariadb.role_dropin_text(),
           DROPIN_MODE)
    if state.revoked.readable:
        problem = dbreadonly.unlock(root, runner)
        if problem:
            found.fail(problem)
            return True
        found.say("READ_ONLY ADMIN given back to the accounts the replica"
                  " took it from")
    _forget_divergence(root)
    _forget_rejoin(root)
    return True


class RecordAhead:
    """The read of the VIP's position record in etcd, started in a
    thread of its own; `result` waits for it"""

    def __init__(self, vip: str, read: Callable[[], object]):
        self.vip = vip
        self._read = read
        self._value = None
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        try:
            self._value = self._read()
        except Exception:  # noqa: BLE001 - read_record raises nothing
            # of its own: an error here is etcd's, and counts as unread
            self._value = dbposition.UNREADABLE

    def result(self):
        self._thread.join()
        return self._value


def _record_ahead(root: str, spec: str, doc: dict) -> RecordAhead | None:
    """keel#271's read of the record, started before the server is
    observed, for a MariaDB node whose newest claim is its own and which
    moves the VIP through etcd; None for every other node. The read is a
    round trip to etcd's leader over the overlay (0.4 to 1.6 s on the
    250 ms link) and the observation takes 0.5 s; both were on the path
    from the VIP landing on this node to its first write (the unplanned
    write downtime of test_mariadb_netns, keel#148). The record is final
    by then: the old primary turned read only at its doubt (keel#195),
    before its lease expired and this node could claim"""
    server = declared_server(doc)
    if str(server.get("engine") or "") != "mariadb":
        return None
    pair = dbpair.observe_pair(root, doc)
    if pair is None or pair.role != PRIMARY or \
            _recorded_role(root) == PRIMARY:
        # a replica, or a holder that is the primary already: no promote
        return None
    here = _here(root, spec)
    if not dbposition.with_etcd(here):
        return None
    vip = pair.vip
    return RecordAhead(vip, lambda: dbposition.read_record(here, vip))


def _recorded_role(root: str) -> str | None:
    """The role the last follow recorded (dbpair.ROLE_FILE), or None"""
    try:
        with open(os.path.join(root, dbpair.ROLE_FILE)) as fob:
            for line in fob:
                key, _, value = line.strip().partition("=")
                if key == "role":
                    return value
    except OSError:
        pass
    return None


def _lags(root: str, spec: str, state: DatabaseState, found: Followed,
          runner, ahead: RecordAhead | None = None,
          own_record_passes: bool = False) -> bool:
    """Whether this replica, which holds the VIP, lacks what the old
    primary logged (keel#271). It then stays a read-only replica, and
    each follow gives the same answer until it caught up or the operator
    accepted the loss. Without etcd there is no automatic failover: the
    VIP moved by the operator's own promote, and there is no record.

    `own_record_passes`: a read-only holder that replicates from nobody
    (keel#287). A record that this node wrote names only writes it holds
    (the take-back of keel#360, also after it committed alone); a record
    of the other member is checked as for a replica"""
    vip = state.pair.vip
    here = None
    if ahead is None or ahead.vip != vip:
        here = _here(root, spec)
        if not dbposition.with_etcd(here):
            return False
        ahead = RecordAhead(vip, lambda: dbposition.read_record(here, vip))
    fields = field_lines(state.status)
    # the record in etcd (a round trip to the leader over the overlay),
    # read since before the server was observed, while this server is
    # asked its position: the check is on the path of every promote
    own = _ask(runner, APPLIED_QUESTION) or ""
    own = ",".join(part for part in own.strip().split("\t") + [
        fields.get("Gtid_IO_Pos", "")] if part)
    recorded = ahead.result()
    if own_record_passes and recorded is not None and \
            recorded is not dbposition.UNREADABLE:
        from keel.mesh.vipnode import VipError
        here = here or _here(root, spec)
        try:
            own_key = here.own_key()
        except (VipError, NodeError, OSError):
            own_key = None
        if own_key is not None and recorded.holder == own_key:
            dbposition.forget(root)
            return False

    def old_primary() -> str | None:
        host = fields.get("Master_Host") or state.pair.peer_address
        port = int(fields.get("Master_Port") or DEFAULT_PORTS["mariadb"])
        answer = _holder_gtid(root, host, port, state, runner)
        return answer.strip().partition("\t")[0] if answer else None
    why = dbposition.why_not(own, recorded, old_primary)
    if why is None:
        dbposition.forget(root)
        return False
    if dbposition.accepted(root):
        found.say(dbposition.ACCEPTED_SAID.format(why=why))
        dbposition.forget(root)
        return False
    found.fail(why)
    dbposition.refused(root, vip, why, found.say)
    return True


BEHIND_PROMOTE = (
    "this node lacks {count} transaction(s) that the holder logged: it"
    " applied up to {own}, and the holder logged {theirs}. It replicates"
    " from nobody, so it has not rejoined the holder; it would take the"
    " VIP without those writes and split the data (keel#287). Let it"
    " rejoin first (keel database follow, then `keel database status`),"
    " or take the loss with `keel database promote --accept-lost-writes`"
)


def promote_refusal(here, doc: dict, gone: bool,
                    runner=None) -> str | None:
    """Why `keel vip promote` may not take the VIP to this MariaDB node,
    or None (keel#287, the twin of dbpgfollow.promote_refusal): a
    read-only server that replicates from nobody, an old primary that
    has not rejoined the holder, and lacks what the holder logged. The
    holder is asked over the overlay as at the rejoin; with no answer,
    its record in etcd. A replica that streams is not refused: the
    holder's release and the drain give it the rest (keel#271 checks
    the record). `gone` is --old-primary-gone; --accept-lost-writes is
    dbposition's mark. A server that cannot be read is not refused"""
    root = here.root
    server = declared_server(doc)
    if str(server.get("engine") or "") != "mariadb" or gone or \
            dbposition.accepted(root):
        return None
    runner = runner or subprocess.run
    try:
        state = observe_database(root, doc)
    except (OSError, ValueError):
        return None
    if state is None or state.down or state.pair is None or \
            state.reading.read_only.value is not True or \
            state.status.lines():
        return None
    own = _ask(runner, APPLIED_QUESTION)
    if own is None:
        return None
    own = ",".join(part for part in own.strip().split("\t") if part)
    port = int(server.get("port") or DEFAULT_PORTS["mariadb"])
    answer = _holder_gtid(root, state.pair.peer_address, port, state,
                          runner) if state.pair.peer_address else None
    theirs = answer.strip().partition("\t")[0] if answer else None
    if not theirs:
        theirs = _recorded_other(here, state)
    if not theirs:
        return None
    try:
        missing = dbgtid.behind(theirs, own)
    except ValueError:
        return None
    if not missing:
        return None
    return BEHIND_PROMOTE.format(count=sum(missing.values()), own=own,
                                 theirs=theirs)


def _recorded_other(here, state: DatabaseState) -> str | None:
    """The position in the record of the other member, when the holder
    does not answer; None for no record, an unreadable one or this
    node's own"""
    try:
        if not dbposition.with_etcd(here):
            return None
        record = dbposition.read_record(here, state.pair.vip)
    except Exception:  # noqa: BLE001 - etcd's errors: no record to use
        return None
    if record is None or record is dbposition.UNREADABLE or \
            record.holder == state.pair.own_key:
        return None
    return record.position


def _replica_back(runner, sleep) -> bool:
    """Whether a replica is connected and the primary's commits wait for
    it (keel#242), waited for up to REPLICA_WAIT. The server is read only
    meanwhile, so a write gets an error, not an OK with no copy"""
    for turn in range(int(REPLICA_WAIT / REPLICA_POLL) + 1):
        if turn:
            sleep(REPLICA_POLL)
        out = _ask(runner, SEMI_SYNC_QUESTION) or ""
        values = dict(line.split("\t", 1) for line in out.splitlines()
                      if "\t" in line)
        clients = values.get("Rpl_semi_sync_master_clients", "0").strip()
        if values.get("Rpl_semi_sync_master_status", "").strip() == "ON" \
                and clients.isdigit() and int(clients) >= 1:
            return True
    return False


def _replica(root: str, doc: dict, server: dict, state: DatabaseState,
             confirmed: bool, found: Followed, runner) -> None:
    """The other node: read only, locked, following the holder"""
    pair = state.pair
    if not _read_only(root, state, found, runner):
        return
    host = dbpair.primary_host(pair, server)
    port = int(((server.get("replication") or {}).get("primary") or {})
               .get("port") or DEFAULT_PORTS["mariadb"])
    if host is None:
        found.fail("the holder's address is not known")
        return
    if replicates_from(state.status, host, port):
        error = sql_stopped(state.status)
        lost = position_lost(state.status) if error is None else None
        if lost is not None and not confirmed:
            found.fail(f"this node replicates from [{host}]:{port}, and its"
                       f" I/O thread stopped on error {POSITION_LOST}: the"
                       " holder's binary log does not hold this node's"
                       f" position ({lost}). Run keel spec apply"
                       " --system-only --destroy-local-database to rebuild"
                       " it from a fresh copy (keel#417)")
            return
        if error is None and lost is None:
            found.say(f"unchanged (a replica of [{host}]:{port})")
            _forget_divergence(root)
            _unfence(root, host, port, state, found, runner)
            return
        if error is not None and not confirmed and _reseed_after_rejoin(
                root, host, port, state, found, runner):
            return
        if not confirmed:
            found.fail(f"this node replicates from [{host}]:{port} and its"
                       f" SQL thread stopped ({error}); run keel spec apply"
                       " --system-only --destroy-local-database to rebuild"
                       " it from a fresh copy")
            return
    if not state.credential.known:
        found.fail(state.credential.problem)
        return
    if not state.tls_ready:
        found.fail("the database certificate is not in place yet"
                   " (database.server.tls)")
        return
    held = mariadb.user_schemas((state.schemas.text or "").splitlines())
    if not held and not state.status.lines():
        _seed(root, host, port, state, (), found, runner)
        return
    _rejoin(root, host, port, state, held, confirmed, found, runner, doc,
            lost=replicates_from(state.status, host, port)
            and position_lost(state.status) is not None)


def _first_pairing(doc: dict, own: str | None, binlog_state: str) -> bool:
    """Whether this replica, which holds schemas, is at its first pairing
    in a cloud mode and wrote nothing of its own that was logged

    The headless first boot of a cloud mode runs the application's hooks
    before the role is known, each with sql_log_bin=0 (40wordpress,
    45laravel, 40lnmp-check): the replica holds a WordPress, salts and
    users of its own, that the holder lacks and never sends. All hold:

    - the spec's installation.mode is a cloud mode (this is the replica
      row of follow, so the role is the replica);
    - it never replicated: SHOW REPLICA STATUS is empty (the caller) and
      gtid_slave_pos is empty;
    - no GTID of its own server id is in gtid_binlog_state or
      gtid_current_pos: nothing it wrote was logged.

    `own` is the answer to OWN_QUESTION. A node that logged writes of its
    own keeps the GTID path of 0049: rejoined when nothing is errant, else
    refused and alerted, never dropped by itself. 0013's "refuse unless
    empty or confirmed" is the question 0049 settled for the old primary:
    does the node hold writes the other lacks? This node holds only what
    its own first boot made, unlogged, and the dump of 0020 is kept first
    """
    mode = (doc.get("installation") or {}).get("mode")
    if mode not in CLOUD_MODES or own is None:
        return False
    fields = own.strip("\n").split("\t")
    if len(fields) != 3:
        return False
    server_id, current, slave = (one.strip() for one in fields)
    if slave or not server_id.isdigit():
        return False
    try:
        logged = set(dbgtid.parse(binlog_state)) | set(dbgtid.parse(current))
    except ValueError:
        return False
    return all(server != int(server_id) for _, server in logged)


def _unfence(root: str, host: str, port: int, state: DatabaseState,
             found: Followed, runner) -> None:
    """The VIP fence of this node's old loss cleared once it replicates
    from the holder and applied everything the holder logged (keel#192,
    the twin of keel#166 for PostgreSQL). The fence keeps an old primary
    from claiming by itself (0049); a rejoined or reseeded replica holds
    nothing the holder lacks. Caught up, per GTID domain: the newest
    sequence the holder logged is at or below what this node applied,
    in its binary log or its slave position (gtid_strict_mode keeps the
    sequences of a domain in order on both nodes)"""
    pair = state.pair
    if pair is None or not pair.fenced:
        return
    theirs = _holder_gtid(root, host, port, state, runner)
    mine = _ask(runner, APPLIED_QUESTION)
    if theirs is None or mine is None:
        return
    try:
        if dbgtid.behind(theirs.strip().partition("\t")[0], ",".join(
                part for part in mine.strip().split("\t") if part)):
            return
    except ValueError:
        return
    if vipstate.unfenced(root, pair.vip, pair.own_key):
        found.say(UNFENCED_SAID)


def _seed(root: str, host: str, port: int, state: DatabaseState,
          drop: tuple[str, ...], found: Followed, runner) -> None:
    # The copy must carry the primary's binary log history, or the old
    # primary comes back as diverged by the GTIDs of its first boot
    # (keel#202), and a server can take that history only while it writes
    # a binary log. The follow that the VIP's promotion starts on a new
    # replica runs before keel spec apply has written the pair's
    # configuration: the apply seeds it, after the restart that turns the
    # log on.
    logged = _ask(runner, LOG_BIN_QUESTION)
    if logged is not None and logged.strip() == "0":
        found.say(WAITS_FOR_BINARY_LOG)
        return
    pair = state.pair
    by_copy = bool(pair and found.spec and pair.holder_address == host)
    action = SeedReplica(host, port, state.credential.value, drop,
                         dbtls.options_lines(root), dbtls.master_options(root),
                         vip=pair.vip if by_copy else "")
    problem = dbseed.seed(root, action, runner,
                          here=_here(root, found.spec) if by_copy else None)
    if problem:
        found.fail(problem)
        return
    found.say(f"seeded from [{host}]:{port} and replicating from it over"
              " TLS")
    _forget_divergence(root)
    _forget_rejoin(root)


def _rejoin(root: str, host: str, port: int, state: DatabaseState,
            held: list[str], confirmed: bool, found: Followed,
            runner, doc: dict | None = None, lost: bool = False) -> None:
    """An old primary, or a replica of another node: by GTID. A replica
    at its first pairing (_first_pairing) is seeded instead, its held
    schemas dropped after the dump"""
    own = _ask(runner, GTID_QUESTION)
    if own is None:
        found.fail("this node's GTID state could not be read")
        return
    own_state, _, own_pos = own.strip().partition("\t")
    theirs = _holder_gtid(root, host, port, state, runner)
    if theirs is None:
        found.fail(f"the holder at [{host}]:{port} did not answer its GTID"
                   " state over TLS; nothing was changed")
        return
    their_state, _, their_pos = theirs.strip().partition("\t")
    try:
        errant = dbgtid.errant(own_state, their_state, their_pos)
    except ValueError as e:
        found.fail(f"a GTID state could not be read: {e}")
        return
    first = not errant and not state.status.lines() and _first_pairing(
        doc or {}, _ask(runner, OWN_QUESTION), own_state)
    kept = _kept_dump(root, own_state)
    if kept:
        found.say(f"a dump of what this node holds is kept at {kept}"
                  " (its GTID state did not move since)")
    else:
        kept = _dump(root, runner,
                     FIRST_BOOT_DUMP if first else REJOIN_DUMP_NAME)
        if kept.startswith("not kept"):
            found.fail(f"a dump of what this node holds was {kept}; nothing"
                       " was changed")
            return
        _write(root, REJOIN_DUMP, json.dumps(
            {"gtid": own_state, "path": kept}, sort_keys=True) + "\n", 0o600)
        found.say(f"a dump of what this node holds is kept at {kept}")
    if errant and not confirmed:
        why = _never_acknowledged(root, errant, runner)
        if why is None:
            _diverged(root, state, host, errant, found, kept)
            return
        if not _holder_writable(root, host, port, state, runner):
            found.fail(f"the holder at [{host}]:{port} is not writable"
                       " yet (its promotion did not happen, and it can"
                       " replicate from this node): the reseed waits for"
                       " it; nothing was changed (keel#415)")
            return
        found.say(f"{len(errant)} errant GTID(s) ({dbgtid.describe(errant)})"
                  f" were never acknowledged: {why}; this node is reseeded"
                  f" from the holder, the dump kept at {kept}")
        _journal(f"database.server.role: errant GTID(s)"
                 f" {dbgtid.describe(errant)} never acknowledged ({why});"
                 f" reseeded from [{host}]:{port}, the dump kept at {kept}")
        _seed(root, host, port, state, tuple(held), found, runner)
        if found.problem is None:
            alerting.alert(root, lambda line: found.say(line),
                           UNACKED_TITLE, UNACKED_TEXT.format(
                               host=os.uname().nodename, vip=state.pair.vip,
                               holder=host, errant=dbgtid.describe(errant),
                               why=why, dump=kept), CHECK)
        return
    if errant:
        found.say(f"confirmed with --destroy-local-database: {len(errant)}"
                  f" errant GTID(s) discarded ({dbgtid.describe(errant)})")
        _seed(root, host, port, state, tuple(held), found, runner)
        return
    if lost and confirmed:
        # keel#417: a rejoin by GTID asks again for the position that the
        # holder's binary log does not hold
        found.say(f"confirmed with --destroy-local-database: the holder's"
                  f" binary log does not hold this node's position, so it"
                  f" is copied again from [{host}]:{port}; the dump of what"
                  f" it held is kept at {kept}")
        _seed(root, host, port, state, tuple(held), found, runner)
        return
    if first:
        found.say(f"first pairing: this replica never replicated and logged"
                  f" no write of its own, so its first-boot schemas"
                  f" ({', '.join(held)}) are replaced by a copy of"
                  f" [{host}]:{port}; the dump of them is kept at {kept}")
        _journal(f"database.server.role: first pairing: the first-boot"
                 f" schemas {', '.join(held)} are replaced by a copy of"
                 f" [{host}]:{port}; the dump of them is kept at {kept}")
        _seed(root, host, port, state, tuple(held), found, runner)
        return
    statements = mariadb.replicate_from(
        host, port, state.credential.value, own_pos,
        dbtls.master_options(root))
    problem = _send(runner, statements.text)
    if problem:
        found.fail(f"{statements.summary} failed: {problem}")
        return
    found.say(f"rejoined: no errant GTID, replicating from [{host}]:{port}"
              f" over TLS from {own_pos or 'the start'}")
    _forget_divergence(root)
    _write(root, REJOINED, json.dumps(
        {"holder": host, "port": port, "dump": kept,
         "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},
        sort_keys=True) + "\n", 0o600)


def _rejoined(root: str) -> dict | None:
    try:
        with open(os.path.join(root, REJOINED)) as fob:
            found = json.load(fob)
    except (OSError, ValueError):
        return None
    return found if isinstance(found, dict) else None


def _forget_rejoin(root: str) -> None:
    try:
        os.remove(os.path.join(root, REJOINED))
    except FileNotFoundError:
        pass


def _reseed_after_rejoin(root: str, host: str, port: int,
                         state: DatabaseState, found: Followed,
                         runner) -> bool:
    """keel#387: this node was connected to `host` by a rejoin, and its
    SQL thread stopped on a row it holds or lacks (RESEED_ERRORS). Since
    the rejoin it only applied the holder's events (it is read only), so
    the dump kept before the rejoin and the holder hold everything: it
    is reseeded from the holder, its schemas dropped after the dump,
    with one alert. Whether it did. Any other error, a rejoin of another
    holder, or no rejoin at all waits for the operator as before: a
    replica is never rebuilt on a guess"""
    errno = (field_lines(state.status).get("Last_SQL_Errno") or "").strip()
    record = _rejoined(root)
    if errno not in RESEED_ERRORS or record is None or \
            str(record.get("holder") or "") != host or \
            str(record.get("port") or "") != str(port):
        return False
    dump = str(record.get("dump") or "")
    if not dump or not os.path.isfile(dump):
        dump = _dump(root, runner)
        if dump.startswith("not kept"):
            found.fail(f"a dump of what this node holds was {dump}; nothing"
                       " was changed")
            return True
    found.say(f"the SQL thread stopped on error {errno} right after the"
              f" rejoin of [{host}]:{port}: the binary log of this old"
              f" primary lost a tail that InnoDB kept (keel#387); it is"
              f" reseeded from the holder, the dump kept at {dump}")
    _journal(f"database.server.role: reseeded from [{host}]:{port} after"
             f" error {errno} right after the rejoin (keel#387); the dump"
             f" of what it held is kept at {dump}")
    held = mariadb.user_schemas((state.schemas.text or "").splitlines())
    _seed(root, host, port, state, tuple(held), found, runner)
    if found.problem is None:
        alerting.alert(root, lambda line: found.say(line), RESEEDED_TITLE,
                       RESEEDED_TEXT.format(
                           host=os.uname().nodename, holder=host,
                           vip=state.pair.vip if state.pair else "the VIP",
                           errno=errno, dump=dump), CHECK)
    return True


def _journal(line: str) -> None:
    """One line in the journal, whichever command runs follow: the output
    of keel spec apply goes to the console of the first boot, and the
    dump of the first pairing must be found later (keel 0.23.85)"""
    syslog.openlog("keel", 0, syslog.LOG_DAEMON)
    syslog.syslog(syslog.LOG_WARNING, line)


# how much older than the newest write of the binary log the last local
# sample may be, for the proof of _never_acknowledged: a turn of the
# position's publisher and its question (keel.system.dbposition), the
# window the gate of keel#271 already names as its limit
SAMPLE_WINDOW = dbposition.POLL + dbposition.SAMPLE_TIMEOUT


def _never_acknowledged(root: str, errant: list[str], runner) -> str | None:
    """Why the errant transactions of this old primary were never
    acknowledged to a client (D10 of the real test of keel#387), or None
    when that is not proven. All must hold:

    - they are this node's own writes (its server id);
    - its last local sample while it was writable
      (keel.system.dbposition.LOCAL_SAMPLE) says that a replica was
      connected and the semi-synchronous status was ON: a commit then
      returns OK only after the replica's ACK (AFTER_SYNC), so the
      replica, and the holder that it became, has every acknowledged
      write;
    - that sample is at most SAMPLE_WINDOW older than the newest write
      of the binary log, so it covers the time of the errant tail;
    - SAMPLE_WINDOW is shorter than the semi-synchronous timeout in
      force at the sample: a commit is acknowledged with no ACK (the
      fallback) only after that timeout passed, so no fallback fits in
      the window.

    The record in etcd that the promotion of the holder trusted
    (keel#271) is that same sample: this proof adds no limit to the one
    the gate names. Otherwise the node stays diverged and alerted"""
    own = _ask(runner, OWN_QUESTION)
    server_id = (own or "").split("\t")[0].strip()
    if not server_id.isdigit():
        return None
    try:
        servers = {server for _, server in dbgtid.parse(",".join(errant))}
    except ValueError:
        return None
    if servers != {int(server_id)}:
        return None
    sample = dbposition.last_sample(root)
    if sample is None or sample["alone"]:
        return None
    timeout = sample.get("timeout_ms")
    if not isinstance(timeout, int) or SAMPLE_WINDOW * 1000 >= timeout:
        return None
    newest = _newest_binlog_write(root)
    if newest is None or newest - sample["at"] > SAMPLE_WINDOW:
        return None
    return (f"the last sample, {max(0.0, newest - sample['at']):.1f} s"
            " before the newest write of the binary log, had a replica and"
            " semi-synchronous commits")


def _newest_binlog_write(root: str) -> float | None:
    directory = os.path.join(root, "var/lib/mysql")
    try:
        names = [one for one in os.listdir(directory)
                 if one.startswith(mariadb.BINLOG + ".")
                 and one.rpartition(".")[2].isdigit()]
        return max(os.path.getmtime(os.path.join(directory, one))
                   for one in names) if names else None
    except OSError:
        return None


def _diverged(root: str, state: DatabaseState, holder: str,
              errant: list[str], found: Followed,
              kept: str | None = None) -> None:
    first = not os.path.exists(os.path.join(root, DIVERGED))
    _write(root, DIVERGED, json.dumps({
        "errant": errant, "holder": holder,
        "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},
        sort_keys=True) + "\n", 0o600)
    described = dbgtid.describe(errant)
    found.fail(f"diverged: this node holds {len(errant)} transaction(s) the"
               f" holder at {holder} lacks ({described}). It stays read"
               " only and is not connected; keel spec apply --system-only"
               " --destroy-local-database reseeds it from the holder, the"
               " dump above kept")
    if first:
        alerting.alert(root, lambda line: found.say(line), DIVERGED_TITLE,
                       DIVERGED_TEXT.format(
                           host=os.uname().nodename, vip=state.pair.vip,
                           holder=holder, errant=described, backups=BACKUPS,
                           dump=kept or f"/{BACKUPS}"),
                       CHECK)


def _forget_divergence(root: str) -> None:
    try:
        os.remove(os.path.join(root, DIVERGED))
    except FileNotFoundError:
        pass


def diverged(root: str) -> dict | None:
    """What the last rejoin recorded of a divergence, or None"""
    try:
        with open(os.path.join(root, DIVERGED)) as fob:
            found = json.load(fob)
    except (OSError, ValueError):
        return None
    return found if isinstance(found, dict) else None


def described(record: dict) -> str:
    """What a recorded divergence holds, either engine's record: the
    errant GTIDs of MariaDB, or the two timelines of PostgreSQL (0054),
    which has no transaction ids to list"""
    errant = ", ".join(str(one) for one in record.get("errant") or [])
    if errant:
        return errant
    if record.get("holder_timeline") is not None:
        return (f"timeline {record.get('own_timeline') or 'unknown'}"
                f" against the holder's {record.get('holder_timeline')}")
    return "unknown"


def _holder_gtid(root: str, host: str, port: int, state: DatabaseState,
                 runner) -> str | None:
    """The holder's binlog state and slave position, as `repl` over TLS"""
    try:
        with dbseed.spool(root) as directory:
            options = dbseed.write_options(
                directory, host, port, state.credential.value,
                dbtls.options_lines(root))
            return _ask(runner, (
                "mariadb", f"--defaults-extra-file={options}",
                dbseed.CONNECT_TIMEOUT, "--batch", "--skip-column-names",
                "--execute", HOLDER_GTID_SQL))
    except OSError:
        return None


def _holder_writable(root: str, host: str, port: int,
                     state: DatabaseState, runner) -> bool:
    """keel#415: True only when the holder said read_only is off, as
    `repl` over TLS"""
    try:
        with dbseed.spool(root) as directory:
            options = dbseed.write_options(
                directory, host, port, state.credential.value,
                dbtls.options_lines(root))
            answer = _ask(runner, (
                "mariadb", f"--defaults-extra-file={options}",
                dbseed.CONNECT_TIMEOUT, "--batch", "--skip-column-names",
                "--execute", HOLDER_WRITABLE_SQL))
    except OSError:
        return False
    return (answer or "").strip() == "0"


def _kept_dump(root: str, gtid_state: str) -> str | None:
    """The rejoin's last dump, when this node's GTID state is the one it
    holds and the file is still there"""
    try:
        with open(os.path.join(root, REJOIN_DUMP)) as fob:
            recorded = json.load(fob)
    except (OSError, ValueError):
        return None
    if not isinstance(recorded, dict) or recorded.get("gtid") != gtid_state:
        return None
    path = recorded.get("path")
    return path if isinstance(path, str) and os.path.isfile(path) else None


def _dump(root: str, runner, name: str = REJOIN_DUMP_NAME) -> str:
    """A dump of everything this node holds, compressed, under BACKUPS
    (mode 0600, the directory 0700); where it is, or `not kept (why)`.
    The kernel stops it at the room on the disk (keel.system.dbdump)"""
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
            done = runner(["mariadb-dump", "--all-databases",
                           "--single-transaction", "--gtid", "--routines",
                           "--events", "--triggers"], stdout=fob,
                          stderr=subprocess.PIPE, check=False,
                          preexec_fn=limit)
        if done.returncode != 0:
            os.remove(plain)
            return "not kept (mariadb-dump exited" \
                f" {done.returncode}: {(done.stderr or b'').decode()[-200:]})"
        packed = runner(["zstd", "-q", "--rm", plain], capture_output=True,
                        check=False)
        if packed.returncode != 0:
            return plain
    except OSError as e:
        return f"not kept ({e.strerror or e})"
    return plain + ".zst"


def write_public(root: str, relative: str, text: str) -> None:
    """A file every user may read, as the role file is (the Webmin
    banner reads it); keel.system.filefollow writes the role file too"""
    _write(root, relative, text, DROPIN_MODE)


def _write(root: str, relative: str, text: str, mode: int) -> None:
    target = os.path.join(root, relative)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as fob:
        fob.write(text)
    os.chmod(target, mode)


def _ask(runner, argv) -> str | None:
    try:
        out = runner(list(argv), capture_output=True, text=True, check=False)
    except OSError:
        return None
    return out.stdout if out.returncode == 0 else None


def _send(runner, text: str) -> str:
    try:
        out = runner(list(mariadb.CLIENT), input=text, capture_output=True,
                     text=True, check=False)
    except OSError as e:
        return f"cannot run {mariadb.CLIENT[0]}: {e.strerror}"
    if out.returncode != 0:
        return (out.stderr or "").strip() or f"exited {out.returncode}"
    return ""


def status_fields(status: File) -> dict[str, str]:
    return field_lines(status)
