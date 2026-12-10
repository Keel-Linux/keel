# Copyright (c) 2026 KeelLinux maintainers
"""keel database watch: what a pair reports between applies (0031, 0049)

Run by keel-database-watch.timer every 30 s on a node that declares
appliance.vip:

- **the fallback to asynchronous replication**, on the primary, in
  either form (`commits`): `Rpl_semi_sync_master_status` OFF, a replica
  that stayed connected and did not acknowledge within the timeout; or
  status ON with `Rpl_semi_sync_master_clients` 0, no replica connected,
  so each commit is acknowledged at once with no copy (keel#270: a cut
  takes this path, since the dump thread ends before the timeout). A
  failover now loses what the replica has not received. Alerted once
  through the monitor's channels (keel.monitor.alerting), and once more
  when commits wait again; the state between runs is
  /var/lib/keel/database/semi-sync, so a lasting fallback is one alert,
  not one every 30 s. An alert that no channel took is tried again at
  the next run. keel diff reports the same as drift (docs/diff.md);
- **the synchronous commit's wait, and the primary that commits
  alone**, on a PostgreSQL primary (0054). After keel database promote
  --old-primary-gone the primary commits alone; the watch alerts at
  each run while it does, and writes the pair's synchronous line back
  once a standby streams again. Otherwise:
  when no standby streams from the primary, or a commit waited for it
  longer than SYNC_WAIT_ALERT_S, commits wait. Alerted once. When the
  wait lasted SYNC_FALLBACK_S, the primary falls back to asynchronous
  commits (0054, amended 2026-11-06, as MariaDB does under 0031): the
  pair drop-in's synchronous_standby_names is emptied and reloaded, the
  waiting commits finish, and the fallback is alerted once. When a
  standby streams again, the pair's line is written back and that is
  alerted once. The state between runs is the same file, its keys
  `sync_commit` and `since`;
- **the database certificate**, renewed with a third of its life left
  (keel.system.dbtls), through the members' channel; a renewal that
  cannot be had is alerted;
- **the web certificate** of the pair (decision 0045, section 12): the
  replica takes a copy of the primary's on the members' channel, and the
  renewal job runs on the primary only (keel.system.paircert);
- **the token of the check address** (decision 0045, section 10 A): the
  primary makes it, the replica copies it (keel.system.pairtoken);
- **the stop of a claim by the holder's statement** (keel#368): the alert
  of keel.system.dbstopped, once for the epoch and lease of the mark, when
  the follow did not send it;
- **the role**, followed again when the server does not match the VIP's:
  a node whose VIP says replica and that replicates from nobody, with no
  divergence recorded (an old primary that came back while the holder
  could not be asked), or whose role file disagrees. keel database
  follow runs on each VIP move and at boot; this is what picks up a run
  that could not finish then.

The divergence of an old primary is alerted by keel database follow
when it finds it (keel.system.dbfollow); watch repeats nothing.
"""

import json
import os
import subprocess
import sys
from collections.abc import Callable
from datetime import datetime, timezone

from keel import exits
from keel.inspect import constants as paths
from keel.inspect.collect import database_servers
from keel.inspect.tree import Tree
from keel.mesh import etcd, vipnet
from keel.mesh.etcdstate import StateError
from keel.mesh.node import Node, NodeError
from keel.monitor import alerting
from keel.network import live, wireguard
from keel.system import dbpair, dbtls
from keel.system import dbmariadb as mariadb
from keel.system import dbpostgres

STATE = "var/lib/keel/database/semi-sync"
CHECK = "database-semi-sync"
FELL_BACK = "semi-synchronous replication fell back to asynchronous"
BACK = "semi-synchronous replication is back"
# what `commits` says, and what the state file records
WAITS, OFF, NO_REPLICA = "on", "off", "no replica"
FELL_BACK_TEXT = (
    "{host}, the primary of {vip}: the replica did not acknowledge a commit"
    " within {timeout} s, so the primary commits without it"
    " (Rpl_semi_sync_master_status OFF). Writes go on; a failover now"
    " loses the commits the replica has not received. It turns"
    " semi-synchronous again by itself once the replica is back and caught"
    " up. keel database status on both nodes says what the replica does."
)
NO_REPLICA_TEXT = (
    "{host}, the primary of {vip}: no replica is connected, so each commit"
    " is acknowledged at once with no copy on the replica"
    " ({unacknowledged} such commits so far). The status variable"
    " Rpl_semi_sync_master_status stays ON; the sign is"
    " Rpl_semi_sync_master_clients 0. A failover now loses these commits."
    " Commits wait again by themselves once the replica is back and caught"
    " up. keel database status on both nodes says what the replica does."
)
BACK_TEXT = ("{host}, the primary of {vip}: the replica acknowledges again;"
             " commits wait for it (Rpl_semi_sync_master_status ON).")
TLS_TITLE = "the database certificate could not be renewed"
SYNC_CHECK = "database-sync-commit"
# a commit waits one round trip for the standby (0.3 s at the design
# case's 250 ms); a wait this long is the standby away, not the link:
# the twin of MariaDB's 10 s semi-synchronous timeout
SYNC_WAIT_ALERT_S = 10
# how long the primary's commits wait for an absent standby before it
# falls back to asynchronous commits (0054, amended 2026-11-06): the
# MariaDB pair's semi-synchronous timeout (dbmariadb.SEMI_SYNC_TIMEOUT_MS)
SYNC_FALLBACK_S = 30
# a wait of held MariaDB commits (keel#413) that began before a gap this
# long between two runs of the watch (30 s apart) is not counted
HOLD_GAP_S = 75
# one constant text, nothing spliced in: the standby's name is
# dbpostgres.SLOT and the wait SYNC_WAIT_ALERT_S (a unit test keeps
# them in step)
SYNC_SQL = (
    "SELECT (SELECT count(*) FROM pg_stat_replication"
    " WHERE application_name = 'keel'"
    " AND sync_state IN ('sync', 'quorum')),"
    " (SELECT count(*) FROM pg_stat_activity WHERE wait_event = 'SyncRep'"
    " AND now() - query_start > interval '10 seconds'),"
    " (SELECT count(*) FROM pg_settings WHERE name ="
    " 'synchronous_standby_names' AND setting = ''),"
    " (SELECT count(*) FROM pg_stat_replication"
    " WHERE application_name = 'keel' AND state = 'streaming')"
)
SYNC_WAITS = "the primary's commits wait for the standby"
SYNC_BACK = "the standby acknowledges the primary's commits again"
SYNC_ALONE = "the primary commits alone, with no standby"
SYNC_FELL_BACK = "the primary's commits fell back to asynchronous"
SYNC_FELL_BACK_TEXT = (
    "{host}, the primary of {vip}: no standby acknowledged its commits for"
    " {timeout} s, so it commits asynchronously (decision 0054, amended"
    " 2026-11-06). Writes go on, and etcd holds the statement that it"
    " commits alone, so the other member does not take the VIP by itself"
    " until the standby has every commit (keel#366). keel makes each"
    " commit wait for the standby again by itself once the standby"
    " streams again. keel"
    " database status on both nodes says what the standby does."
)
SYNC_ALONE_TEXT = (
    "{host}, the primary of {vip}: it commits alone. keel database promote"
    " --old-primary-gone, the expired lease of the old primary or the"
    " take-back of its own claim (keel#360) made it so, and this primary"
    " takes commits with no standby (decision 0054's one exception to its"
    " no-fallback rule): a commit is on this node only until a standby"
    " streams again. Reseed the other node with `keel spec apply"
    " --system-only --destroy-local-database` there; keel then makes each"
    " commit wait for it again. This alert repeats at each watch while"
    " the primary commits alone."
)
SYNC_WAITS_TEXT = (
    "{host}, the primary of {vip}: {why}. A commit finishes only once the"
    " standby received and flushed it, so writes wait. After {timeout} s"
    " the primary falls back to asynchronous commits (decision 0054,"
    " amended 2026-11-06). Heal the standby's link, or reseed the other"
    " node with `keel spec apply --system-only --destroy-local-database`"
    " there. keel database status on both nodes says what the standby"
    " does."
)
SYNC_BACK_TEXT = ("{host}, the primary of {vip}: the standby acknowledges"
                  " again; commits finish.")


def watch(root: str, spec: str, out: Callable[[str], None],
          err: Callable[[str], None]) -> int:
    try:
        doc = Node(root, spec).document()
    except (NodeError, ValueError) as e:
        err(f"database watch: {e}")
        return exits.APPLY_FAILED
    from keel.system import dbpatroni
    if dbpatroni.patroni_spec(doc) is not None:
        return _patroni(root, doc, out, err)
    pair = dbpair.observe_pair(root, doc)
    if pair is None:
        out("database watch: this node declares no appliance.vip; nothing"
            " to watch")
        return exits.OK
    code = exits.OK
    if root == "/":
        revive_follow_path(out)
    from keel.system import dbstopped, filefollow, filesync
    from keel.system.dbstate import declared_server
    # the alert of keel#368, again for a mark that came while the follow
    # ran, or one that no channel took
    dbstopped.alert(root, doc, err)
    if declared_server(doc):
        reading = semi_sync(root, pair, out, err, doc=doc)
        if not certificate(root, doc, spec, pair, out, err):
            code = exits.APPLY_FAILED
        mismatch = reading is not None and needs_follow(root, pair, reading,
                                                        doc)
        if reading is not None and reading.semi_sync.known:
            durability(pair, reading, out)
    else:
        # a pair of files only (decision 0076): no server, no certificate
        # of a server; the folders' role against the VIP's
        mismatch = filefollow.mismatch(root, doc, pair)
    if mismatch or filesync.flip_pending(root, doc):
        from keel.system import dbfollow
        out("database watch: the server does not match the VIP's role;"
            " keel database follow" if mismatch else
            "database watch: the file replication flip is not done;"
            " keel database follow")
        found = dbfollow.Followed(lambda line: out(f"  {line}"))
        dbfollow.follow(root, spec, False, found)
        if found.problem:
            code = exits.APPLY_FAILED
    from keel.system import paircert
    # the certificate of the pair on the replica, the renewal job on the
    # primary only (decision 0045, section 12)
    if not paircert.follow(root, doc, spec, pair, out, err):
        code = exits.APPLY_FAILED
    from keel.system import pairtoken
    # the token of the check address on both nodes (decision 0045,
    # section 10 A)
    if not pairtoken.follow(root, spec, pair, out):
        code = exits.APPLY_FAILED
    from keel.system import checktarget
    # this member's check target for the observers (decision 0045,
    # section 11; keel#372)
    checktarget.publish(root, spec, doc, pair, out)
    from keel.system import filesync_watch
    # one alert per change of the set of counts, and one when every
    # folder is clean again (0050's amendment, point 8)
    filesync_watch.watch_counts(
        root, doc, out, lambda title, text, check, level: alerting.alert(
            root, err, title, text, check, level))
    from keel.system import dbdump
    # a failed dump or one too old, on the replica
    dbdump.watch(root, doc, pair, err)
    return code


DURABILITY_QUESTION = mariadb.QUIET_CLIENT + (
    "--execute", "SELECT @@sync_binlog, @@innodb_flush_log_at_trx_commit")


def durability(pair: dbpair.PairState, reading, out,
               runner=subprocess.run) -> None:
    """keel#387: a writable holder syncs its binary log and InnoDB at each
    commit, a read-only replica its InnoDB only (keel.system.dbmariadb.
    REPLICA_DURABLE); set when the server differs, so a pair that an older
    keel left at sync_binlog 0 gets it at the first run after the
    upgrade. A read-only holder (in doubt, or at its promotion) is left
    to keel database follow, which sets 1 before it takes writes"""
    read_only = reading.read_only.value
    if pair.role == dbpair.PRIMARY and read_only is False:
        wanted, statements = ("1", "1"), mariadb.HOLDER_DURABLE
    elif pair.role == dbpair.REPLICA and read_only is True:
        wanted, statements = ("0", "1"), mariadb.REPLICA_DURABLE
    else:
        return
    try:
        done = runner(list(DURABILITY_QUESTION), capture_output=True,
                      text=True, check=False)
    except OSError:
        return
    now = tuple((done.stdout or "").split())
    if done.returncode != 0 or len(now) != 2 or now == wanted:
        return
    try:
        sent = runner(list(mariadb.CLIENT), input=statements,
                      capture_output=True, text=True, check=False)
    except OSError as e:
        out(f"database watch: sync_binlog {wanted[0]} not set: {e}")
        return
    if sent.returncode != 0:
        out(f"database watch: sync_binlog {wanted[0]} not set:"
            f" {(sent.stderr or '').strip()}")
        return
    out(f"database watch: sync_binlog {now[0]} and"
        f" innodb_flush_log_at_trx_commit {now[1]} set to {wanted[0]} and"
        f" {wanted[1]} for the {pair.role} (keel#387)")


FOLLOW_SERVICE = "keel-database-follow.service"
FOLLOW_PATH = "keel-database-follow.path"
REVIVED_SAID = (
    "database watch: keel-database-follow.path had stopped (the follow"
    " failed {limit} times in 15 minutes, the start limit of its service);"
    " it is started again, so a move of the VIP runs the follow, and the"
    " follow runs once now if it is needed (keel#447)"
)


def revive_follow_path(out: Callable[[str], None],
                       runner=subprocess.run) -> bool:
    """The path unit that runs the follow when the VIP moves, started
    again when systemd stopped it (keel#447)

    A follow that refuses (the holder not promoted yet, a reseed that
    waits) fails, and its service starts again after 30 s, at most 10
    times in 15 minutes. At the limit systemd fails the service and the
    path unit with it, and no later move of the VIP runs the follow. In
    the real test a PostgreSQL holder took its VIP back (keel#360) 27
    minutes after that and stayed a standby: the watch does not follow
    a holder whose server is a standby, so no server took writes.
    Whether the follow is needed stays the service's own question
    (ExecCondition, keel database follow --needed). True when started
    again"""
    try:
        failed = runner(["systemctl", "is-failed", "--quiet", FOLLOW_PATH],
                        capture_output=True, text=True, check=False)
        if failed.returncode != 0:
            return False
        runner(["systemctl", "reset-failed", FOLLOW_SERVICE, FOLLOW_PATH],
               capture_output=True, text=True, check=False)
        started = runner(["systemctl", "start", FOLLOW_PATH],
                         capture_output=True, text=True, check=False)
    except OSError:
        return False
    if started.returncode != 0:
        out(f"database watch: {FOLLOW_PATH} had stopped and did not start"
            f" again: {(started.stderr or '').strip()}")
        return False
    # a move of the VIP while the path was stopped ran no follow: the
    # service runs once now, and its ExecCondition says if it is needed
    runner(["systemctl", "start", "--no-block", FOLLOW_SERVICE],
           capture_output=True, text=True, check=False)
    out(REVIVED_SAID.format(limit=10))
    return True


def needs_follow(root: str, pair: dbpair.PairState, reading,
                 doc: dict, output=live.output) -> bool:
    """Whether the server disagrees with the VIP's role. A paired server
    takes writes only while this node holds the VIP and carries it on
    wg0 (keel#104): writable with no claim, or with the VIP gone from
    wg0 (its valid_lft ran out), it is followed again"""
    role = pair.role
    if role is None:
        return pair.peer_key is not None and \
            reading.read_only.value is False
    try:
        with open(os.path.join(root, dbpair.ROLE_FILE)) as fob:
            recorded = fob.read()
    except OSError:
        recorded = ""
    if f"role={role}\n" not in recorded:
        return True
    if role == dbpair.REPLICA:
        from keel.system import dbfollow
        replicating = reading.role.value == "replica"
        if replicating and pair.fenced and reading.primary.value:
            # a fenced standby that streams or replicates: follow clears
            # the fence once it caught up with the holder (keel#166 for
            # PostgreSQL, keel#192 for MariaDB)
            return True
        return not replicating and dbfollow.diverged(root) is None
    from keel.mesh import vip as vipstate
    engine = ((doc.get("database") or {}).get("server") or {}).get("engine")
    if engine == "mariadb" and vipstate.unconfirmed(root, pair.vip):
        # the holder's doubt (keel#195): follow fences a writable server,
        # and a fenced one stays as it is until a renewal is confirmed
        return reading.read_only.value is not True
    if engine == "postgresql" and reading.role.known and \
            reading.role.value != "replica":
        from keel.system import dbpgalone
        if dbpgalone.in_doubt(root, pair.vip):
            # a holder that commits alone, in doubt: follow stops it, if
            # the path unit's run missed the mark (keel#366)
            return True
    if reading.read_only.value is True:
        return True
    if not reading.role.known:
        # a server that does not answer on the holder: follow starts it
        # once the VIP is on wg0, and says why not otherwise (keel#168:
        # stopped while the VIP was off wg0, it stayed stopped after)
        return True
    overlay = ((doc.get("network") or {}).get("overlay") or {}).get(
        "wireguard") or {}
    return vipnet.carried(wireguard.interface(overlay), pair.vip,
                          output) is False


def semi_sync(root: str, pair: dbpair.PairState, out, err,
              runner=subprocess.run, doc: dict | None = None):
    """The fallback alerted on its change, on the primary; the server's
    reading, or None

    PostgreSQL has no semi-synchronous fallback (its pair's synchronous
    commit waits, docs/replication-postgresql.md), so its reading is
    returned without the semi-sync asks and watch follows a mismatched
    server the same way it does for mariadb (found by the pair's
    network-namespace test of this release: a mariadb-only read called a
    healthy postgresql node "no server" and needs_follow never ran)"""
    tree = Tree(root)
    readings = {one.engine.name: one.reading()
                for one in database_servers(tree)}
    reading = readings.get("mariadb") or readings.get("postgresql")
    if reading is None:
        out("database watch: no database server; nothing to watch")
        return None
    if reading.semi_sync.known:
        return _semi_sync_mariadb(root, pair, reading, out, err, runner,
                                  doc)
    if "mariadb" in readings:
        out("database watch: semi-synchronous status not readable"
            f" ({reading.semi_sync.problem})")
        return reading
    return _sync_postgresql(root, pair, reading, out, err, runner)


def _sync_postgresql(root: str, pair: dbpair.PairState, reading, out, err,
                     runner):
    """The synchronous commit's wait, alerted on its change, on the
    primary: no standby streams, or a commit waited SYNC_WAIT_ALERT_S"""
    if pair.role != dbpair.PRIMARY or reading.role.value == "replica":
        return reading
    try:
        done = runner(list(dbpostgres.CLIENT + ("--command", SYNC_SQL)),
                      capture_output=True, text=True, check=False)
    except OSError as e:
        out(f"database watch: the synchronous commit is not readable ({e})")
        return reading
    columns = (done.stdout or "").strip().split("\t")
    if done.returncode != 0 or len(columns) != 4 or \
            not all(one.isdigit() for one in columns):
        out("database watch: the synchronous commit is not readable"
            f" ({(done.stderr or '').strip()[-200:] or 'no answer'})")
        return reading
    standbys, waiting, alone, streaming = (int(one) for one in columns)
    host = os.uname().nodename
    before = _read_state(root)
    if alone and streaming:
        from keel.system import dbpgfollow
        problem, _ = dbpgfollow.synchronous_again(root, runner)
        out("database watch: a standby streams again; "
            + (f"the pair's synchronous line could not come back ({problem})"
               if problem else dbpgfollow.SYNCHRONOUS_SAID))
        alone = 1 if problem else 0
        standbys = 0 if problem else 1
    from keel.system import dbpgalone
    said = dbpgalone.settle(root, pair.vip, bool(alone), runner)
    if said:
        out(f"database watch: {said}")
    if alone:
        from keel.system import dbpgfollow
        if dbpgfollow.fell_back(root):
            return _fell_back(root, pair, reading, before, out, err)
        out("database watch: role primary, synchronous commit alone"
            f" (was {before.get('sync_commit') or 'unknown'})")
        alerting.alert(root, err, SYNC_ALONE, SYNC_ALONE_TEXT.format(
            host=host, vip=pair.vip), SYNC_CHECK)
        _write_state(root, {"sync_commit": "alone", "role": pair.role,
                            "at": datetime.now(timezone.utc).strftime(
                                "%Y-%m-%dT%H:%M:%SZ")})
        return reading
    if not standbys:
        why = "no standby streams from it"
    elif waiting:
        why = (f"{waiting} commit(s) waited more than {SYNC_WAIT_ALERT_S} s"
               " for the standby")
    else:
        why = ""
    now = "waiting" if why else "flowing"
    since = before.get("since") if before.get("sync_commit") == "waiting" \
        else None
    since = since or _stamp(_now())
    if now == "waiting" and _waited(since) >= SYNC_FALLBACK_S:
        from keel.system import dbpgalone, dbpgfollow
        problem = dbpgalone.state(root, pair.vip)
        if problem:
            # a holder cut off from the majority cannot write it, and
            # never falls back (keel#366)
            out(f"database watch: no fallback to asynchronous commits:"
                f" the statement that this primary commits alone could"
                f" not be written to etcd ({problem}), so the commits wait")
        else:
            problem = dbpgfollow.fall_back(root, runner)
            if not problem:
                return _fell_back(root, pair, reading, before, out, err)
            out(f"database watch: the fallback to asynchronous commits"
                f" could not be written: {problem}")
    out(f"database watch: role primary, synchronous commit {now}"
        f" (was {before.get('sync_commit') or 'unknown'})"
        + (f": {why}" if why else ""))
    if now != before.get("sync_commit"):
        if now == "waiting":
            alerting.alert(root, err, SYNC_WAITS, SYNC_WAITS_TEXT.format(
                host=host, vip=pair.vip, why=why, timeout=SYNC_FALLBACK_S),
                SYNC_CHECK)
        elif before.get("sync_commit") in ("waiting", "alone", "fallback"):
            alerting.alert(root, err, SYNC_BACK, SYNC_BACK_TEXT.format(
                host=host, vip=pair.vip), SYNC_CHECK, "recovery")
    _write_state(root, {"sync_commit": now, "role": pair.role,
                        "at": _stamp(_now()), "since": since})
    return reading


def _fell_back(root: str, pair, reading, before: dict, out, err):
    """The primary commits asynchronously: said at each run, alerted
    once, when it begins"""
    out("database watch: role primary, synchronous commit fell back:"
        " commits are asynchronous until a standby streams again"
        f" (was {before.get('sync_commit') or 'unknown'})")
    if before.get("sync_commit") != "fallback":
        alerting.alert(root, err, SYNC_FELL_BACK, SYNC_FELL_BACK_TEXT.format(
            host=os.uname().nodename, vip=pair.vip,
            timeout=SYNC_FALLBACK_S), SYNC_CHECK)
    _write_state(root, {"sync_commit": "fallback", "role": pair.role,
                        "at": _stamp(_now())})
    return reading


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stamp(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def _waited(since: str) -> float:
    """Seconds since `since`, a _stamp; 0 when it cannot be read"""
    try:
        began = datetime.strptime(since, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return 0.0
    return (_now() - began).total_seconds()


def commits(values: dict, role: str | None, read_only: bool,
            held: bool = False) -> str:
    """What a commit does here, from the semi-synchronous status: WAITS,
    OFF, or NO_REPLICA, where the status variable stays ON (keel#270).
    Only a writable holder acknowledges a commit: a replica has no client
    by design, and a read-only holder gives an error, not an OK. A held
    holder (keel#413) acknowledges no commit with no ACK: its commits
    wait"""
    if held:
        return WAITS
    if str(values.get("master", "")).lower() != "on":
        return OFF
    if role == dbpair.PRIMARY and not read_only and \
            str(values.get("clients", "")).strip() == "0":
        return NO_REPLICA
    return WAITS


def _semi_sync_mariadb(root: str, pair: dbpair.PairState, reading,
                       out, err, runner=subprocess.run,
                       doc: dict | None = None):
    """The fallback to asynchronous replication, on the primary"""
    values = reading.semi_sync.value
    role = pair.role
    state = _read_state(root)
    held, since = False, None
    if role == dbpair.PRIMARY and reading.read_only.value is False:
        held, since = _hold(root, pair, state, out, runner, doc)
    now = commits(values, role, reading.read_only.value is True, held)
    before = state.get("semi_sync")
    out(f"database watch: role {role or 'unclaimed'}, semi-synchronous"
        f" {now} (was {before or 'unknown'})")
    told = True
    # the fallback is alerted at its first sight too; "back" only after a
    # fallback that was seen, never at the pair's first watch. The two
    # forms are one fallback: a replica that comes back behind goes from
    # one to the other
    fell = now != WAITS
    fallen = before in (OFF, NO_REPLICA)
    if role == dbpair.PRIMARY and fell and not fallen:
        told = alerting.alert(root, err, FELL_BACK, _fallback_text(
            now, values, pair.vip), CHECK)
    elif role == dbpair.PRIMARY and fallen and not fell:
        alerting.alert(root, err, BACK, BACK_TEXT.format(
            host=os.uname().nodename, vip=pair.vip), CHECK, "recovery")
    # not recorded when no channel took it, so the next run tries again;
    # the start of the held commits' wait is kept either way
    record = {"semi_sync": now if told else before, "role": role,
              "at": _stamp(_now())}
    if since:
        record["since"] = since
    if told or since != state.get("since"):
        _write_state(root, record)
    return reading


def _hold(root: str, pair: dbpair.PairState, state: dict, out, runner,
          doc: dict | None, first=None) -> tuple[bool, str | None]:
    """keel#413 on a writable holder: the hold engaged once the replica
    is caught up, and the fallback to asynchronous commits after
    dbsemisync.FALLBACK_S of held commits that wait, only while this node
    carries the VIP with no doubt. Whether the commits are held now, and
    since when they wait"""
    from keel.system import dbsemisync
    # one read when nothing changes: `first` is the caller's, if any
    first = first or dbsemisync.read(runner)
    said = dbsemisync.hold(runner, first)
    if said:
        out(f"database watch: {said}")
    found = dbsemisync.read(runner) if said else first
    if found is None or not found.held:
        return False, None
    if not found.waits():
        return True, None
    if found.clients >= 1:
        # keel#409: with a replica connected, only the server's oldest
        # waiting commit says how long a wait lasted. Under a steady load
        # some commit waits one round trip at almost every run, and a
        # start kept from run to run grew to 34 s on a healthy pair
        since = None
        waited = found.oldest_s
    else:
        since = state.get("since")
        # a start from before a gap in the runs (a frozen or stopped
        # node) is not this wait's: it starts again now
        if not since or _waited(str(state.get("at") or "")) > HOLD_GAP_S:
            since = _stamp(_now())
        # the server's oldest held commit can be older than this run's
        # first sight of the wait
        waited = max(_waited(since), found.oldest_s)
    if waited < dbsemisync.FALLBACK_S:
        # keel#409: with a replica connected, a wait shorter than half
        # the fallback's is a round trip or a few retransmissions, and it
        # is said only from there; each 5 s said "0 s" on a real pair
        if found.clients >= 1 and waited < dbsemisync.FALLBACK_S / 2:
            return True, since
        out(f"database watch: the commits wait for the replica"
            f" ({int(waited)} s of {dbsemisync.FALLBACK_S} s before the"
            " fallback to asynchronous commits)")
        return True, since
    why = _no_fallback(root, pair, doc)
    if why:
        out(f"database watch: no fallback to asynchronous commits: {why};"
            " the commits wait (keel#413)")
        return True, since
    problem = _fall_back(root, pair, doc, runner)
    if problem:
        out(f"database watch: the fallback to asynchronous commits failed:"
            f" {problem}")
        return True, since
    out(f"database watch: no replica acknowledged for {int(waited)} s:"
        " the commits fall back to asynchronous (keel#413)")
    return False, None


def fallback_loop(root: str, spec: str, every: float,
                  out: Callable[[str], None], err: Callable[[str], None],
                  sleep=None) -> int:
    """keel database fallback --every SECONDS: one process that stays, so
    a run does not pay Python's start (1.2 s of CPU each 5 s on a real
    node). A failure of one run is said, and the next run comes"""
    import time
    sleep = sleep or time.sleep
    while True:
        try:
            fallback(root, spec, out, err)
        except Exception as e:  # one run's failure; the loop goes on
            err(f"database fallback: {e!r}")
        sleep(every)


def _fall_back(root: str, pair: dbpair.PairState, doc: dict | None,
               runner) -> str:
    """The fallback's statements, under the lock of the replication: a
    follow that fences this node in doubt holds it, and a wake of the
    held commits then would acknowledge them alone. The doubt and the VIP
    are read again under the lock. Why it was not done, or ''"""
    import fcntl
    from keel.system import dbreadonly
    if dbreadonly.holds_replication_lock(root):
        why = _no_fallback(root, pair, doc)
        return why or _fallback_statements(runner)
    path = os.path.join(root, dbreadonly.REPLICATION_LOCK)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return "keel database follow runs; the next run tries again"
        why = _no_fallback(root, pair, doc)
        return why or _fallback_statements(runner)
    finally:
        os.close(fd)


def _fallback_statements(runner) -> str:
    """The drop-in's values, the master side off and on (it wakes the
    commits that wait), then the replicas connect again, so the ACK
    receiver reads them (keel#409)"""
    from keel.system import dbsemisync
    return dbsemisync.send(mariadb.SEMI_SYNC_FALLBACK, runner) or \
        dbsemisync.reconnect_replicas(runner)


def fallback(root: str, spec: str, out: Callable[[str], None],
             err: Callable[[str], None], runner=subprocess.run) -> int:
    """keel database fallback, what keel-database-fallback.service runs
    every dbsemisync.FALLBACK_POLL_S (keel#409): on a writable MariaDB
    holder only, the hold engaged and its fallback, as keel database
    watch does them, so a cut replica stops the writes for about
    FALLBACK_S, not up to one more watch interval. The alert of the
    fallback stays the watch's"""
    try:
        with open(os.path.join(root, dbpair.ROLE_FILE)) as fob:
            recorded = fob.read()
    except OSError:
        recorded = ""
    # each FALLBACK_POLL_S on every node of a pair: a replica or a
    # witness stops here, before the spec is read
    if f"role={dbpair.PRIMARY}\n" not in recorded:
        return exits.OK
    try:
        doc = Node(root, spec).document()
    except (NodeError, ValueError) as e:
        err(f"database fallback: {e}")
        return exits.APPLY_FAILED
    from keel.system import dbpatroni
    from keel.system.dbstate import declared_server
    server = declared_server(doc)
    if dbpatroni.patroni_spec(doc) is not None or not server or \
            str(server.get("engine") or "mariadb") != "mariadb":
        return exits.OK
    pair = dbpair.observe_pair(root, doc)
    if pair is None or pair.role != dbpair.PRIMARY:
        return exits.OK
    # one question, read_only with the hold's columns, not the whole
    # reading of keel.inspect.collect (it lists the sockets: 0.7 s each
    # run on a real node)
    from keel.system import dbsemisync
    found = dbsemisync.read(runner)
    if found is None or found.read_only is not False:
        return exits.OK
    state = _read_state(root)
    _held, since = _hold(root, pair, state, out, runner, doc, found)
    # the start of the wait kept for the watch; written only when it
    # changed, so a quiet holder writes nothing each FALLBACK_POLL_S
    if since != state.get("since"):
        record = {key: value for key, value in state.items()
                  if key != "since"}
        if since:
            record["since"] = since
        record.setdefault("at", _stamp(_now()))
        _write_state(root, record)
    return exits.OK


def _no_fallback(root: str, pair: dbpair.PairState,
                 doc: dict | None) -> str:
    """Why this holder must not commit alone now, or ''. A thawed or cut
    off holder has a doubt of its lease (keel#195), or the kernel took the
    VIP off the overlay when its lifetime ended (keel.mesh.vipnet)"""
    from keel.mesh import vip as vipstate
    if vipstate.unconfirmed(root, pair.vip):
        return "the lease of the VIP has had no renewal the majority" \
               " confirmed (keel#195)"
    overlay = (((doc or {}).get("network") or {}).get("overlay") or {}).get(
        "wireguard") or {}
    if doc is None or vipnet.carried(wireguard.interface(overlay), pair.vip,
                                     live.output) is not True:
        return f"this node does not carry {pair.vip} on the overlay"
    return ""


def _fallback_text(now: str, values: dict, vip: str) -> str:
    host = os.uname().nodename
    if now == NO_REPLICA:
        return NO_REPLICA_TEXT.format(
            host=host, vip=vip,
            unacknowledged=values.get("unacknowledged", "unknown"))
    return FELL_BACK_TEXT.format(
        host=host, vip=vip, timeout=mariadb.SEMI_SYNC_TIMEOUT_MS // 1000)


def certificate(root: str, doc: dict, spec: str, pair: dbpair.PairState,
                out, err) -> bool:
    """The leaf renewed when due; whether it is in place"""
    from keel.mesh import vippair
    from keel.system.dbstate import declared_server
    server = declared_server(doc)
    engine = str(server.get("engine") or "mariadb")
    addresses = mariadb.overlay_addresses(doc) if engine == "mariadb" \
        else dbpostgres.overlay_addresses(doc)
    if not addresses:
        return True
    member = etcd.Etcd(Node(root, spec), lambda: datetime.now(timezone.utc),
                       err)
    try:
        key = etcd.own_key(member)
        try:
            record = vippair.read(root, pair.vip)
        except ValueError:
            record = None
        said = dbtls.ensure(member, addresses[0], pair.vip,
                            pair.peer_address, key or "", pair=record,
                            engine=engine)
    except (StateError, NodeError, ValueError) as e:
        err(f"database watch: {e}")
        until = dbtls.expires(root, engine) or "unknown"
        alerting.alert(root, err, TLS_TITLE, f"{os.uname().nodename}: {e}."
                       " Replication over TLS stops when the certificate"
                       f" expires ({until}).",
                       "database-tls")
        return False
    if said:
        out(f"database watch: {said}")
    if dbtls.refresh_crl(root, engine):
        if engine == "mariadb":
            import subprocess
            done = subprocess.run(list(mariadb.CLIENT),
                                  input="FLUSH SSL;\n",
                                  capture_output=True, text=True,
                                  check=False)
            out("database watch: the root's CRL refreshed for the server"
                + ("" if done.returncode == 0 else
                   f" (FLUSH SSL failed: {done.stderr.strip()[-120:]})"))
        else:
            out("database watch: the root's CRL refreshed for the server"
                " (a running PostgreSQL keeps its SSL files until the"
                " next restart)")
    return True


def _patroni(root: str, doc: dict, out: Callable[[str], None],
             err: Callable[[str], None]) -> int:
    """A Patroni copy (0101): its role and VIP, the fallback alert"""
    from keel.monitor import alerting
    from keel.network import live
    from keel.system import patronirole
    code = patronirole.watch(
        root, doc, out,
        lambda title, text: alerting.alert(root, err, title, text,
                                           patronirole.CHECK),
        live.run, live.output)
    return exits.APPLY_FAILED if code else exits.OK


def _read_state(root: str) -> dict:
    try:
        with open(os.path.join(root, STATE)) as fob:
            found = json.load(fob)
        return found if isinstance(found, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_state(root: str, state: dict) -> None:
    target = os.path.join(root, STATE)
    os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
    with open(target, "w") as fob:
        json.dump(state, fob)
        fob.write("\n")


def main(args) -> int:
    """keel database watch"""
    root = os.path.abspath(getattr(args, "root", paths.ROOT_DEFAULT))
    return watch(root, args.spec, print,
                 lambda line: print(line, file=sys.stderr))
