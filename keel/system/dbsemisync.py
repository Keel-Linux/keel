# Copyright (c) 2026 KeelLinux maintainers
"""The MariaDB holder's commits wait for the replica (keel#413)

MariaDB's semi-synchronous replication falls back to asynchronous
commits by itself: when `rpl_semi_sync_master_timeout` ends, and at once
when no replica is connected and `rpl_semi_sync_master_wait_no_slave` is
OFF. Each such commit is acknowledged with no copy on the other member,
at a moment that keel does not choose. In the integrated gate of keel
0.23.159 a holder was frozen for 32 s. The other member promoted, so at
the thaw no replica was connected, and the old holder acknowledged 7
writes at once. The new primary never had them.

So a writable holder whose replica is connected and caught up holds
every commit (keel.system.dbmariadb.SEMI_SYNC_HOLD): wait_no_slave ON
and the longest timeout. A commit then ends only with the replica's ACK,
or with an error when keel fences the server. keel database follow and
keel database watch engage the hold when they see the replica caught up.

The fallback is keel's act (keel.system.dbwatch), as for the PostgreSQL
pair (0054): once the oldest held commit waited FALLBACK_S, and only
while this node carries the VIP on the overlay with no doubt of its
lease (keel#195). A thawed holder has neither: the kernel removed the VIP
when its lifetime ended. keel database fallback, run by
keel-database-fallback.service every FALLBACK_POLL_S, and keel database
watch make it (keel#409). The fallback sends SEMI_SYNC_FALLBACK, so the
waiting commits end, and makes the replicas connect again, so the ACK
receiver reads them. The watch sends the alert of the fallback.

What is left: a holder that fell back acknowledges writes alone until
its replica is caught up again, as before this change, and the alert
says so. A restart of the holder's server takes the values of the pair
drop-in (wait_no_slave OFF) until the next follow, watch or fallback
run, at most FALLBACK_POLL_S.
"""

import subprocess
from dataclasses import dataclass

from keel.system import dbmariadb as mariadb

# the state of a commit that waits for the replica's ACK
WAIT_STATE = "Waiting for semi-sync ACK from slave"
# one constant text, nothing spliced in (WAIT_STATE is written out; a
# unit test keeps the two in step): the hold, the status, the replicas,
# the commits that wait for an ACK now, the milliseconds the oldest of
# them waited, and read_only: one client each FALLBACK_POLL_S
SQL = (
    "SELECT @@rpl_semi_sync_master_wait_no_slave,"
    " (SELECT VARIABLE_VALUE FROM information_schema.GLOBAL_STATUS"
    " WHERE VARIABLE_NAME = 'RPL_SEMI_SYNC_MASTER_STATUS'),"
    " (SELECT VARIABLE_VALUE FROM information_schema.GLOBAL_STATUS"
    " WHERE VARIABLE_NAME = 'RPL_SEMI_SYNC_MASTER_CLIENTS'),"
    " (SELECT VARIABLE_VALUE FROM information_schema.GLOBAL_STATUS"
    " WHERE VARIABLE_NAME = 'RPL_SEMI_SYNC_MASTER_WAIT_SESSIONS'),"
    " (SELECT COALESCE(MAX(TIME_MS), 0) FROM information_schema.PROCESSLIST"
    " WHERE STATE = 'Waiting for semi-sync ACK from slave'),"
    " @@read_only"
)
QUESTION = mariadb.QUIET_CLIENT + ("--execute", SQL)
# how long the oldest held commit waits for an absent or silent replica
# before keel lets the holder commit alone (keel#409). The safety is the
# lease, not this wait: the fallback comes only while this node carries
# the VIP with a lease the majority confirmed (keel.system.dbwatch.
# _no_fallback). So the wait is the shortest one that a healthy replica
# never reaches: on the design link (250 ms, 25 ms jitter, 2 % loss) the
# longest commit of a healthy pair took 3.0 s in 1732 commits (the
# real pair of keel#409, 2026-12-09), and 10 s also covers four
# retransmissions in a row of a lost ACK (0.45 + 0.9 + 1.8 + 3.6 s).
# With keel-database-fallback.service (every FALLBACK_POLL_S) writes go on within FALLBACK_S + FALLBACK_POLL_S after
# a cut of the replica, inside the VIP lease's TTL (keel.mesh.vip.TTL)
FALLBACK_S = 10
FALLBACK_POLL_S = 5
HELD_SAID = ("every commit waits for the replica's ACK, with no fallback"
             " of the engine (keel#413)")


@dataclass(frozen=True)
class Semi:
    """What the server's semi-synchronous replication does now"""

    held: bool
    on: bool
    clients: int
    waiting: int
    # seconds the oldest commit that waits for an ACK waited, 0 for none
    oldest_s: float = 0.0
    # the server's read_only, None when the answer did not say
    read_only: bool | None = None

    def caught_up(self) -> bool:
        """A replica connected, and the status ON: MariaDB turns it on
        once the replica received every event of the binary log"""
        return self.on and self.clients >= 1

    def waits(self) -> bool:
        """Held commits that no replica acknowledges now: none connected,
        or one that answers no ACK"""
        return self.held and (self.clients == 0 or self.waiting > 0)


def parse(text: str) -> Semi | None:
    columns = text.strip().split("\t")
    if len(columns) not in (4, 5, 6) or \
            not all(one.strip() for one in columns):
        return None
    held, status, clients, waiting = (one.strip() for one in columns[:4])
    if not clients.isdigit() or not waiting.isdigit():
        return None
    try:
        oldest = float(columns[4]) / 1000 if len(columns) >= 5 else 0.0
    except ValueError:
        return None
    read_only = None
    if len(columns) == 6:
        if columns[5].strip() not in ("0", "1"):
            return None
        read_only = columns[5].strip() == "1"
    return Semi(held=held.upper() in ("1", "ON"), on=status.upper() == "ON",
                clients=int(clients), waiting=int(waiting),
                oldest_s=max(oldest, 0.0), read_only=read_only)


def read(runner=subprocess.run) -> Semi | None:
    """The server's answer, or None when it gives none"""
    try:
        done = runner(list(QUESTION), capture_output=True, text=True,
                      check=False)
    except OSError:
        return None
    if done.returncode != 0:
        return None
    return parse(done.stdout or "")


def send(statements: str, runner=subprocess.run) -> str:
    """The statements run in keel's client; why they failed, or ''"""
    try:
        done = runner(list(mariadb.CLIENT), input=statements,
                      capture_output=True, text=True, check=False)
    except OSError as e:
        return str(e)
    if done.returncode != 0:
        return (done.stderr or "").strip()[-300:] or \
            f"exit {done.returncode}"
    return ""


# the dump threads of the replicas that are connected (keel#409)
DUMP_SQL = ("SELECT ID FROM information_schema.PROCESSLIST"
            " WHERE COMMAND = 'Binlog Dump'")
DUMP_QUESTION = mariadb.QUIET_CLIENT + ("--execute", DUMP_SQL)


def reconnect_replicas(runner=subprocess.run) -> str:
    """keel#409: after the turn off and on of the master side, MariaDB's
    ACK receiver does not read a replica that stayed connected (a real
    pair: the next commits waited 14 s and 7 s, four went on with no
    copy). Ending the replicas' dump threads makes each one connect
    again, and its ACKs are read. Why it failed, or ''"""
    try:
        done = runner(list(DUMP_QUESTION), capture_output=True, text=True,
                      check=False)
    except OSError as e:
        return str(e)
    if done.returncode != 0:
        return (done.stderr or "").strip()[-300:] or \
            f"exit {done.returncode}"
    ids = [one.strip() for one in (done.stdout or "").split()
           if one.strip().isdigit()]
    if not ids:
        return ""
    return send("".join(f"KILL CONNECTION {one};\n" for one in ids), runner)


def hold(runner=subprocess.run, found: Semi | None = None) -> str | None:
    """The hold engaged on a holder whose replica is caught up; what to
    say, or None when there is nothing to do. `found` is a read made
    just before, or None to read now"""
    found = found or read(runner)
    if found is None or found.held or not found.caught_up():
        return None
    problem = send(mariadb.SEMI_SYNC_HOLD, runner)
    if problem:
        return f"the commits could not be made to wait for the replica:" \
               f" {problem}"
    return HELD_SAID
