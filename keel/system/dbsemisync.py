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

The fallback is keel database watch's act (keel.system.dbwatch), as for
the PostgreSQL pair (0054): after FALLBACK_S of commits that wait, and
only while this node carries the VIP on the overlay with no doubt of its
lease (keel#195). A thawed holder has neither: the kernel removed the VIP
when its lifetime ended. The fallback sends SEMI_SYNC_BACK, so the
waiting commits end, and the alert of the fallback goes out.

What is left: a holder that fell back acknowledges writes alone until
its replica is caught up again, as before this change, and the alert
says so. A restart of the holder's server takes the values of the pair
drop-in (wait_no_slave OFF) until the next follow or watch, at most one
watch interval (30 s).
"""

import subprocess
from dataclasses import dataclass

from keel.system import dbmariadb as mariadb

# one constant text: the hold, the status, the replicas and the commits
# that wait for an ACK now
SQL = (
    "SELECT @@rpl_semi_sync_master_wait_no_slave,"
    " (SELECT VARIABLE_VALUE FROM information_schema.GLOBAL_STATUS"
    " WHERE VARIABLE_NAME = 'RPL_SEMI_SYNC_MASTER_STATUS'),"
    " (SELECT VARIABLE_VALUE FROM information_schema.GLOBAL_STATUS"
    " WHERE VARIABLE_NAME = 'RPL_SEMI_SYNC_MASTER_CLIENTS'),"
    " (SELECT VARIABLE_VALUE FROM information_schema.GLOBAL_STATUS"
    " WHERE VARIABLE_NAME = 'RPL_SEMI_SYNC_MASTER_WAIT_SESSIONS')"
)
QUESTION = mariadb.QUIET_CLIENT + ("--execute", SQL)
# how long commits wait for an absent or silent replica before keel
# database watch lets the holder commit alone: the PostgreSQL pair's
# (keel.system.dbwatch.SYNC_FALLBACK_S) and the engine's old timeout
FALLBACK_S = mariadb.SEMI_SYNC_TIMEOUT_MS // 1000
HELD_SAID = ("every commit waits for the replica's ACK, with no fallback"
             " of the engine (keel#413)")


@dataclass(frozen=True)
class Semi:
    """What the server's semi-synchronous replication does now"""

    held: bool
    on: bool
    clients: int
    waiting: int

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
    if len(columns) != 4 or not all(one.strip() for one in columns):
        return None
    held, status, clients, waiting = (one.strip() for one in columns)
    if not clients.isdigit() or not waiting.isdigit():
        return None
    return Semi(held=held.upper() in ("1", "ON"), on=status.upper() == "ON",
                clients=int(clients), waiting=int(waiting))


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


def hold(runner=subprocess.run) -> str | None:
    """The hold engaged on a holder whose replica is caught up; what to
    say, or None when there is nothing to do"""
    found = read(runner)
    if found is None or found.held or not found.caught_up():
        return None
    problem = send(mariadb.SEMI_SYNC_HOLD, runner)
    if problem:
        return f"the commits could not be made to wait for the replica:" \
               f" {problem}"
    return HELD_SAID
