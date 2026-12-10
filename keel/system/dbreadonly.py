# Copyright (c) 2026 KeelLinux maintainers
"""Keep a replica read only, and promote one without losing a row

A replica's drop-in says `read_only = ON` (keel.system.dbmariadb), and
on MariaDB 11.8 an account holding READ_ONLY ADMIN writes through it.
The appliances ship two: the image's `admin` and Adminer's `adminer`,
both with ALL PRIVILEGES ON *.*, so Adminer on port 12322 could write to
a replica. `lock` takes the privilege from every account but the
server's own socket accounts, and records which, so that `unlock` gives
it back to those and no others once the node is no longer a replica.
Both run with `sql_log_bin` off: a privilege a replica takes or gives
back is its own business and never goes into a binary log.

**root loses it too** (0049, second round, point 1): MariaDB 11.8 has
no setting that stops an account holding the privilege, so the privilege
is taken from every account but `'mysql'@'localhost'`, which only the
system's mysql user reaches by the unix socket, and `mariadb.sys`. keel
runs its own replica statements as that user (keel.system.dbmariadb's
CLIENT), root through Webmin or at a shell gets error 1290 like the
application, and root cannot grant itself the privilege back: GRANT
gives only what the granter holds. docs/apply.md says so.

`promote` drains before it forgets: STOP SLAVE followed by RESET SLAVE
ALL discards the relay log, and with it every transaction the I/O thread
received and the SQL thread had not applied yet. So the I/O thread stops
first, the SQL thread applies what it holds for a bounded time, and only
then does the node stop replicating, forget its primary and take writes.
A SQL thread that stopped on an error is refused, since what it did not
apply would be lost.

keel.system.effects is the only caller.
"""

import contextlib
import fcntl
import io
import os
import subprocess
import threading
import time
from collections.abc import Callable, Iterator

from keel.inspect.dbengines import grantee, own_account
from keel.inspect.dbreading import field_lines
from keel.inspect.tree import File
from keel.system import dbmariadb as mariadb
from keel.system import dbprogress
from keel.system.actions import READ_ONLY_RECORD as RECORD

QUIET = mariadb.QUIET_CLIENT + ("--execute",)
BYPASS_QUESTION = QUIET + (
    "SELECT DISTINCT GRANTEE FROM information_schema.USER_PRIVILEGES"
    " WHERE PRIVILEGE_TYPE = 'READ_ONLY ADMIN'",
)
ACCOUNTS_QUESTION = QUIET + ("SELECT User, Host FROM mysql.user",)
STATUS_QUESTION = mariadb.CLIENT + ("--execute", "SHOW REPLICA STATUS\\G")
NO_BINLOG = "SET SESSION sql_log_bin = 0;\n"
POLL_SECONDS = 1.0
# how long the old primary waits for read_only before it releases the
# VIP: the semi-synchronous timeout (10 s) and room
QUIESCE_TIMEOUT = 15
# the lock follow and spec apply take around the replication's statements
REPLICATION_LOCK = "var/lib/keel/database/follow.lock"
# longer than one client of a seed may run (keel.system.dbseed.SEED_WAIT)
REPLICATION_WAIT = 25200.0
# short: a promote waits for this lock, and a poll adds to its downtime
REPLICATION_POLL = 0.05
IO_STOP = "STOP SLAVE IO_THREAD"
# subprocess.run as the module found it: a runner that is anything else
# (a test's) runs the stop to its end itself
REAL_RUN = subprocess.run
# the stop running in the server: its own statement, exactly
STOPPING_QUESTION = QUIET + (
    "SELECT STATE FROM information_schema.PROCESSLIST"
    " WHERE INFO = 'STOP SLAVE IO_THREAD'",
)
# the stop's STATE while it kills the thread (sql/slave.cc stop_slave)
KILLING = "Killing slave"
# how long the stop may take to show in the server, and how often it is
# looked for; how long it may take to end (slave_net_timeout and the
# 5 s of the semi-synchronous kill, with room)
SHOWN_WAIT = 5.0
SHOWN_POLL = 0.1
STOP_WAIT = 60

# the fence of a node that lost the VIP (keel#186): read_only on, set in
# a client of its own, while every client connection is killed. SET
# GLOBAL read_only waits for the backup lock behind a write that waits
# for the replica's ACK, and such a write returns OK when the
# semi-synchronous timeout ends; killed, its client gets an error. A
# fenced node serves no replica either: a dump thread to a cut replica
# stays, and when that replica connects again with the same server id,
# MariaDB 11.8.6 ends the old thread and takes no connection after it
# (keel#193); ended by a KILL, it ends cleanly. The server's own
# threads, this node's own replication threads and the setting itself
# are not ended.
FENCE = "SET GLOBAL read_only = ON"
CLIENTS_QUESTION = QUIET + (
    "SELECT ID FROM information_schema.PROCESSLIST"
    " WHERE ID <> CONNECTION_ID()"
    " AND COMMAND NOT IN ('Daemon', 'Slave_IO', 'Slave_SQL',"
    " 'Slave_worker')"
    " AND USER NOT IN ('system user', 'event_scheduler')"
    " AND COALESCE(INFO, '') <> 'SET GLOBAL read_only = ON'",
)
# whether the setting is in the server: before its statement shows, its
# connection is a client like the others, and the kills would end it
FENCE_SHOWN = QUIET + (
    "SELECT COUNT(*) FROM information_schema.PROCESSLIST"
    " WHERE INFO = 'SET GLOBAL read_only = ON'",
)
# --force: a connection that ended meanwhile does not stop the others
KILL_CLIENT = mariadb.AS_MYSQL + ("mariadb", "--batch", "--force")
FENCE_WAIT = 30.0
FENCE_POLL = 0.1
# a setting that the kills ended anyway (it showed late) is sent again
FENCE_TRIES = 3

NOT_REPLICATING = (
    "this server replicates from nowhere, so there is nothing to promote."
    " Nothing was changed"
)
STOPPED = (
    "the SQL thread stopped ({error}), and promoting would discard what it"
    " received and did not apply. Fix what stopped it and START SLAVE"
    " until gtid_slave_pos reaches the old primary's position, then"
    " promote; or, while the old"
    " primary is there, rebuild this replica from it with `keel spec"
    " apply --system-only --destroy-local-database`. Nothing was changed"
)
STOPPED_DRAINING = (
    "the SQL thread stopped while applying what it had received ({error})."
    " Nothing was promoted: fix what stopped it, START SLAVE, and promote"
    " once it has caught up"
)
SLOW = (
    "the SQL thread did not apply everything it had received within"
    " {timeout} s. Nothing was promoted; run keel database promote again"
    " once gtid_slave_pos reaches Gtid_IO_Pos"
)
RESUMED = ". The I/O thread was started again"
RESUME_FAILED = (
    ". Starting the I/O thread again failed ({problem}), so this replica"
    " receives nothing from its primary: run START SLAVE IO_THREAD"
)


def lock(root: str, runner=subprocess.run) -> str | None:
    """Take READ_ONLY ADMIN from the accounts that hold it; None or why not

    What is taken is recorded before it is taken, so a failure half way
    still gives back everything a later `unlock` finds missing.
    """
    out, problem = _ask(runner, BYPASS_QUESTION)
    if problem:
        return f"cannot list the accounts that write through read_only:" \
            f" {problem}"
    taken = []
    for line in out.splitlines():
        pair = grantee(line)
        if pair is not None and not own_account(*pair):
            taken.append(pair)
    if not taken:
        return None
    _write_record(root, _merge(_read_record(root), taken))
    text = NO_BINLOG + "".join(
        f"REVOKE READ_ONLY ADMIN ON *.* FROM {_account(*pair)};\n"
        for pair in taken
    )
    return _send(runner, text) or None


def unlock(root: str, runner=subprocess.run) -> str | None:
    """Give READ_ONLY ADMIN back to the recorded accounts that still exist

    An account dropped since is not created again by the GRANT. The
    record goes only once the grant went through.
    """
    recorded = _read_record(root)
    if recorded is None:
        return None
    out, problem = _ask(runner, ACCOUNTS_QUESTION)
    if problem:
        return f"cannot list the accounts of this server: {problem}"
    existing = {tuple(line.split("\t", 1)) for line in out.splitlines()
                if "\t" in line}
    back = [pair for pair in recorded if pair in existing]
    if back:
        problem = _send(runner, NO_BINLOG + "".join(
            f"GRANT READ_ONLY ADMIN ON *.* TO {_account(*pair)};\n"
            for pair in back
        ))
        if problem:
            return problem
    os.remove(os.path.join(root, RECORD))
    return None


def promote(
    root: str, action, runner=subprocess.run, clock=time.monotonic,
    sleep=time.sleep, spawn=None, may_write=None, before_writes: str = "",
) -> str | None:
    """Stop receiving, drain, then take writes; None on success, else
    why not

    STOP SLAVE IO_THREAD can take seconds when the primary is dead
    (keel#118). Measured on 11.8: a thread that tries to connect ends
    only when the try times out (slave_net_timeout, 10 s); a connected
    thread with semi-synchronous replication tries to connect to the
    primary to end its dump thread (5 s). So the stop runs in a client
    of its own, and read_only goes off before it ends only when all of
    this holds:

    - the stop is in the server's killing phase (its process list STATE
      is "Killing slave"), or it ended without an error, both before
      the drain and again after it: the server marks the I/O thread
      killed in that phase, and a killed thread receives no more events
      (it leaves its read loop, and one that connects ends before it
      asks for the binary log);
    - the SQL thread applied everything received (the drain);
    - the received position read after the drain is the drained one.

    Otherwise the old order applies: the stop waited for, the drain
    again, then the promotion. The guarantee is the old order's: read_only
    goes off only once the I/O thread receives nothing and the SQL thread
    applied all it received. The SQL thread is not stopped first: it has
    nothing more to apply, and STOP SLAVE SQL_THREAD waits behind the I/O
    thread's stop (4.7 s measured). The I/O thread is waited for and the
    primary forgotten after. A planned promote takes the same path; its
    stop ends at once, since the primary answers.

    `may_write` is asked just before read_only goes off: why the node
    may not take writes now (its claim no longer proven, or the doubt of
    keel#195 came during the drain, keel#384), or None. Refused, nothing
    is promoted and the I/O thread is started again.

    `before_writes` goes in the client of read_only OFF, after the drain
    (keel#387: sync_binlog 1 set before the drain made each event the SQL
    thread applied sync the binary log). A client that fails stops at the
    failed statement, so read_only stays on.
    """
    values, problem = _status(runner)
    if problem:
        return f"cannot read the replica status: {problem}. Nothing was" \
            " changed"
    if not values:
        return NOT_REPLICATING
    if values.get("Slave_SQL_Running", "").lower() != "yes":
        return STOPPED.format(error=_error(values))
    stopping, problem = _stop_io(runner, spawn)
    if problem:
        return f"stopping the I/O thread failed ({problem}). Nothing was" \
            " changed"
    if not _stop_shown(runner, stopping, clock, sleep):
        problem = _waited(stopping)
        if problem:
            # the server may have taken the statement before the client
            # died: the I/O thread is started again either way
            return f"stopping the I/O thread failed ({problem}). Nothing" \
                " was promoted" + _resume(runner)
    problem, drained = _drain(runner, action.timeout, clock, sleep)
    if problem:
        _waited(stopping)
        return problem + _resume(runner)
    # the SQL thread is left running: it has nothing more to apply, and
    # STOP SLAVE SQL_THREAD would wait behind the I/O thread's stop
    after, problem = _status(runner)
    if problem or _received(drained, after) or \
            not _killing(runner, stopping):
        return _promote_in_order(runner, stopping, action.timeout, clock,
                                 sleep, may_write, before_writes)
    refusal = may_write() if may_write is not None else None
    if refusal:
        _waited(stopping)
        return f"not promoted: {refusal}" + _resume(runner)
    writable = mariadb.set_read_only(False)
    problem = _send(runner, before_writes + writable.text)
    if problem:
        _waited(stopping)
        return f"{writable.summary} failed: {problem}"
    forget = mariadb.stop_replicating()
    problem = _send(runner, forget.text)
    _waited(stopping)
    if problem:
        return (f"the server takes writes, but {forget.summary} failed:"
                f" {problem}. Run STOP SLAVE; RESET SLAVE ALL before its"
                " next restart")
    return None


def quiesce(runner=subprocess.run, root: str | None = None) -> str | None:
    """read_only on, before the old primary lets the VIP go (keel#138);
    None, or why not

    With `root`, READ_ONLY ADMIN is taken first (keel#444), as in the
    fence of a holder in doubt (keel#377): root and the image's admin
    accounts hold it on a holder, and wrote through read_only after the
    quiesce. In the real test of a planned promote, root's writes went
    on for 11 s on the old primary after read_only, and 3 of them,
    acknowledged after its commits stopped waiting for the replica, are
    on no other server.

    SET GLOBAL read_only = ON returns once the commits in flight ended,
    and a commit with semi-synchronous replication ends when the
    replica, still connected then, acknowledged it. So a client whose
    write was in flight gets its answer before the address goes, and no
    new write is taken. Bounded by QUIESCE_TIMEOUT: a replica that does
    not acknowledge costs rpl_semi_sync_master_timeout (10 s) at most."""
    locked = None
    if root is not None:
        def bounded(argv, **kwargs):
            # a server that hangs does not hang the release
            kwargs.setdefault("timeout", QUIESCE_TIMEOUT)
            return runner(argv, **kwargs)
        try:
            locked = lock(root, bounded)
        except subprocess.TimeoutExpired:
            locked = f"no answer within {QUIESCE_TIMEOUT} s"
    statements = mariadb.set_read_only(True)
    try:
        done = runner(list(mariadb.CLIENT), input=statements.text,
                      capture_output=True, text=True, check=False,
                      timeout=QUIESCE_TIMEOUT)
    except subprocess.TimeoutExpired:
        return f"the server did not turn read only within" \
            f" {QUIESCE_TIMEOUT} s"
    except OSError as e:
        return f"cannot run {mariadb.CLIENT[0]}: {e.strerror}"
    if done.returncode != 0:
        return (done.stderr or "").strip() or f"exited {done.returncode}"
    if locked:
        return f"read only, but READ_ONLY ADMIN was not taken: {locked}"
    return None


def fence(runner=subprocess.run, spawn=None, clock=time.monotonic,
          sleep=time.sleep) -> str | None:
    """read_only on, and no client told after it that a write is stored
    (keel#186); None, or why not

    `spawn` is Popen's seam; with a runner that is not subprocess.run
    (a test's), the kills run first and the setting to its end after."""
    if spawn is None and runner is not REAL_RUN:
        _kill_clients(runner)
        return _send(runner, FENCE + ";\n") or None
    problem = None
    for _ in range(FENCE_TRIES):
        problem, again = _fence_once(runner, spawn or subprocess.Popen,
                                     clock, sleep)
        if not again:
            return problem
    return problem


def _fence_once(runner, spawn, clock, sleep) -> tuple[str | None, bool]:
    """One setting and the kills around it: why it failed, if it did,
    and whether to send it again (it ended with an error, which a kill
    of its own connection gives)"""
    try:
        setting = spawn(list(QUIET) + [FENCE], stdout=subprocess.DEVNULL,
                        stderr=subprocess.PIPE, text=True)
    except OSError as e:
        return f"cannot run {mariadb.CLIENT[0]}: {e.strerror}", False
    deadline = clock() + FENCE_WAIT
    shown_by = clock() + SHOWN_WAIT
    shown = False
    listed = ""
    while setting.poll() is None:
        shown = shown or clock() >= shown_by or _fence_shown(runner)
        if shown:
            listed = _kill_clients(runner) or listed
        if setting.poll() is not None:
            break
        if clock() >= deadline:
            setting.kill()
            return (f"{FENCE} did not end within {FENCE_WAIT:g} s"
                    + (f" (the client connections: {listed})"
                       if listed else "")), False
        sleep(FENCE_POLL)
    if setting.returncode != 0:
        said = setting.stderr.read() if setting.stderr else ""
        return ((said or "").strip()
                or f"{FENCE} exited {setting.returncode}"), True
    # a setting that waited for nothing ended before any kill: the
    # connections that were there are ended now, read_only already on
    _kill_clients(runner)
    return None, False


def _fence_shown(runner) -> bool:
    out, problem = _ask(runner, FENCE_SHOWN)
    return not problem and out.strip() not in ("", "0")


def kill_clients(runner=subprocess.run) -> str:
    """KILL CONNECTION of every client connection (keel#377); why they
    could not be listed, or an empty string"""
    return _kill_clients(runner)


def send(runner, text: str) -> str:
    """Statements as the server's own account; an empty string, or why
    not"""
    return _send(runner, text)


def _kill_clients(runner) -> str:
    """KILL CONNECTION of every client connection; why they could not
    be listed, or an empty string"""
    out, problem = _ask(runner, CLIENTS_QUESTION)
    if problem:
        return f"cannot list them: {problem}"
    ids = [one.strip() for one in out.splitlines() if one.strip().isdigit()]
    if ids:
        # an error here is a connection that ended meanwhile (--force)
        _run(runner, KILL_CLIENT, "".join(f"KILL CONNECTION {one};\n"
                                          for one in ids))
    return ""


# the locks this thread holds, by path, and how many times it took each
_HELD = threading.local()


def _held() -> dict:
    found = getattr(_HELD, "paths", None)
    if found is None:
        found = _HELD.paths = {}
    return found


def _take(fd: int, root: str = "/",
          tell: Callable[[str], None] | None = None) -> None:
    """The lock of the replication, or TimeoutError at REPLICATION_WAIT.
    While it waits, it says every dbprogress.HEARTBEAT_S seconds what
    holds the lock, as the holder marked it (keel.system.dbprogress)"""
    began = time.monotonic()
    deadline = began + REPLICATION_WAIT
    said = began
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if said > began:
                (tell or dbprogress.say)(
                    "the lock of the replication is free after"
                    f" {time.monotonic() - began:.0f} s")
            return
        except BlockingIOError:
            now = time.monotonic()
            if now - said >= dbprogress.HEARTBEAT_S:
                said = now
                (tell or dbprogress.say)(
                    f"waits {now - began:.0f} s for the lock of the"
                    " replication: " + (dbprogress.read(root) or
                                        "a follow or a seed runs on this"
                                        " node"))
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError(
                    "the lock of the replication is still held after"
                    f" {REPLICATION_WAIT:g} s: a seed or a follow runs on"
                    " this node") from None
            time.sleep(min(REPLICATION_POLL, left))


@contextlib.contextmanager
def replication_locked(root: str) -> Iterator[None]:
    """One writer of the replication's statements at a time: keel
    database follow, keel database watch's follow and spec apply's
    replication actions (keel#118), and a PostgreSQL start (keel#153)

    Reentrant in one thread: the follow holds it and its observation
    starts the server under it. flock locks an open file description,
    so a second open of the file in the same thread would wait for the
    first one forever. Another thread or process waits, at most
    REPLICATION_WAIT seconds, and then gets TimeoutError: the holder can be
    a seed, whose clients stop at dbseed.SEED_WAIT."""
    path = os.path.join(root, REPLICATION_LOCK)
    held = _held()
    if held.get(path):
        held[path] += 1
        try:
            yield
        finally:
            held[path] -= 1
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        _take(fd, root)
        held[path] = 1
        try:
            yield
        finally:
            del held[path]
    finally:
        os.close(fd)


def holds_replication_lock(root: str) -> bool:
    """Whether this thread holds the lock of the replication"""
    return bool(_held().get(os.path.join(root, REPLICATION_LOCK)))


class _Ran:
    """A client that already ran to its end, as a process looks"""

    def __init__(self, done):
        self.returncode = done.returncode
        self.stderr = io.StringIO(done.stderr or "")

    def poll(self) -> int:
        return self.returncode

    def wait(self, timeout=None) -> int:
        return self.returncode


def _stop_io(runner, spawn):
    """STOP SLAVE IO_THREAD in a client of its own, `spawn` (Popen when
    the runner is subprocess.run); with another runner, run to its end
    by it. (the process, why it could not start)"""
    argv = list(QUIET) + [IO_STOP]
    try:
        if spawn is None and runner is not REAL_RUN:
            return _Ran(runner(argv, capture_output=True, text=True,
                               check=False)), ""
        return (spawn or subprocess.Popen)(
            argv, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            text=True), ""
    except OSError as e:
        return None, f"cannot run {mariadb.CLIENT[0]}: {e.strerror}"


def _stop_shown(runner, stopping, clock, sleep) -> bool:
    """Whether the stop reached the server's killing phase, waited for
    up to SHOWN_WAIT"""
    deadline = clock() + SHOWN_WAIT
    while True:
        if _killing(runner, stopping):
            return True
        if stopping.poll() is not None or clock() >= deadline:
            return False
        sleep(SHOWN_POLL)


def _killing(runner, stopping) -> bool:
    """Whether the stop ended without an error, or is in the server's
    killing phase: its process list STATE is KILLING (the statement's
    INFO is set when it is dispatched, before the stop takes its lock,
    so INFO alone says nothing)"""
    done = stopping.poll()
    if done is not None:
        return done == 0
    out, problem = _ask(runner, STOPPING_QUESTION)
    return not problem and KILLING in out.splitlines()


def _waited(stopping) -> str:
    """The stop waited for; an empty string, or why it failed"""
    try:
        stopping.wait(STOP_WAIT)
    except subprocess.TimeoutExpired:
        return f"it did not end within {STOP_WAIT} s"
    if stopping.returncode != 0:
        said = stopping.stderr.read() if stopping.stderr else ""
        return (said or "").strip() or f"exited {stopping.returncode}"
    return ""


def _received(drained: dict[str, str], after: dict[str, str]) -> bool:
    """Whether the I/O thread received anything after the drain"""
    return any(drained.get(one) != after.get(one)
               for one in ("Master_Log_File", "Read_Master_Log_Pos"))


def _promote_in_order(runner, stopping, timeout: int, clock,
                      sleep, may_write=None,
                      before_writes: str = "") -> str | None:
    """The old order: the stop waited for, the SQL thread started and
    drained again, then STOP SLAVE, RESET SLAVE ALL, read_only off"""
    problem = _waited(stopping)
    if problem:
        return f"stopping the I/O thread failed ({problem}). Nothing was" \
            " promoted" + _resume(runner)
    problem, _ = _drain(runner, timeout, clock, sleep)
    if problem:
        return problem + _resume(runner)
    refusal = may_write() if may_write is not None else None
    if refusal:
        return f"not promoted: {refusal}" + _resume(runner)
    statements = mariadb.promote()
    # mariadb.promote's order, with the statements before writes last
    # before read_only OFF
    text = (mariadb.stop_replicating().text + before_writes
            + mariadb.set_read_only(False).text)
    problem = _send(runner, text)
    if problem:
        return f"{statements.summary} failed: {problem}"
    return None


def _resume(runner) -> str:
    """Start the I/O thread again after a drain that promoted nothing,
    and say whether it did"""
    problem = _send(runner, "START SLAVE IO_THREAD;\n")
    if problem:
        return RESUME_FAILED.format(problem=problem)
    return RESUMED


def _drain(runner, timeout: int, clock,
           sleep) -> tuple[str, dict[str, str]]:
    """Wait until the SQL thread applied everything received; ("", the
    status then), or (why not, {})"""
    deadline = clock() + timeout
    while True:
        values, problem = _status(runner)
        if problem:
            return f"the replica status could not be read while draining" \
                f" ({problem}); nothing was promoted", {}
        if values.get("Slave_SQL_Running", "").lower() != "yes":
            return STOPPED_DRAINING.format(error=_error(values)), {}
        if _drained(values):
            return "", values
        if clock() >= deadline:
            return SLOW.format(timeout=timeout), {}
        sleep(POLL_SECONDS)


def _drained(values: dict[str, str]) -> bool:
    """Whether the SQL thread has executed up to what the I/O thread read"""
    return (
        values.get("Relay_Master_Log_File") == values.get("Master_Log_File")
        and values.get("Exec_Master_Log_Pos")
        == values.get("Read_Master_Log_Pos")
    )


def _error(values: dict[str, str]) -> str:
    return values.get("Last_SQL_Error") or "no error was recorded"


def _status(runner) -> tuple[dict[str, str], str]:
    out, problem = _ask(runner, STATUS_QUESTION)
    if problem:
        return {}, problem
    return _fields(out), ""


def _fields(text: str) -> dict[str, str]:
    return field_lines(File("SHOW REPLICA STATUS", text))


def _account(user: str, host: str) -> str:
    return f"{mariadb.literal(user)}@{mariadb.literal(host)}"


def _merge(recorded, taken) -> list[tuple[str, str]]:
    merged = list(recorded or [])
    merged += [pair for pair in taken if pair not in merged]
    return merged


def _read_record(root: str) -> list[tuple[str, str]] | None:
    path = os.path.join(root, RECORD)
    if not os.path.exists(path):
        return None
    with open(path) as fob:
        return [tuple(line.split("\t", 1)) for line in fob.read().splitlines()
                if "\t" in line]


def _write_record(root: str, pairs: list[tuple[str, str]]) -> None:
    path = os.path.join(root, RECORD)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fob:
        fob.write("".join(f"{user}\t{host}\n" for user, host in pairs))


def _ask(runner, argv) -> tuple[str, str]:
    """Run one question; its output, or an empty one and why it failed"""
    return _run(runner, argv, None)


def _send(runner, text: str) -> str:
    """Send statements on standard input; an empty string, or why not"""
    return _run(runner, mariadb.CLIENT, text)[1]


def _run(runner, argv, text) -> tuple[str, str]:
    try:
        out = runner(list(argv), input=text, capture_output=True,
                     text=True, check=False)
    except OSError as e:
        return "", f"cannot run {argv[0]}: {e.strerror}"
    if out.returncode != 0:
        detail = (out.stderr or "").strip()
        return "", detail or f"{argv[0]} exited {out.returncode}"
    return out.stdout or "", ""
