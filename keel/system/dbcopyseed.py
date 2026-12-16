# Copyright (c) 2026 KeelLinux maintainers
"""Seed a MariaDB replica with a physical copy of its holder (decision 0104)

The client dump of keel.system.dbseed costs about 12 round trips for
each table, and its load about nine fsyncs for each table. Here the
holder makes the copy itself (keel.system.dbcopy) and this node pulls
it over the members' channel, so the link costs only its bytes, and the
copy is put in place as files, which costs few fsyncs:

1. ask the holder for a copy, and wait while it makes it;
2. check the room here for the copy and its unpacked files;
3. pull it in pieces, two at a time, and check its SHA-256; then tell
   the holder it can remove it;
4. unpack it (zstd, mbstream) into a sibling of the data directory and
   prepare it (mariadb-backup --prepare); remove the holder's own
   replication files from it;
5. read this server's accounts;
6. stop the server, move the data directory aside, move the copy in,
   start the server closed: no TCP and its socket in a directory only
   root and mysql can open (CLOSED); any failure here puts the old data
   directory back and starts the server on it;
7. give this server its own accounts back (dbaccounts.kept_after_copy),
   start its binary log at the copy's history (keel#202), replicate
   from the copy's GTID position, and take READ_ONLY ADMIN from the
   accounts the copy gave it (dbreadonly.lock): the copy has the
   holder's grants, and before this an account such as admin writes
   through read_only;
8. start the server open again, then remove the old data directory.

A failure in steps 1 to 5 changes nothing on this node, and the caller
then seeds by the client dump (`Fallback`). The holder's answer that
it cannot make a copy (an older keel, no mariadb-backup, no room) is
such a failure.
"""

import base64
import hashlib
import json
import os
import pwd
import shutil
import subprocess
import threading
import time
from collections.abc import Callable

from keel.system import dbaccounts, dbcopy, dbgtid, dbprogress
from keel.system import dbreadonly
from keel.system import dbmariadb as mariadb

FRESH_SUFFIX = ".keel-copy"
ASIDE_SUFFIX = ".keel-aside"
COPY_FILE = "copy.mbs.zst"
INFO = "mariadb_backup_binlog_info"
# the holder's own replication state, which the copy must not bring
REPLICATION_FILES = ("master.info", "multi-master.info", "relay-log.info")
# the server version that last checked the tables, which debian-start
# reads; the copy does not bring it
UPGRADE_INFO = ("mariadb_upgrade_info", "mysql_upgrade_info")
POLL = 5.0
IN_FLIGHT = 2
TRIES = 4
STOP_TIMEOUT = 300.0
START_TIMEOUT = 600.0
# the copy's unpacked files are at most this many times its compressed
# size: room is checked against the holder's data directory instead when
# it says its size
UNPACKED = 20
MARGIN = 1 << 30
# the largest copy pulled: at about 200 KiB/s (250 ms, 1 % loss), 4 GiB
# take about 6 hours, the seed's wait; a larger one takes the dump
MAX_COPY = 4 << 30
UNPACK = ("sh", "-c", 'zstd -dc -- "$1" | mbstream -x -C "$2"', "unpack")
PREPARE = ("mariadb-backup", "--prepare")
LOCAL_CLIENT = mariadb.CLIENT
# The server's options while it is closed: no TCP, and its socket in a
# directory of mode 0700 owned by mysql, so that no client but keel's
# reaches it before the accounts are locked again. The file sorts after
# the other 99-keel files and goes before the server is opened.
CLOSED = "etc/mysql/mariadb.conf.d/99-keel-seed-closed.cnf"
CLOSED_DIR = "run/keel-database-seed"
CLOSED_SOCKET = "mysqld.sock"
READ = ("--batch", "--raw", "--skip-column-names")


class Fallback(Exception):
    """Nothing changed here: seed by the client dump, and why"""


def _ask(here, at: str, body: dict) -> dict:
    from keel.mesh import vipmsg
    answer = here.say(vipmsg.COPY, at, body)
    found = json.loads(answer.decode())
    if not isinstance(found, dict):
        raise ValueError("an answer that is no object")
    return found


def requested(here, vip: str, at: str, clock: Callable[[], float],
              sleep: Callable[[float], None], wait: float) -> dict:
    """The holder's ready copy; raises Fallback"""
    from keel.mesh.memberlink import LinkError
    from keel.mesh.protocol import ProtocolError
    from keel.mesh.signing import SigningError
    from keel.mesh.vipnode import VipError
    deadline = clock() + wait
    while True:
        try:
            found = _ask(here, at, {"vip": vip, "op": "make"})
        except (LinkError, SigningError, ProtocolError, VipError,
                ValueError, UnicodeDecodeError) as e:
            raise Fallback(f"the holder at {at} makes no copy: {e}") \
                from None
        if found.get("state") == dbcopy.READY:
            if type(found.get("size")) is not int or \
                    not isinstance(found.get("sha256"), str) or \
                    not isinstance(found.get("id"), str):
                raise Fallback(f"the holder at {at} names no copy")
            return found
        if found.get("state") != dbcopy.MAKING:
            raise Fallback(f"the copy on the holder at {at} failed:"
                           f" {found.get('problem') or found.get('state')}")
        if clock() >= deadline:
            raise Fallback(f"the holder at {at} did not make its copy"
                           f" within {wait:g} s")
        sleep(POLL)


def room(directory: str, datadir: str, size: int, raw: int | None) -> str:
    """Why this node has no room for the copy and its files, or ''"""
    unpacked = raw if raw else size * UNPACKED
    need = size + unpacked + MARGIN
    try:
        found = os.statvfs(directory)
        here = os.statvfs(datadir)
    except OSError as e:
        return f"cannot read the room for the copy: {e.strerror or e}"
    if found.f_fsid == here.f_fsid:
        free = found.f_bavail * found.f_frsize
        if free < need:
            return (f"{free >> 20} MiB free; the copy and its files need"
                    f" {need >> 20} MiB")
        return ""
    if found.f_bavail * found.f_frsize < size + MARGIN or \
            here.f_bavail * here.f_frsize < unpacked + MARGIN:
        return (f"no room for the copy ({size >> 20} MiB) and its files"
                f" ({unpacked >> 20} MiB)")
    return ""


def pulled(here, vip: str, at: str, found: dict, path: str,
           tell: Callable[[int], None] | None = None) -> None:
    """The copy written to `path` and checked; raises Fallback"""
    from keel.mesh.memberlink import LinkError
    size, copy = found["size"], found["id"]
    offsets = list(range(0, size, dbcopy.PIECE))
    lock = threading.Lock()
    problems: list[str] = []
    done = [0]
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)

    def one(offset: int) -> None:
        for attempt in range(TRIES):
            try:
                answer = _ask(here, at, {"vip": vip, "op": "piece",
                                         "id": copy, "offset": offset})
                data = base64.b64decode(answer.get("data") or "",
                                        validate=True)
                want = min(dbcopy.PIECE, size - offset)
                if len(data) != want:
                    raise ValueError(f"{len(data)} bytes, not {want}")
                os.pwrite(fd, data, offset)
                with lock:
                    done[0] += len(data)
                    if tell:
                        tell(done[0])
                return
            except (LinkError, ValueError, OSError) as e:
                if attempt == TRIES - 1:
                    raise Fallback(f"the piece at {offset} of the copy did"
                                   f" not come: {e}") from None

    def worker() -> None:
        while True:
            with lock:
                if problems or not offsets:
                    return
                offset = offsets.pop(0)
            try:
                one(offset)
            except Fallback as e:
                with lock:
                    problems.append(str(e))

    try:
        threads = [threading.Thread(target=worker, daemon=True)
                   for _ in range(IN_FLIGHT)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    finally:
        os.close(fd)
    if problems:
        raise Fallback(problems[0])
    if _sha256(path) != found["sha256"]:
        raise Fallback("the copy pulled is not the copy the holder made"
                       " (SHA-256)")


def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fob:
        for block in iter(lambda: fob.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def position_of(fresh: str) -> str:
    """The GTID position of the copy, from mariadb_backup_binlog_info;
    raises Fallback

    The file names the binary log, the offset and the GTID of the last
    change. A holder that has started its binary log and logged no
    transaction yet (a new pair, keel#452) has no GTID there: the
    position is empty, and every event of its log comes after the copy,
    as with the dump (keel.system.dbseed.gtid_position)."""
    try:
        with open(os.path.join(fresh, INFO)) as fob:
            fields = fob.read().split()
    except OSError as e:
        raise Fallback(f"the copy names no binary log position:"
                       f" {e.strerror or e}") from None
    if len(fields) < 2:
        raise Fallback("the copy names no binary log position")
    position = fields[2] if len(fields) >= 3 else ""
    try:
        dbgtid.parse(position)
    except ValueError:
        raise Fallback(f"the copy names no GTID position ({position!r})") \
            from None
    return position


def unpacked(copy: str, fresh: str, runner) -> None:
    """The copy unpacked and prepared in `fresh`; raises Fallback"""
    shutil.rmtree(fresh, ignore_errors=True)
    os.mkdir(fresh, 0o700)
    problem = _run(runner, UNPACK + (copy, fresh))
    if problem:
        raise Fallback(f"the copy cannot be unpacked: {problem}")
    problem = _run(runner, PREPARE + (f"--target-dir={fresh}",))
    if problem:
        raise Fallback(f"the copy cannot be prepared: {problem}")
    for name in os.listdir(fresh):
        if name in REPLICATION_FILES or name.startswith("relay-log") or \
                name.endswith((".info",)) and name.startswith("relay"):
            os.unlink(os.path.join(fresh, name))


def accounts(runner) -> tuple[dict, str]:
    """This server's accounts, each as it would create it; or why not"""
    listed = {}
    problem = _run(runner, LOCAL_CLIENT + READ,
                   text=dbaccounts.LIST_SQL + ";\n", output=listed)
    if problem:
        return {}, f"this server's accounts could not be read ({problem})"
    found = dbaccounts.every_account(listed["stdout"])
    answer = {}
    problem = _run(runner, LOCAL_CLIENT + READ,
                   text=dbaccounts.primary_questions(found), output=answer)
    if problem:
        return {}, f"this server's accounts could not be read ({problem})"
    return dbaccounts.definitions(answer["stdout"], found)


def owned(path: str) -> None:
    """The tree owned by the server's user"""
    try:
        found = pwd.getpwnam("mysql")
    except KeyError:
        return
    for top, dirs, names in os.walk(path):
        os.chown(top, found.pw_uid, found.pw_gid)
        for name in names:
            os.lchown(os.path.join(top, name), found.pw_uid, found.pw_gid)


def _run(runner, argv, text=None, output=None) -> str:
    """'' or why the command failed; stdout in output['stdout']"""
    try:
        done = runner(argv, input=text, capture_output=True, text=True,
                      check=False)
    except OSError as e:
        return f"cannot run {argv[0]}: {e.strerror or e}"
    if output is not None:
        output["stdout"] = done.stdout or ""
    if done.returncode != 0:
        err = (done.stderr or "").strip().splitlines()
        return f"{argv[0]} exited {done.returncode}" + (
            f": {err[-1][-300:]}" if err else "")
    return ""


def recovered(datadir: str) -> str:
    """The old data directory back in place when an earlier swap was cut
    short between its two moves, where it is the only copy; why not"""
    aside = datadir + ASIDE_SUFFIX
    if os.path.isdir(aside) and not os.path.exists(datadir):
        try:
            os.rename(aside, datadir)
        except OSError as e:
            return f"cannot put {aside} back: {e.strerror or e}"
    return ""


def closed(root: str) -> str:
    """Write the closed server's options and make its socket's directory;
    the socket's path"""
    directory = os.path.join(root, CLOSED_DIR)
    os.makedirs(directory, 0o700, exist_ok=True)
    os.chmod(directory, 0o700)
    owned(directory)
    socket = os.path.join(directory, CLOSED_SOCKET)
    path = os.path.join(root, CLOSED)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w") as fob:
        fob.write("# keel: written for a physical seed (decision 0104) and"
                  " removed after it\n[mysqld]\nskip-networking\n"
                  f"socket = {socket}\n")
    os.replace(path + ".tmp", path)
    return socket


def opened(root: str) -> bool:
    """Remove the closed server's options; whether there were any"""
    try:
        os.unlink(os.path.join(root, CLOSED))
    except FileNotFoundError:
        return False
    return True


def through(socket: str, runner):
    """The runner, with each mariadb client sent to the closed socket"""
    def run(argv, *args, **kwargs):
        argv = list(argv)
        at = len(mariadb.AS_MYSQL)
        if tuple(argv[:at + 1]) == mariadb.AS_MYSQL + ("mariadb",):
            argv[at + 1:at + 1] = [f"--socket={socket}"]
        return runner(argv, *args, **kwargs)
    return run


def _units(runner, service: str | None = None) -> tuple[str, ...]:
    """The server's unit, after the socket units that run: one of those
    would start the server again on the next connection, in the middle
    of the swap (keel#110)"""
    unit = service or mariadb.service()
    return tuple(one for one in mariadb.socket_units()
                 if not _run(runner, ("systemctl", "--quiet", "is-active",
                                      one))) + (unit,)


def swapped(root: str, datadir: str, fresh: str, runner,
            service: str | None = None) -> str:
    """The copy in place of the data directory and the server started
    closed on it (closed()); any failure puts the old one back and starts
    the server open on it"""
    units = _units(runner, service)
    aside = datadir + ASIDE_SUFFIX
    problem = recovered(datadir)
    if problem:
        return problem
    shutil.rmtree(aside, ignore_errors=True)
    problem = _run(runner, ("systemctl", "stop") + units)
    if problem:
        _run(runner, ("systemctl", "start") + units)
        return f"cannot stop {' '.join(units)}: {problem}"
    try:
        os.rename(datadir, aside)
    except OSError as e:
        _run(runner, ("systemctl", "start") + units)
        return f"cannot move {datadir} aside: {e.strerror or e}"
    try:
        os.rename(fresh, datadir)
        os.chmod(datadir, os.stat(aside).st_mode & 0o7777)
        _carried(aside, datadir)
        owned(datadir)
        closed(root)
    except OSError as e:
        return _undo(root, datadir, aside, units, runner,
                     f"cannot move the copy in: {e.strerror or e}")
    # the server alone: a socket unit listens on TCP for it (keel#110)
    problem = _run(runner, ("systemctl", "start", units[-1]))
    if problem:
        return _undo(root, datadir, aside, units, runner,
                     f"the server did not start on the copy: {problem}")
    return ""


def _carried(aside: str, datadir: str) -> None:
    """This server's own UPGRADE_INFO in the copy, which mariadb-backup
    does not carry: without it debian-start checks each table again on
    a read-only server and says 'Corrupt' for each view of sys"""
    for name in UPGRADE_INFO:
        old = os.path.join(aside, name)
        if os.path.isfile(old) and not os.path.islink(old):
            shutil.copy2(old, os.path.join(datadir, name))


def reopened(root: str, units: tuple, runner) -> str:
    """The server started open again after the accounts were locked"""
    opened(root)
    problem = _run(runner, ("systemctl", "stop", units[-1]))
    if not problem:
        problem = _run(runner, ("systemctl", "start") + units)
    return problem


def _undo(root: str, datadir: str, aside: str, units: tuple, runner,
          problem: str) -> str:
    _run(runner, ("systemctl", "stop") + units)
    opened(root)
    shutil.rmtree(datadir, ignore_errors=True)
    try:
        os.rename(aside, datadir)
    except OSError:
        return problem + f"; the old data directory is at {aside}"
    _run(runner, ("systemctl", "start") + units)
    return problem + "; the old data directory is back and the server" \
        " started on it"


def seed(root: str, action, here, vip: str, at: str, history,
         runner=subprocess.run, clock: Callable[[], float] = time.monotonic,
         sleep: Callable[[float], None] = time.sleep,
         wait: float = 21600.0) -> str | None:
    """Carry out a SeedReplica by a physical copy; None on success, a
    problem after the swap began, or raises Fallback with nothing changed

    `history(position)` is (statements, problem): the statements that
    start the binary log at the copy's history (dbseed._history)."""
    what = f"database seed from [{action.host}]:{action.port}"
    datadir = os.path.join(root, dbcopy.DATADIR)
    fresh = datadir + FRESH_SUFFIX
    problem = recovered(datadir)
    if problem:
        raise Fallback(problem)
    if opened(root):
        # an earlier seed was cut short with the server closed
        _run(runner, ("systemctl", "restart", _units(runner)[-1]))
    directory = os.path.join(root, dbcopy.SPOOL,
                             dbcopy.PREFIX + "pulled")
    shutil.rmtree(directory, ignore_errors=True)
    os.makedirs(os.path.dirname(directory), exist_ok=True)
    os.mkdir(directory, 0o700)
    try:
        found = _before(root, action, here, vip, at, directory, fresh,
                        datadir, runner, clock, sleep, wait, what)
        position = position_of(fresh)
        statements, problem = history(position)
        if problem:
            raise Fallback(problem)
        mine, problem = accounts(runner)
        if problem:
            raise Fallback(problem)
    except Fallback:
        shutil.rmtree(fresh, ignore_errors=True)
        raise
    finally:
        shutil.rmtree(directory, ignore_errors=True)
    from keel.mesh.memberlink import LinkError
    from keel.mesh.signing import SigningError
    from keel.mesh.vipnode import VipError
    try:
        _ask(here, at, {"vip": vip, "op": "done", "id": found["id"]})
    except (LinkError, SigningError, VipError, ValueError):
        # the holder removes it EXPIRE seconds after its last piece
        pass
    problem = dbprogress.watched(
        root, what, "the swap of the data directory",
        lambda: swapped(root, datadir, fresh, runner))
    if problem:
        return f"the copy of [{action.host}]:{action.port}: {problem}"
    units = _units(runner)
    socket = os.path.join(root, CLOSED_DIR, CLOSED_SOCKET)
    problem = _after(root, action, mine, position, statements,
                     through(socket, runner))
    if not problem:
        problem = reopened(root, units, runner)
        if problem:
            problem = f"the server did not start open on the copy:" \
                f" {problem}"
    if problem:
        # this server's own accounts are only in `mine`: the old data
        # directory goes back, with them, rather than a copy without
        return _undo(root, datadir, datadir + ASIDE_SUFFIX, units,
                     runner, problem)
    shutil.rmtree(datadir + ASIDE_SUFFIX, ignore_errors=True)
    return None


def _before(root, action, here, vip, at, directory, fresh, datadir,
            runner, clock, sleep, wait, what) -> dict:
    holder: dict = {}
    # this node prepares the copy with its own mariadb-backup, and its
    # server opens it: both must be the holder's server version
    mine, problem = dbcopy.versions(runner)
    if problem:
        raise Fallback(problem)

    def ask() -> str:
        holder.update(requested(here, vip, at, clock, sleep, wait))
        return ""

    _watched(root, what, "the copy on the holder", ask)
    if holder.get("server") != mine:
        raise Fallback(f"the holder's server is {holder.get('server')},"
                       f" this one {mine}: a physical copy needs the"
                       " same version")
    if holder["size"] > MAX_COPY:
        raise Fallback(f"the copy is {holder['size'] >> 20} MiB, more than"
                       f" {MAX_COPY >> 20} MiB the link can carry in the"
                       " seed's wait")
    problem = room(directory, datadir, holder["size"], holder.get("raw"))
    if problem:
        raise Fallback(problem)
    copy = os.path.join(directory, COPY_FILE)
    _watched(root, what, f"the pull of the copy ({holder['size']} bytes)",
             lambda: pulled(here, vip, at, holder, copy) or "",
             written=copy)
    _watched(root, what, "the unpack and prepare of the copy",
             lambda: unpacked(copy, fresh, runner) or "")
    return holder


def _watched(root, what, step, call, written=None) -> None:
    """dbprogress.watched, with a Fallback raised again as itself"""
    caught: list[Fallback] = []

    def guarded() -> str:
        try:
            return call()
        except Fallback as e:
            caught.append(e)
            return str(e)

    problem = dbprogress.watched(root, what, step, guarded, written=written)
    if caught:
        raise caught[0]
    if problem:
        raise Fallback(problem)


def _after(root, action, mine, position, statements, runner) -> str | None:
    where = f"[{action.host}]:{action.port}"
    copied, problem = accounts(runner)
    if problem:
        return f"the copy of {where} was in place, but {problem}"
    text = dbaccounts.kept_after_copy(mine, copied)
    start = mariadb.replicate_from(action.host, action.port,
                                   action.password, position, action.tls)
    problem = _run(runner, LOCAL_CLIENT,
                   text=mariadb.NO_BINLOG + text + statements + start.text)
    if problem:
        return f"the copy of {where} was in place, but replication did" \
            f" not start: {problem}"
    problem = dbreadonly.lock(root, runner)
    if problem:
        return f"the copy of {where} was in place, but its accounts" \
            f" could not be locked: {problem}"
    return None
