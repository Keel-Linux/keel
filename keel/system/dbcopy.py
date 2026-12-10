# Copyright (c) 2026 KeelLinux maintainers
"""A physical copy of a MariaDB holder, made on the holder (decision 0104)

The client dump of keel.system.dbseed costs about 12 round trips for
each table across the link, and its load about nine fsyncs for each
table: on 2026-12-09 the first pairing of a Nextcloud replica (139
tables) took 504 s to dump at 253 ms and 580 s to load on a busy disk.
A physical copy costs neither. The holder makes it here, with
`mariadb-backup --backup --stream=mbstream` compressed by zstd, into a
directory of mode 0700 under /var/lib/keel/database; the other member of the pair
pulls it in pieces over the members' channel (keel.mesh.vipserve), and
keel.system.dbcopyseed puts it in place on the replica.

One copy for each VIP at a time. Its state is on disk (`copy.json`
beside the file), so a restart of the members' channel finds it. A copy
is removed when the replica says it has it, or EXPIRE seconds after it
was made, whichever comes first.
"""

import base64
import hashlib
import json
import re
import os
import shutil
import stat
import subprocess
import threading
import time
from collections.abc import Callable

# under keel's database state, which only root reaches (0700): a name in
# /var/tmp could be made first by any local user, with a copy of theirs
SPOOL = "var/lib/keel/database"
PREFIX = "copy-"
FILE = "copy.mbs.zst"
STATE = "copy.json"
# a piece in one answer of the members' channel: its base64 inside the
# JSON answer stays under the channel's MAX_BODY (512 KiB), and that
# answer in base64 again under the bridge's MAX_MESSAGE (768 KiB). Each
# exchange is a TCP connection of its own, so a piece pays slow start:
# at 250 ms, 256 KiB pieces give about 200 to 285 KiB/s, 32 KiB pieces
# about 60 KiB/s (decision 0104)
PIECE = 262144
# a ready copy is removed this long after it was made ready or after
# the last piece it gave, whichever is later
EXPIRE = 3600.0
# the longest the holder's copy may take
MAKE_WAIT = 21600.0
BACKUP = ("mariadb-backup", "--backup", "--stream=mbstream", "--user=root")
DATADIR = "var/lib/mysql"
# the room the holder keeps free beside the copy, over the size of its
# data directory, which bounds the compressed copy
SPARE = 1 << 30
COMPRESS = ("zstd", "-q", "-3", "-T0", "-c")
TOOL = "mariadb-backup"
TOOL_VERSION = (TOOL, "--version")
SERVER_VERSION = ("--execute", "SELECT VERSION()")
_VERSION = re.compile(r"(\d+\.\d+\.\d+)-MariaDB")

MAKING, READY, FAILED = "making", "ready", "failed"

_LOCK = threading.Lock()


class CopyError(Exception):
    """No copy can be made or given, and why"""


def _alive(pid: object) -> bool:
    if type(pid) is not int or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _used(path: str) -> int:
    total = 0
    for top, _, names in os.walk(path):
        for name in names:
            try:
                total += os.lstat(os.path.join(top, name)).st_size
            except OSError:
                pass
    return total


def room(root: str) -> str:
    """Why this node has no room for a copy, or an empty string"""
    spool = os.path.join(root, SPOOL)
    need = _used(os.path.join(root, DATADIR)) + SPARE
    try:
        found = os.statvfs(spool)
    except OSError as e:
        return f"cannot read the room in {spool}: {e.strerror or e}"
    free = found.f_bavail * found.f_frsize
    if free < need:
        return (f"{spool} has {free >> 20} MiB free; a copy of this"
                f" database needs up to {need >> 20} MiB")
    return ""


def _tag(vip: str) -> str:
    return hashlib.sha256(vip.encode()).hexdigest()[:16]


def directory(root: str, vip: str) -> str:
    return os.path.join(root, SPOOL, PREFIX + _tag(vip))


def _state_path(root: str, vip: str) -> str:
    return os.path.join(directory(root, vip), STATE)


def trusted(path: str) -> bool:
    """A real directory of this process's user, mode 0700, no link"""
    try:
        found = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(found.st_mode) and found.st_uid == os.getuid() \
        and stat.S_IMODE(found.st_mode) == 0o700


def state(root: str, vip: str) -> dict | None:
    """The copy of `vip` on this node as copy.json says, or None; None
    too in a directory this node did not make as it makes them"""
    if not trusted(directory(root, vip)):
        return None
    try:
        with open(_state_path(root, vip)) as fob:
            found = json.load(fob)
    except (OSError, ValueError):
        return None
    return found if isinstance(found, dict) else None


def _write_state(root: str, vip: str, found: dict) -> None:
    path = _state_path(root, vip)
    part = f"{path}.part"
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fob:
        json.dump(found, fob, sort_keys=True)
    os.replace(part, path)


def remove(root: str, vip: str) -> None:
    path = directory(root, vip)
    if os.path.islink(path):
        os.unlink(path)
    else:
        shutil.rmtree(path, ignore_errors=True)


def available(which: Callable[[str], str | None] = shutil.which) -> bool:
    """Whether this node can make or restore a physical copy"""
    return which(TOOL) is not None and which("zstd") is not None


def version_of(text: str) -> str | None:
    """The MariaDB version X.Y.Z in a version line, or None"""
    found = _VERSION.search(text or "")
    return found.group(1) if found else None


def versions(runner=subprocess.run) -> tuple[str, str]:
    """The version of the running server, or why there is no physical
    copy here: mariadb-backup copies and prepares only the files of its
    own server version, and after a partial upgrade (the server 11.8.6,
    mariadb-backup 11.8.9) the tool and the running server differ"""
    from keel.system import dbmariadb as mariadb
    answers = []
    for argv in (TOOL_VERSION, mariadb.QUIET_CLIENT + SERVER_VERSION):
        try:
            done = runner(list(argv), capture_output=True, text=True,
                          check=False, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as e:
            return "", f"cannot run {argv[0]}: {e}"
        # mariadb-backup writes its version line to stderr, the client
        # its answer to stdout: both are read (keel#440)
        version = version_of(f"{done.stdout or ''}\n{done.stderr or ''}") \
            if done.returncode == 0 else None
        if version is None:
            return "", f"no MariaDB version from {' '.join(argv[-2:])}"
        answers.append(version)
    tool, server = answers
    if tool != server:
        return "", (f"{TOOL} is {tool} and the running server {server}:"
                    " a physical copy needs both the same")
    return server, ""


def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fob:
        for block in iter(lambda: fob.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _pipeline(target: str, out: str) -> str:
    """mariadb-backup piped to zstd into `out`; why it failed, or ''"""
    with open(out, "wb") as sink, \
            open(os.path.join(os.path.dirname(out), "backup.log"),
                 "wb") as log:
        backup = subprocess.Popen(
            BACKUP + (f"--target-dir={target}",), stdout=subprocess.PIPE,
            stderr=log)
        squeeze = subprocess.Popen(COMPRESS, stdin=backup.stdout,
                                   stdout=sink, stderr=subprocess.PIPE)
        backup.stdout.close()
        try:
            _, err = squeeze.communicate(timeout=MAKE_WAIT)
            code = backup.wait(timeout=60)
        except subprocess.TimeoutExpired:
            backup.kill()
            squeeze.kill()
            return f"the copy did not end within {MAKE_WAIT:g} s"
    # the compressor first: when it stops, the copy's next write breaks
    # the pipe, and that exit says nothing of why
    if squeeze.returncode != 0:
        return f"zstd exited {squeeze.returncode}: " + \
            err.decode(errors="replace").strip()[-200:]
    if code != 0:
        return f"{TOOL} exited {code}: {_last(os.path.dirname(out))}"
    return ""


def _last(where: str) -> str:
    try:
        with open(os.path.join(where, "backup.log"), "rb") as fob:
            lines = fob.read().decode(errors="replace").strip().splitlines()
    except OSError:
        return "no log"
    return (lines or ["no log"])[-1][-300:]


def _make(root: str, vip: str, copy: str, make: Callable[[str, str], str],
          tell: Callable[[str], None]) -> None:
    where = directory(root, vip)
    out = os.path.join(where, FILE)
    began = time.monotonic()
    try:
        problem = make(os.path.join(where, "work"), out)
    except OSError as e:
        problem = f"cannot run {TOOL}: {e.strerror or e}"
    shutil.rmtree(os.path.join(where, "work"), ignore_errors=True)
    found = state(root, vip) or {}
    if found.get("id") != copy:
        return
    if problem:
        found.update(state=FAILED, problem=problem)
        tell(f"vip {vip}: the copy of the database failed: {problem}")
    else:
        found.update(state=READY, size=os.path.getsize(out),
                     sha256=_sha256(out),
                     raw=_used(os.path.join(root, DATADIR)))
        tell(f"vip {vip}: the copy of the database is ready, "
             f"{found['size']} bytes in {time.monotonic() - began:.0f} s")
    _write_state(root, vip, found)


def _stale(root: str, vip: str, found: dict, now: float) -> bool:
    """A failed copy, one whose maker is gone, or a ready one unused for
    EXPIRE seconds"""
    if found.get("state") == FAILED:
        return True
    if found.get("state") == MAKING:
        return not _alive(found.get("pid"))
    try:
        touched = os.stat(_state_path(root, vip)).st_mtime
    except OSError:
        return True
    return now - touched > EXPIRE


def start(root: str, vip: str, asker: str,
          tell: Callable[[str], None],
          make: Callable[[str, str], str] = _pipeline,
          clock: Callable[[], float] = time.time,
          spawn: Callable[[Callable[[], None]], None] | None = None) -> dict:
    """The copy of `vip` for `asker`: the one in work or ready, else a new
    one started in the background. A failed or expired copy is removed
    first. What copy.json says, without the problem's path"""
    with _LOCK:
        found = state(root, vip)
        if found and _stale(root, vip, found, clock()):
            remove(root, vip)
            found = None
        if found:
            return found
        os.makedirs(os.path.join(root, SPOOL), mode=0o700, exist_ok=True)
        problem = room(root)
        if problem:
            raise CopyError(problem)
        where = directory(root, vip)
        # a directory with no state that counts: an earlier copy cut
        # short, or one this node did not make
        remove(root, vip)
        os.mkdir(where, 0o700)
        os.chmod(where, 0o700)
        copy = hashlib.sha256(os.urandom(16)).hexdigest()[:16]
        found = {"id": copy, "state": MAKING, "made": clock(),
                 "asker": asker, "vip": vip, "pid": os.getpid()}
        _write_state(root, vip, found)
    tell(f"vip {vip}: a copy of the database for {asker} is made")
    job = (lambda: _make(root, vip, copy, make, tell))
    if spawn is None:
        threading.Thread(target=job, daemon=True).start()
    else:
        spawn(job)
    return found


def piece(root: str, vip: str, copy: str, offset: int) -> bytes:
    """PIECE bytes of the ready copy `copy` from `offset`; CopyError"""
    found = state(root, vip)
    if not found or found.get("id") != copy:
        raise CopyError("this node holds no such copy")
    if found.get("state") != READY:
        raise CopyError(f"the copy is {found.get('state')}")
    if not 0 <= offset <= int(found["size"]):
        raise CopyError("the offset is outside the copy")
    with open(os.path.join(directory(root, vip), FILE), "rb") as fob:
        fob.seek(offset)
        data = fob.read(PIECE)
    # the last use of the copy, which its expiry counts from
    os.utime(_state_path(root, vip))
    return data


def done(root: str, vip: str, copy: str) -> bool:
    """The copy removed when it is `copy`; whether it was"""
    found = state(root, vip)
    if not found or found.get("id") != copy:
        return False
    remove(root, vip)
    return True


def encoded(data: bytes) -> str:
    return base64.b64encode(data).decode()
