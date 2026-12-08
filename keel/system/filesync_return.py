# Copyright (c) 2026 KeelLinux maintainers
"""An old primary gives back only what the primary lacks (keel#383)

Syncthing is asynchronous: a primary that stops or fails can hold files
that it acknowledged and that the other member did not get yet. When
that node joins again as the replica, its folders receive only, and
syncthing never sends the local changes of such a folder (0050, section
7). keel gives them back, and **only adds**: nothing the primary holds is
ever replaced or deleted by the old primary (the real test of
2026-12-07: after a disk failure, the old primary's last uploads were
empty, and syncthing's own conflict rule let them replace 121 good copies
on the new primary).

The send-back runs in three phases, one step of each per follow, each
step bounded (no call waits on a folder that is pulling), with the phase
in RETURNING_MARK:

1. **hold**: the folders receive only. Once each is idle, every file the
   folder reports as a local change (receiveOnlyChangedFiles) is moved
   into `.stversions/keel-returned-<time>/` of its folder (syncthing
   never syncs .stversions), and the local changes are reverted, so the
   folder holds the primary's files and nothing else;
2. **restore**: once each folder is idle again, each held file is
   compared with what is there now:
   - not there, and the primary has no such file (no global entry, or
     one that only this node's hold and revert deleted): it is copied
     back, as a new file;
   - there, with other content: it is copied back beside it as a
     conflict copy, `NAME.sync-conflict-<time>-KEELRET.EXT`; the
     primary's file stays;
   - the same content, deleted by the primary (a deleted global entry
     that another device changed last), or empty (0 bytes: a file
     a crash truncated) or not a regular file: it is not given back;
   every held file stays in .stversions, so nothing is lost;
3. **send**: the folders send and receive (the state RETURNING) until the
   primary lacks none of the files given back; then they receive only
   again, DIRECTION says replica, and the counts are said and alerted.

Until it is done the pending mark stays and the database watch follows
again each 30 s; after LIMIT one alert says so, and it goes on.
"""

import filecmp
import json
import os
import re
import shutil
import time
from collections.abc import Callable
from datetime import datetime, timezone

from keel.system import filesync_api as api
from keel.system import filesync_io as io

INLINE_WAIT = 10.0
POLL = 0.5
LIMIT = 120
CHECK = "filesync-send-back"
HOLD = "keel-returned-"
VERSIONS = ".stversions"
SUFFIX = "KEELRET"
PER_PAGE = 1000
PHASES = ("hold", "revert", "restore", "check", "send")
# the longest one scan call is waited for
SCAN_WAIT = 5
SENT_TITLE = "an old primary gave its files back to the primary"
SENT_TEXT = (
    "{host}: this node was the primary and joined again as the replica."
    " Of its {held} local file change(s), {added} file(s) the primary did"
    " not have went to it, and {conflicts} file(s) with other content went"
    " beside the primary's as .sync-conflict-...-{suffix} copies; {skipped}"
    " were not given back (the same content, deleted by the primary, or"
    " empty). Nothing on the primary was replaced. Every held file is kept"
    " in {where} (keel#383)."
)
LATE_TITLE = "an old primary could not give its files back"
LATE_TEXT = (
    "{host}: this node was the primary and joined again as the replica."
    " After {limit} s its send-back is still in the phase {phase} ({why})."
    " keel goes on trying each 30 s; the held files are in .stversions of"
    " each replicated folder."
)
Deliver = Callable[[str, str, str, str], bool]


class Waiting(Exception):
    """A step cannot go on yet; the reason"""


def was_primary(root: str) -> bool:
    """Whether the last direction this node set was the primary's"""
    return io.folder_state(root) in (io.PRIMARY, io.RETURNING) or \
        io.read(root, io.DIRECTION) == io.PRIMARY


def mark(root: str) -> dict:
    try:
        found = json.loads(io.read(root, io.RETURNING_MARK) or "{}")
        return found if isinstance(found, dict) else {}
    except ValueError:
        return {}


def phase(root: str) -> str:
    """The phase of a send-back under way: hold when none began"""
    found = mark(root).get("phase")
    return found if found in PHASES else "hold"


def _save(root: str, value: dict) -> None:
    io.write(root, io.RETURNING_MARK, json.dumps(value) + "\n",
             io.SECRET_MODE, private_dir=True)


def _status(key: str, path: str) -> dict:
    found = api.request(key, "GET",
                        f"/rest/db/status?folder={io.folder_id(path)}")
    if not isinstance(found, dict):
        raise api.ApiError(f"folder {path}: no status")
    return found


def idle(key: str, paths: tuple[str, ...], seconds: float,
         clock: Callable[[], float] = time.monotonic,
         sleep: Callable[[float], None] = time.sleep) -> str:
    """'' once every folder is idle (it pulls nothing now), else why not after
    `seconds`. It reads the status only: a scan or a pull is never waited
    on by a blocking call (keel#383, D2)"""
    deadline = clock() + seconds
    while True:
        why = ""
        for path in paths:
            try:
                status = _status(key, path)
            except api.ApiError as e:
                # no answer is no state to wait for: the next follow
                return str(e)
            # idle: it pulls nothing now. A needed file that no device
            # can give (its data was lost) never comes, and never blocks
            if status.get("state") != "idle":
                why = (f"{path}: {status.get('state') or 'unknown'},"
                       f" needFiles {int(status.get('needFiles') or 0)}")
                break
        if not why or clock() >= deadline:
            return why
        sleep(POLL)


def local_changes(key: str, path: str, deleted: bool = False
                  ) -> list[str]:
    """The regular files the folder reports as local changes; with
    `deleted`, every entry, a deletion as "-NAME" """
    names: list[str] = []
    page = 1
    while True:
        found = api.request(
            key, "GET", f"/rest/db/localchanged?folder={io.folder_id(path)}"
            f"&page={page}&perpage={PER_PAGE}")
        files = (found or {}).get("files") if isinstance(found, dict) \
            else None
        if not isinstance(files, list):
            raise api.ApiError(f"folder {path}: no list of local changes")
        for one in files:
            if not isinstance(one, dict):
                continue
            name = str(one.get("name") or "")
            if deleted:
                names.append(("-" if one.get("deleted") else "") + name)
            elif not one.get("deleted") and \
                    str(one.get("type") or "").endswith("FILE") and \
                    _safe(name):
                names.append(name)
        if len(files) < PER_PAGE:
            return names
        page += 1


def rescan(key: str, paths: tuple[str, ...]) -> None:
    """A scan asked for, waited for a short time only: a folder that
    pulls answers late, and the status says when it is idle"""
    for path in paths:
        try:
            api.scan(key, path, timeout=SCAN_WAIT)
        except api.ApiError:
            pass


def revert(key: str, paths: tuple[str, ...]) -> None:
    for path in paths:
        api.request(key, "POST",
                    f"/rest/db/revert?folder={io.folder_id(path)}")


def _safe(name: str) -> bool:
    """A relative name inside the folder, never out of it"""
    return bool(name) and not name.startswith("/") and \
        ".." not in name.split("/") and \
        name.split("/")[0] != VERSIONS


def make_dirs(path: str) -> None:
    """The directories of `path` that are not there, each made with the
    owner of the nearest directory that is. keel runs as root and
    syncthing as its own user: a .stversions that root made is a
    directory syncthing cannot write, so its versioner could not keep a
    file that the primary deleted or replaced, and the replica never
    took that deletion (a pull error, the CI run of keel PR 398)"""
    missing = []
    here = os.path.abspath(path)
    while not os.path.isdir(here):
        missing.append(here)
        parent = os.path.dirname(here)
        if parent == here:
            break
        here = parent
    info = os.stat(here)
    for one in reversed(missing):
        try:
            os.mkdir(one, 0o755)
        except FileExistsError:
            continue
        os.chown(one, info.st_uid, info.st_gid)


def hold(root: str, key: str, paths: tuple[str, ...],
         clock: Callable[[], float] = time.time) -> dict:
    """Phase 1: every local change moved into .stversions, then the
    local changes reverted. The mark names the held files"""
    stamp = datetime.fromtimestamp(clock(), timezone.utc).strftime(
        "%Y%m%d-%H%M%S")
    held: dict[str, list[str]] = {}
    for path in paths:
        names = local_changes(key, path)
        top = os.path.join(root, path.lstrip("/"))
        into = os.path.join(top, VERSIONS, HOLD + stamp)
        moved = []
        for name in names:
            source = os.path.join(top, name)
            if os.path.islink(source) or not os.path.isfile(source):
                continue
            target = os.path.join(into, name)
            make_dirs(os.path.dirname(target))
            os.rename(source, target)
            moved.append(name)
        held[path] = moved
    rescan(key, paths)
    return {"began": clock(), "phase": "revert", "stamp": stamp,
            "held": held, "alerted": False}


def _global(key: str, path: str, name: str) -> dict | None:
    """The primary's entry of a file; None when it has none"""
    try:
        found = api.request(key, "GET", f"/rest/db/file?folder="
                            f"{io.folder_id(path)}&file={name}")
    except api.ApiError as e:
        if e.status == 404:
            return None
        raise
    entry = (found or {}).get("global") if isinstance(found, dict) else None
    if not isinstance(entry, dict):
        return None
    return dict(entry, availability=found.get("availability") or [])


def _available(entry: dict) -> bool:
    """Whether some device holds the global version of an entry"""
    return any(isinstance(one, dict) and one.get("id")
               for one in entry.get("availability") or [])


def _has(entry: dict | None, device: str) -> bool:
    """Whether `device` holds the global version of an entry"""
    return entry is not None and not entry.get("deleted") and any(
        isinstance(one, dict) and one.get("id") == device
        for one in entry.get("availability") or [])


def conflict_name(name: str, stamp: str) -> str:
    """NAME.sync-conflict-<time>-KEELRET.EXT, syncthing's own shape"""
    head, _, tail = name.rpartition("/")
    stem, dot, ext = tail.partition(".") if not tail.startswith(".") \
        else (tail, "", "")
    made = f"{stem}.sync-conflict-{stamp}-{SUFFIX}" + (
        f".{ext}" if dot else "")
    return f"{head}/{made}" if head else made


def _copy(source: str, target: str) -> None:
    """A copy that keeps the mode, the times and the owner; written to a
    new name first, so a reader never sees half of it"""
    make_dirs(os.path.dirname(target))
    tmp = f"{target}.keel-returned.tmp"
    shutil.copy2(source, tmp)
    info = os.stat(source)
    os.chown(tmp, info.st_uid, info.st_gid)
    os.rename(tmp, target)


def restore(root: str, key: str, paths: tuple[str, ...], found: dict
            ) -> dict:
    """Phase 2: what the primary lacks is copied back; a file with other
    content goes beside the primary's; nothing replaces a file. Waiting
    while a reverted file is still to come from the primary"""
    stamp = found["stamp"]
    # syncthing names who changed an entry by the short device ID
    mine = (io.read(root, io.DEVICE_FILE) or "")[:7]
    counts = {"added": 0, "conflicts": 0, "skipped": 0}
    plan: list[tuple[str, str]] = []
    for path, names in (found.get("held") or {}).items():
        top = os.path.join(root, path.lstrip("/"))
        into = os.path.join(top, VERSIONS, HOLD + stamp)
        for name in names:
            kept = os.path.join(into, name)
            here = os.path.join(top, name)
            if os.path.islink(kept) or not os.path.isfile(kept) or \
                    os.path.getsize(kept) == 0:
                counts["skipped"] += 1
                continue
            if os.path.lexists(here):
                if os.path.isfile(here) and not os.path.islink(here) and \
                        filecmp.cmp(kept, here, shallow=False):
                    counts["skipped"] += 1
                    continue
                plan.append((kept, os.path.join(
                    top, conflict_name(name, stamp))))
                counts["conflicts"] += 1
                continue
            entry = _global(key, path, name)
            if entry is not None and entry.get("deleted"):
                if str(entry.get("modifiedBy") or "") != mine:
                    # the primary deleted it: never brought back
                    counts["skipped"] += 1
                    continue
                # deleted only by this node's own hold and revert
                entry = None
            if entry is not None and _available(entry):
                raise Waiting(f"{path}/{name}: the primary's copy is still"
                              " to come")
            plan.append((kept, here))
            counts["added"] += 1
    for source, target in plan:
        if not os.path.lexists(target):
            _copy(source, target)
    targets = {path: [] for path in found.get("held") or {}}
    for _, target in plan:
        for path in targets:
            top = os.path.join(root, path.lstrip("/")) + "/"
            if target.startswith(top):
                targets[path].append(target[len(top):])
    return dict(found, phase="check", targets=targets, **counts)


def unexpected(key: str, paths: tuple[str, ...], found: dict) -> str:
    """'' when the only local changes are the files given back (new
    files, never a deletion or a change of the primary's), else what
    else is there"""
    for path in paths:
        allowed = set((found.get("targets") or {}).get(path) or ())
        extra = [one for one in local_changes(key, path, deleted=True)
                 if one not in allowed]
        if extra:
            return f"{path}: other local changes: {', '.join(extra[:5])}"
    return ""


def clean(key: str, paths: tuple[str, ...]) -> str:
    """'' when no folder holds a local change"""
    for path in paths:
        changed = int(_status(key, path).get("receiveOnlyChangedFiles")
                      or 0)
        if changed:
            return f"{path}: {changed} local change(s) left"
    return ""


def sent(key: str, paths: tuple[str, ...], peer: str, found: dict) -> str:
    """'' once the primary holds every file given back (its device is in
    the availability of each one's global version) and lacks nothing
    else of this node's folders, else why. The completion alone is not
    enough: it said 0 before a copied file was in this node's index
    (the real test of 2026-12-07)"""
    for path in paths:
        lacking = api.lacks(api.completion(key, path, peer))
        if lacking is None:
            return "the primary is not connected"
        if lacking:
            return f"{path}: the primary lacks {lacking} item(s)"
        for name in (found.get("targets") or {}).get(path) or ():
            if not _has(_global(key, path, name), peer):
                return f"{path}/{name}: not on the primary yet"
    return ""


def finished(root: str, found: dict, say: Callable[[str], None],
             deliver: Deliver) -> None:
    """Done: DIRECTION says replica, the mark goes, the counts are said,
    and alerted when a file was held"""
    io.write(root, io.DIRECTION, io.REPLICA + "\n", io.SECRET_MODE,
             private_dir=True)
    io.remove(root, io.RETURNING_MARK)
    held = sum(len(one) for one in (found.get("held") or {}).values())
    added, conflicts = int(found.get("added") or 0), \
        int(found.get("conflicts") or 0)
    skipped = int(found.get("skipped") or 0)
    say(f"syncthing: the send-back is done: {held} local change(s) held,"
        f" {added} given back, {conflicts} as conflict copies, {skipped}"
        " not given back")
    if not held:
        return
    deliver(SENT_TITLE, SENT_TEXT.format(
        host=os.uname().nodename, held=held, added=added,
        conflicts=conflicts, skipped=skipped, suffix=SUFFIX,
        where=f"{VERSIONS}/{HOLD}{found.get('stamp')}"), CHECK,
        "critical" if conflicts else "warn")


def overdue(root: str, why: str, say: Callable[[str], None],
            deliver: Deliver, clock: Callable[[], float] = time.time
            ) -> None:
    """Not done yet: said; past LIMIT, one alert, kept in the mark only
    once a channel took it"""
    found = mark(root)
    began = float(found.get("began") or clock())
    if not found.get("began"):
        found = dict(found, began=began)
        _save(root, found)
    say(f"syncthing: the send-back goes on (phase {phase(root)}): {why}")
    if found.get("alerted") or clock() - began < LIMIT:
        return
    if deliver(LATE_TITLE, LATE_TEXT.format(
            host=os.uname().nodename, limit=LIMIT, phase=phase(root),
            why=why), CHECK, "critical"):
        _save(root, dict(found, alerted=True))


def run(root: str, paths: tuple[str, ...], key: str, peer: str,
        settle: Callable[[str], None], say: Callable[[str], None],
        deliver: Deliver,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep) -> bool:
    """As far as the send-back goes in one follow, within INLINE_WAIT;
    True once it is done and the folders receive only. `settle(state)`
    sets the folders' direction"""
    deadline = clock() + INLINE_WAIT
    try:
        found = mark(root)
        left = lambda: max(0.0, deadline - clock())  # noqa: E731

        def settled() -> None:
            why = idle(key, paths, left(), clock, sleep)
            if why:
                raise Waiting(why)
        if phase(root) == "hold":
            settled()
            found = hold(root, key, paths)
            _save(root, found)
        if found.get("phase") == "revert":
            # the moves are in the index once the folder is idle
            settled()
            revert(key, paths)
            found = dict(found, phase="restore")
            _save(root, found)
        if found.get("phase") == "restore":
            settled()
            why = clean(key, paths)
            if why:
                revert(key, paths)
                raise Waiting(why)
            found = restore(root, key, paths, found)
            _save(root, found)
            rescan(key, paths)
        if found.get("phase") == "check":
            settled()
            why = unexpected(key, paths, found)
            if why:
                # never sent: back to the primary's files, and again
                revert(key, paths)
                _save(root, dict(found, phase="restore"))
                raise Waiting(why)
            found = dict(found, phase="send")
            _save(root, found)
            io.write(root, io.STATE_FILE, io.RETURNING + "\n",
                     io.SECRET_MODE, private_dir=True)
            settle(io.RETURNING)
        while True:
            why = sent(key, paths, peer, found)
            if not why:
                break
            if clock() >= deadline:
                raise Waiting(why)
            sleep(POLL)
    except Waiting as e:
        overdue(root, str(e), say, deliver)
        return False
    except (api.ApiError, OSError) as e:
        overdue(root, f"error: {e}", say, deliver)
        return False
    io.write(root, io.STATE_FILE, io.REPLICA + "\n", io.SECRET_MODE,
             private_dir=True)
    settle(io.REPLICA)
    finished(root, found, say, deliver)
    return True
