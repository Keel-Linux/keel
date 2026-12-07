# Copyright (c) 2026 KeelLinux maintainers
"""A planned stop of the primary waits for the replica's files (keel#383)

The database of a pair is semi-synchronous, its files are not: at a
planned stop of the primary the replica can lack files whose rows it
has. Each planned move therefore waits, with a limit, until the replica
has every file of the primary:

- **a shutdown or a reboot of the primary**: keel-file-hold.service
  runs `keel database hold-files` when it stops. It stops after the web
  server and PHP (so no new write is taken) and before the VIP's
  controller, syncthing and the overlay (so the VIP and the lease stay
  here and syncthing can still send). It holds until the replica lacks
  nothing (`drain`), up to HOLD_LIMIT; the lease ends after that, and
  the replica claims with every file;
- **keel vip promote and keel database promote** on the replica: before
  the holder is asked to release, the replica waits until it needs no
  file (`caught_up`), up to PROMOTE_LIMIT, while the holder still
  serves; then the holder, once its database takes no write, drains
  what is left, up to RELEASE_LIMIT (the release must answer within the
  members' channel's timeout). What still misses after that is sent
  back when the old holder joins as the replica
  (keel.system.filesync_return).

`drain` reads the replica's completion as the primary sees it, after a
scan, so a file the watcher did not report yet counts too; a replica
that is not connected is not complete. When a limit passes, the move
goes on and one alert says so.
"""

import os
import subprocess
import time
from collections.abc import Callable

from keel.system import filesync_api as api
from keel.system import filesync_io as io

HOLD_LIMIT = 120
PROMOTE_LIMIT = 120
RELEASE_LIMIT = 8
POLL = 0.5
# the longest one scan call is waited for; a scan goes on after it
SCAN_WAIT = 10
CHECK = "filesync-hold"
TITLE = "a planned move went on before the replica had every file"
TEXT = (
    "{host}: {what}: after {limit} s the replica still lacks {lacking}"
    " file change(s) of the primary ({why}). The move went on. Files that"
    " the new primary lacks come back when the old primary joins as the"
    " replica (keel#383); keel diff shows the counters."
)
Deliver = Callable[[str, str, str, str], bool]


def paths_of(root: str, doc: dict) -> tuple[str, ...]:
    """The replicated paths of this node; () where it replicates none"""
    from keel.system import filesync
    try:
        resolved = filesync._resolved(root, doc)
        if not filesync.applies(doc, resolved):
            return ()
        return filesync.effective_paths(resolved.application.item,
                                        filesync._mode(doc))
    except Exception:  # noqa: BLE001 - a node that cannot tell holds nothing
        return ()


def _lacking(key: str, paths: tuple[str, ...], peer: str
             ) -> tuple[int | None, str]:
    total = 0
    for path in paths:
        lacking = api.lacks(api.completion(key, path, peer))
        if lacking is None:
            return None, "the replica is not connected"
        total += lacking
    return total, ""


def _needing(key: str, paths: tuple[str, ...]) -> tuple[int | None, str]:
    total = 0
    for path in paths:
        status = api.request(key, "GET",
                             f"/rest/db/status?folder={io.folder_id(path)}")
        if not isinstance(status, dict):
            return None, "no folder status"
        total += int(status.get("needFiles") or 0)
    return total, ""


def _until_zero(read: Callable[[], tuple[int | None, str]], seconds: float,
                clock: Callable[[], float], sleep: Callable[[float], None]
                ) -> tuple[int | None, str]:
    deadline = clock() + seconds
    while True:
        try:
            left, why = read()
        except api.ApiError as e:
            if e.status is None:
                # syncthing gives no answer: nothing to wait for
                return None, str(e)
            left, why = None, str(e)
        if left == 0 or clock() >= deadline:
            return left, why
        sleep(POLL)


def drain(root: str, doc: dict, limit: float, say: Callable[[str], None],
          clock: Callable[[], float] = time.monotonic,
          sleep: Callable[[float], None] = time.sleep
          ) -> tuple[int | None, str]:
    """On the primary: a scan, then wait until the replica lacks none of
    its files, up to `limit`. (0, "") at once on a node that is not the
    primary or replicates nothing"""
    paths = paths_of(root, doc)
    if not paths or io.folder_state(root) != io.PRIMARY:
        return 0, ""
    key, peer = api.key_of(root), io.read(root, io.PEER_FILE)
    if not key or not peer:
        return None, "no API key or no peer device"
    began = clock()
    for path in paths:
        try:
            api.scan(key, path, timeout=SCAN_WAIT)
        except api.ApiError as e:
            # a scan that takes longer goes on in syncthing; the
            # completion read below waits for what it finds
            say(f"syncthing: the scan of {path} goes on: {e}")
    left, why = _until_zero(lambda: _lacking(key, paths, peer),
                            max(0.0, limit - (clock() - began)), clock,
                            sleep)
    say(f"syncthing: the replica lacks {left} file change(s) after"
        f" {clock() - began:.1f} s" if left is not None else
        f"syncthing: the replica's files are not known: {why}")
    return left, why


def caught_up(root: str, doc: dict, limit: float,
              say: Callable[[str], None],
              clock: Callable[[], float] = time.monotonic,
              sleep: Callable[[float], None] = time.sleep
              ) -> tuple[int | None, str]:
    """On the replica: wait until it needs no file of the primary, up to
    `limit`. (0, "") at once on a node that is not the replica"""
    paths = paths_of(root, doc)
    if not paths or io.folder_state(root) != io.REPLICA:
        return 0, ""
    key, peer = api.key_of(root), io.read(root, io.PEER_FILE)
    if not key:
        return None, "no API key"
    connected = api.peer_connected(root, peer)
    if connected is None:
        return None, "syncthing gives no answer"
    if connected is False:
        return None, "the primary's syncthing is not connected"
    began = clock()
    left, why = _until_zero(lambda: _needing(key, paths), limit, clock,
                            sleep)
    say(f"syncthing: this node needs {left} file(s) of the primary after"
        f" {clock() - began:.1f} s" if left is not None else
        f"syncthing: the files needed are not known: {why}")
    return left, why


def alert_late(root: str, what: str, limit: float, left: int | None,
               why: str, say: Callable[[str], None]) -> None:
    """The one alert of a limit that passed"""
    from keel.monitor import alerting
    alerting.alert(root, say, TITLE, TEXT.format(
        host=os.uname().nodename, what=what, limit=f"{limit:g}",
        lacking="an unknown number of" if left is None else left,
        why=why or "it did not catch up"), CHECK)


def shutting_down(runner=subprocess.run) -> bool:
    """Whether the system is stopping (a shutdown or a reboot), not one
    stop of the unit (an upgrade, a person)"""
    try:
        done = runner(["systemctl", "is-system-running"], check=False,
                      capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return False
    return (done.stdout or "").strip() == "stopping"


def hold_files(root: str, doc: dict, say: Callable[[str], None],
               always: bool = False, limit: float = HOLD_LIMIT,
               runner=subprocess.run) -> int:
    """`keel database hold-files`, the ExecStop of keel-file-hold.service:
    only while the system stops (or with `always`), on the primary. Exit
    0 always: a stop is never failed for it"""
    if not always and not shutting_down(runner):
        say("keel database hold-files: the system is not stopping:"
            " nothing to hold")
        return 0
    left, why = drain(root, doc, limit, say)
    if left != 0:
        alert_late(root, "a stop of the primary", limit, left, why, say)
    return 0
