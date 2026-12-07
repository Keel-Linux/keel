# Copyright (c) 2026 KeelLinux maintainers
"""The replica's file lag, and what an unplanned move does with it
(keel#383)

The database of a pair is semi-synchronous; its files are not. The
database watch, each 30 s, reads the replica's folders. The replica is
**behind** when a folder needed files in NEED_RUNS runs in a row (the
alert of keel.system.filesync_watch, "needFiles", goes out then): the
bound is 60 s to 90 s of lag. The watch writes what it saw to LAG_FILE:
whether the node is behind, whether the other member's syncthing was
connected, and when.

The VIP controller's root half reads it (keel.mesh.vipetcd.Ops.lag).
On the end of the holder's lease, a replica that is behind while the
holder's syncthing is still connected to it (the holder is reachable:
it lost its lease, not its node) does not claim for DEFER seconds: the
holder takes its VIP back by itself (keel#360) when it can, or the
replica catches up. After DEFER, or at once when the holder is not
connected (unreachable), the replica claims, and its follow alerts at
the flip to primary that files of the lag can be missing until the old
primary returns and sends them back (keel.system.filesync_return).

A record older than FRESH is not used: the claim goes on as before.
"""

import json
import os
import time
from collections.abc import Callable

from keel.system import filesync_io as io

# a record older than this says nothing (the watch runs each 30 s)
FRESH = 75.0
# the longest a replica that is behind waits, with the holder reachable,
# before it claims anyway
DEFER = 60.0
CHECK = "filesync-lag"
PROMOTED_TITLE = "a replica with a file lag became the primary"
PROMOTED_TEXT = (
    "{host}: this node became the primary while its files were behind the"
    " old primary's (needFiles not 0 for {runs} database watch runs, since"
    " {since}). Files that the old primary acknowledged in that time can"
    " be missing here, while their rows are here: the loss window of an"
    " unplanned failover (0050). When the old primary returns, it sends"
    " them back before it receives only, with no person (keel#383)."
)
Deliver = Callable[[str, str, str, str], bool]


def record(root: str, behind: bool, connected: bool | None, runs: int,
           clock: Callable[[], float] = time.time) -> None:
    """What the watch saw on a replica; `since` kept from the run when
    the lag began"""
    before = read(root) or {}
    since = before.get("since") if before.get("behind") and behind \
        else (clock() if behind else None)
    io.write(root, io.LAG_FILE, json.dumps({
        "behind": behind, "connected": connected, "runs": runs,
        "since": since, "at": clock()}) + "\n", io.SECRET_MODE,
        private_dir=True)


def clear(root: str) -> None:
    io.remove(root, io.LAG_FILE)


def read(root: str) -> dict | None:
    try:
        found = json.loads(io.read(root, io.LAG_FILE) or "null")
    except ValueError:
        return None
    return found if isinstance(found, dict) else None


def lag(root: str, clock: Callable[[], float] = time.time) -> dict | None:
    """For the controller: behind, connected and the age of the record;
    None with no record or one older than FRESH"""
    found = read(root)
    if not found:
        return None
    try:
        age = clock() - float(found.get("at"))
    except (TypeError, ValueError):
        return None
    if not 0 <= age <= FRESH:
        return None
    return {"behind": bool(found.get("behind")),
            "connected": found.get("connected") is True, "age": age}


def promoted(root: str, say: Callable[[str], None],
             deliver: Deliver) -> None:
    """At the flip to primary: an alert when this node was behind, then
    the record goes (a primary has no lag)"""
    found = read(root)
    clear(root)
    if not found or not found.get("behind"):
        return
    since = found.get("since")
    when = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(since))) \
        if isinstance(since, (int, float)) else "unknown"
    say(f"WARNING: this node became the primary with a file lag (since"
        f" {when}): files of the lag can be missing until the old primary"
        " sends them back")
    deliver(PROMOTED_TITLE, PROMOTED_TEXT.format(
        host=os.uname().nodename, runs=found.get("runs"), since=when),
        CHECK, "critical")
