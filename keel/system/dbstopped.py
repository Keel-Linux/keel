# Copyright (c) 2026 KeelLinux maintainers
"""The alert when the holder's statement stops this node's claim (keel#368)

A PostgreSQL holder that commits alone states so in etcd
(keel.mesh.vipalone), and the other member does not claim on the end of
its lease while the statement stands (decision 0045, section 11, limit
2; decision 0054, amendment of 2026-12-06, confirmed by the maintainer):
no move that keel makes by itself discards a write that the holder
acknowledged alone. When the old holder is lost for good, the pair then
has no writable server until the operator runs keel database promote
--old-primary-gone on this node.

The VIP controller of this node marks the stop in the VIP's state
directory (keel.mesh.vip.mark_stopped), with the epoch and the lease of
the holder's claim. Neither half of keel-vip.service can reach the
monitor's channels, so keel database follow, which
keel-database-follow.path starts at the mark, sends the alert, before
its lock and before any ask of the holder (which is gone). keel database
watch calls it too, each 30 s, for a mark that came while the follow ran
or an alert that no channel took.

One alert for each epoch and lease, the way the other limits of 0045
alert once with the case (keel.monitor.alerting): RECORD keeps the one
sent. It is never a claim: this node does not move by itself.
"""

import fcntl
import os
from collections.abc import Callable

from keel.mesh import vip as vipstate
from keel.monitor import alerting

RECORD = "var/lib/keel/database/stopped-alerted"
CHECK = "database-pair-stopped"
TITLE = "the pair of {vip} has no writable server"
TEXT = (
    "{host}: the holder of {vip} (epoch {epoch}) stated that it commits"
    " alone, and its lease is gone. This node may lack writes that the"
    " holder acknowledged alone, so it does not take the VIP by itself"
    " (decision 0045, section 11, limit 2; decision 0054, amendment of"
    " 2026-12-06). The pair takes no writes now. When the old holder"
    " returns, it takes the VIP back by itself (keel#360), and nothing is"
    " lost. Only when it is lost for good, run on this node: keel database"
    " promote --old-primary-gone. The writes that only the old holder"
    " acknowledged are then lost."
)


def alert(root: str, doc: dict, say: Callable[[str], None]) -> None:
    """The alert for the mark of this node's VIP, once for its epoch and
    lease; nothing when there is no mark. A mark of another claim than
    the one this node holds is stale, and removed"""
    vip = vipstate.declared(doc)
    if vip is None:
        return
    note = vipstate.stopped_note(root, vip)
    if note is None:
        return
    from keel.system import dbpair
    epoch, lease = note
    pair = dbpair.observe_pair(root, doc)
    try:
        held = vipstate.read(root, vip)
    except ValueError:
        return
    if held is None or held.epoch != epoch or pair is None or \
            pair.role != dbpair.REPLICA:
        vipstate.unmark_stopped(root, vip)
        return
    key = f"{epoch} {lease}"
    with _locked(root):
        if _record(root) == key:
            return
        host = os.uname().nodename
        if not alerting.alert(root, say, TITLE.format(vip=vip),
                              TEXT.format(host=host, vip=vip, epoch=epoch),
                              CHECK):
            # no channel took it: keel database watch tries again
            return
        try:
            _write_record(root, key)
        except OSError as e:
            say(f"{CHECK}: the alert was sent, and its record could not be"
                f" written ({e}): it can be sent again")


def _record(root: str) -> str:
    try:
        with open(os.path.join(root, RECORD)) as fob:
            return fob.read().strip()
    except OSError:
        return ""


def _write_record(root: str, key: str) -> None:
    path = os.path.join(root, RECORD)
    with open(path + ".new", "w") as fob:
        fob.write(key + "\n")
    os.replace(path + ".new", path)


class _locked:
    """The follow and the watch never send the same alert twice"""

    def __init__(self, root: str):
        self.path = os.path.join(root, RECORD + ".lock")

    def __enter__(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.fd = os.open(self.path, os.O_RDONLY | os.O_CREAT, 0o600)
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc) -> None:
        os.close(self.fd)
