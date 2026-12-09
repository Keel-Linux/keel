# Copyright (c) 2026 KeelLinux maintainers
"""What a long step of the database does now, said while it runs

A replica's first seed from a primary across the design link (0050)
takes minutes: on 2026-12-09 a Nextcloud seed took 510 s to dump the
primary (139 tables, about 14 round trips each at 250 ms) and 580 s to
load the copy on a disk at about 220 ms per fsync. Nothing was said in
those 19 minutes: keel spec apply waited on the lock of the replication,
the console of the first boot showed nothing, and its runner took the
node for stuck.

So a step that can run long is run through `watched`: it says when it
starts, says every HEARTBEAT_S seconds that it still runs (with the size
of the file it writes, when it writes one), says how long it took, and
keeps the same in PROGRESS, which a process that waits for it reads
(keel.system.dbreadonly). The lines go to the journal, and to standard
error when that is a terminal, as on the console of the first boot."""

import json
import os
import sys
import syslog
import threading
import time
from collections.abc import Callable

PROGRESS = "var/lib/keel/database/progress.json"
HEARTBEAT_S = 30.0


def say(line: str) -> None:
    """One line in the journal, and on the terminal when there is one"""
    syslog.openlog("keel", 0, syslog.LOG_DAEMON)
    syslog.syslog(syslog.LOG_NOTICE, line)
    try:
        if sys.stderr.isatty():
            print(f"keel: {line}", file=sys.stderr, flush=True)
    except (OSError, ValueError):
        pass


def _path(root: str) -> str:
    return os.path.join(root, PROGRESS)


def mark(root: str, what: str, step: str, since: float,
         written: str | None = None) -> None:
    """What runs now, for the processes that wait for it; best effort:
    a mark that cannot be written changes nothing in the step"""
    path = _path(root)
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        part = f"{path}.{os.getpid()}"
        with open(part, "w") as fob:
            json.dump({"what": what, "step": step, "since": since,
                       "written": written or "", "pid": os.getpid()}, fob)
        os.replace(part, path)
    except OSError:
        pass


def clear(root: str) -> None:
    try:
        os.remove(_path(root))
    except OSError:
        pass


def size(path: str | None) -> str:
    """The size of a file being written, as a phrase; '' without one"""
    if not path:
        return ""
    try:
        return f", {os.path.getsize(path) // 1024} KiB written"
    except OSError:
        return ""


def read(root: str, now: float | None = None) -> str | None:
    """What runs now, as one phrase; None when nothing is marked, or the
    process that marked it is gone"""
    try:
        with open(_path(root)) as fob:
            found = json.load(fob)
        pid = int(found["pid"])
        os.kill(pid, 0)
        what, step = str(found["what"]), str(found["step"])
        since = float(found["since"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    took = max(0.0, (time.time() if now is None else now) - since)
    return (f"{what}: {step}, for {took:.0f} s"
            f"{size(str(found.get('written') or '') or None)}")


def watched(root: str, what: str, step: str, call: Callable[[], str],
            written: str | None = None,
            tell: Callable[[str], None] | None = None,
            beat: float = HEARTBEAT_S) -> str:
    """`call`, with a line when it starts, one each `beat` seconds while
    it runs, and one when it ends; what it returns, or what it raises"""
    tell = tell or say
    began = time.monotonic()
    mark(root, what, step, time.time(), written)
    tell(f"{what}: {step} starts")
    result: dict = {}

    def run() -> None:
        try:
            result["value"] = call()
        except BaseException as e:  # noqa: BLE001 - raised again below
            result["error"] = e

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    while True:
        worker.join(beat)
        if not worker.is_alive():
            break
        tell(f"{what}: {step} runs, {time.monotonic() - began:.0f} s"
             f"{size(written)}")
    took = time.monotonic() - began
    if "error" in result:
        tell(f"{what}: {step} failed after {took:.0f} s")
        raise result["error"]
    problem = result.get("value") or ""
    tell(f"{what}: {step} {'failed' if problem else 'done'} in {took:.0f} s"
         f"{size(written)}")
    return problem
