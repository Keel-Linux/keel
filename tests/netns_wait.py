# Copyright (c) 2026 KeelLinux maintainers
"""What the netns harnesses share: the setup of a child namespace, and
the waits for a condition with an upper bound (keel#352). A wait of a
fixed time, or one ask with a short timeout, fails on a loaded runner
where the condition comes some seconds late; these waits end when the
condition is there, and say what they saw when the bound passed"""

import os
import queue
import subprocess
import threading
import time
from collections.abc import Callable

_GUARD = threading.Lock()


def entered(pid: int, wait: float = 10.0) -> None:
    """Wait until process `pid` is in a network namespace of its own

    `unshare -n` has not always unshared yet when Popen returns. A veth
    end moved to its pid then stays in this namespace, and the next step
    in the child finds no device: "Cannot find device uplink" (the
    postgres job, CI 2026-11-06, under load)"""
    own = os.readlink("/proc/self/ns/net")
    deadline = time.monotonic() + wait
    while True:
        try:
            if os.readlink(f"/proc/{pid}/ns/net") != own:
                return
        except OSError:
            pass
        if time.monotonic() >= deadline:
            raise RuntimeError(f"process {pid} entered no network namespace"
                               f" of its own within {wait:g} s")
        time.sleep(0.01)


def reached(connect: Callable[[], object], upto: float,
            pause: float = 1.0, clock: Callable[[], float] = time.monotonic,
            sleep: Callable[[float], None] = time.sleep) -> dict:
    """Call `connect` until it does not raise, for at most `upto` s

    For the peer's members' channel before an ask that needs it (`keel
    vip pair`): on a cold tunnel the first WireGuard handshake can take
    more than one ask's connect timeout (10 s) when the runner is
    loaded, and the ask then fails with "timed out" (keel#352: the vip
    and etcd-auth jobs, CI 2026-11-25 and 2026-11-26). The result gives
    the seconds (None when the bound passed), the attempts and the last
    error"""
    started = clock()
    attempts, last = 0, None
    while True:
        attempts += 1
        try:
            connect()
            return {"s": round(clock() - started, 2), "attempts": attempts,
                    "last": last}
        except Exception as e:  # noqa: BLE001 - the result says why
            last = str(e) or type(e).__name__
        if clock() - started >= upto:
            return {"s": None, "attempts": attempts, "last": last}
        sleep(pause)


def _lines(process: subprocess.Popen) -> queue.Queue:
    """The lines of `process`, read by a thread of their own; None at
    the end. One reader per process, kept on the process itself (a key
    of id(process) can be taken again by a later process once the first
    one is gone). A read through select alone can miss a line that is
    already in the stream's buffer"""
    with _GUARD:
        found = getattr(process, "netns_lines", None)
        if found is None:
            found = queue.Queue()
            process.netns_lines = found

            def read() -> None:
                for said in process.stdout:
                    found.put(said)
                found.put(None)
            threading.Thread(target=read, daemon=True).start()
    return found


def line(process: subprocess.Popen, prefix: str, upto: float) -> str:
    """The next line of `process` that starts with `prefix`, read for at
    most `upto` s

    A plain read of the child's output waits for ever when the child
    hangs: the driver then said nothing until the test's timeout killed
    it (the mesh job, CI 2026-11-07 and 2026-11-25). Raises TimeoutError
    when the bound passes, RuntimeError when the child ends first; both
    with what the child said. Read the process's lines through this
    function only"""
    lines = _lines(process)
    seen: list[str] = []
    deadline = time.monotonic() + upto
    while True:
        try:
            said = lines.get(timeout=max(0.0, deadline - time.monotonic()))
        except queue.Empty:
            raise TimeoutError(f"no {prefix.strip()} within {upto:g} s:"
                               f" {''.join(seen)[-3000:]}") from None
        if said is None:
            lines.put(None)
            raise RuntimeError(f"no {prefix.strip()}:"
                               f" {''.join(seen)[-3000:]}\n"
                               f"{process.stderr.read()[-3000:]}")
        if said.startswith(prefix):
            return said
        seen.append(said)
