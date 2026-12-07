# Copyright (c) 2026 KeelLinux maintainers
"""keel mesh observer: enable, disable, status, run (decision 0045,
section 11; keel#372); the work is keel.mesh.observer's"""

import signal
import threading

from keel import exits
from keel.mesh import commands, observer


def _as_root(args, verb: str) -> int:
    return commands.as_root(args, f"keel mesh observer {verb}")


def observer_enable(args) -> int:
    code = _as_root(args, "enable")
    if code != exits.OK:
        return code
    return observer.enable(commands.member(args), commands.out)


def observer_disable(args) -> int:
    code = _as_root(args, "disable")
    if code != exits.OK:
        return code
    return observer.disable(commands.member(args), commands.out)


def observer_status(args) -> int:
    return observer.status(commands.member(args), commands.out)


def observer_run(args) -> int:
    code = _as_root(args, "run")
    if code != exits.OK:
        return code
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda signum, frame: stop.set())
    return observer.run(commands.member(args), stop, commands.err)
