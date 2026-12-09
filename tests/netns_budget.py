# Copyright (c) 2026 KeelLinux maintainers
"""A time budget of a netns test, judged with the runner's load (keel#352)

The netns jobs measure the product's own budgets (the writes resume
within 5 s, an etcd member rejoins within 30 s, ...). On a runner whose
CPUs are all busy, the product misses some of them by a small margin,
and the same code passes on the next run: the measure is then of the
runner, not of the product.

`within` passes a measure under its budget, as before. A measure over
its budget passes only when the runner was starved for CPU while the
case ran, and only up to MARGIN times the budget. Each call prints a
line that starts with BUDGET_LINE, with the measure, the budget and the
runner's load, so that the log shows every measure and the load of the
runners can be compared run by run. A measure over MARGIN times the
budget, or over the budget on a runner that was not starved, fails as
before. The budget itself does not change: a user is promised what the
decision notes say, and a measure on a starved runner is not one of
the product.

The window is from the import of this module, which a test module does
before its scenario runs in setUpClass, to the check. Starved: in that
window some task waited for a CPU for at least STARVED_PSI % of the time
(the `total` of /proc/pressure/cpu). Without that file, the load
average of 5 minutes is at least STARVED_LOAD per CPU.
"""

import os
import sys
import time

STARVED_PSI = 20.0
STARVED_LOAD = 1.0
MARGIN = 1.5
BUDGET_LINE = "keel#352 budget"
PSI = "/proc/pressure/cpu"


def stalled_us(psi: str = PSI) -> int | None:
    """The `some total` of PSI: microseconds in which a task waited for
    a CPU, since boot; None without the file"""
    try:
        with open(psi) as fob:
            for line in fob:
                kind, *fields = line.split()
                if kind != "some":
                    continue
                for one in fields:
                    name, _, value = one.partition("=")
                    if name == "total":
                        return int(value)
    except (OSError, ValueError):
        pass
    return None


START = (time.monotonic(), stalled_us())


def load(psi: str = PSI, start: tuple = START) -> dict:
    """The runner's CPU load in the window: the % of the time a task
    waited for a CPU, and the load average of 5 minutes per CPU"""
    found: dict = {}
    now, total = time.monotonic(), stalled_us(psi)
    began, first = start
    if total is not None and first is not None and now > began:
        found["psi_some_pct"] = round(
            (total - first) / ((now - began) * 1e6) * 100, 1)
        found["window_s"] = round(now - began)
    try:
        found["load5_per_cpu"] = round(
            os.getloadavg()[1] / (os.cpu_count() or 1), 2)
    except OSError:
        pass
    return found


def starved(found: dict) -> bool:
    if "psi_some_pct" in found:
        return found["psi_some_pct"] >= STARVED_PSI
    return found.get("load5_per_cpu", 0) >= STARVED_LOAD


def within(case, name: str, measured: float, budget: float,
           context=None, inclusive: bool = False, psi: str = PSI,
           start: tuple = START) -> None:
    """Fail `case` unless `measured` is under `budget` (at most it, with
    `inclusive`), or over it by less than MARGIN on a starved runner"""
    found = load(psi, start)
    hungry = starved(found)
    under = measured < budget or (inclusive and measured == budget)
    allowed = not under and hungry and measured < budget * MARGIN
    verdict = "under" if under else "over, allowed" if allowed else "over"
    print(f"{BUDGET_LINE}: {name} {measured:.2f} s of {budget:g} s,"
          f" {verdict}; runner {found}, starved: {hungry}",
          file=sys.stderr, flush=True)
    if under or allowed:
        return
    case.fail(f"{name}: {measured:.2f} s is not under {budget:g} s"
              f" (runner {found}, starved: {hungry}): {context}")
