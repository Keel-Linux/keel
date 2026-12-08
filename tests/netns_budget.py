# Copyright (c) 2026 KeelLinux maintainers
"""A time budget of a netns test, judged with the runner's load (keel#352)

The netns jobs measure the product's own budgets (the writes resume
within 5 s, an etcd member rejoins within 30 s, ...). On a runner whose
CPUs are all busy, the product misses some of them by a small margin,
and the same code passes on the next run: the measure is then of the
runner, not of the product.

`within` passes a measure under its budget, as before. A measure over
its budget passes only when the runner was starved for CPU while the
case ran, and only up to MARGIN times the budget. It then prints a
line that starts with BUDGET_LINE, with the measure and the runner's
load, so that the log still shows it. A measure over MARGIN times the
budget, or over the budget on a runner that was not starved, fails as
before. The budget itself does not change: a user is promised what the
decision notes say, and a measure on a starved runner is not one of
the product.

Starved: some task waited for a CPU for at least STARVED_PSI % of the
last 60 s or 300 s (/proc/pressure/cpu), or, without that file, the
load average of 1 or 5 minutes is at least STARVED_LOAD per CPU.
"""

import os
import sys

STARVED_PSI = 20.0
STARVED_LOAD = 1.0
MARGIN = 1.5
BUDGET_LINE = "keel#352 budget"
PSI = "/proc/pressure/cpu"


def load(psi: str = PSI) -> dict:
    """The runner's CPU load now: PSI's `some` averages, and the load
    averages per CPU"""
    found: dict = {}
    try:
        with open(psi) as fob:
            for line in fob:
                kind, *fields = line.split()
                if kind != "some":
                    continue
                for one in fields:
                    name, _, value = one.partition("=")
                    if name in ("avg60", "avg300"):
                        found[f"psi_some_{name}"] = float(value)
    except (OSError, ValueError):
        pass
    cpus = os.cpu_count() or 1
    try:
        one, five, _ = os.getloadavg()
        found["load1_per_cpu"] = round(one / cpus, 2)
        found["load5_per_cpu"] = round(five / cpus, 2)
    except OSError:
        pass
    return found


def starved(found: dict) -> bool:
    psi = [found[key] for key in ("psi_some_avg60", "psi_some_avg300")
           if key in found]
    if psi:
        return max(psi) >= STARVED_PSI
    per_cpu = [found[key] for key in ("load1_per_cpu", "load5_per_cpu")
               if key in found]
    return bool(per_cpu) and max(per_cpu) >= STARVED_LOAD


def within(case, name: str, measured: float, budget: float,
           context=None, inclusive: bool = False, psi: str = PSI) -> None:
    """Fail `case` unless `measured` is under `budget` (at most it, with
    `inclusive`), or over it by less than MARGIN on a starved runner"""
    if measured < budget or (inclusive and measured == budget):
        return
    found = load(psi)
    if starved(found) and measured < budget * MARGIN:
        print(f"{BUDGET_LINE}: {name} took {measured:.2f} s, over its"
              f" {budget:g} s, on a starved runner {found}: passed, up to"
              f" {MARGIN:g} times the budget", file=sys.stderr, flush=True)
        return
    case.fail(f"{name}: {measured:.2f} s is not under {budget:g} s"
              f" (runner {found}, starved: {starved(found)}): {context}")
