# Copyright (c) 2026 KeelLinux maintainers
"""A time budget of a netns test, and the parts of an interval that
the link decides (keel#352)

The netns jobs measure the product's own budgets (the writes resume
within 5 s, an etcd member rejoins within 30 s, ...). `within` fails a
measure that is not under its budget, whatever the runner's load: an
allowance for a busy runner would pass a slower product on that runner.
Each call prints a line that starts with BUDGET_LINE, with the measure,
the budget and the runner's CPU load in the window of the case (the
`some total` of /proc/pressure/cpu, else the load average per CPU), so
that the log shows every measure and its load.

An interval that holds a wait for etcd is split before the check
(keel#352, run 1352: 11.94 s of 3 s, of which a promote refused for
7.28 s because the VIP's lease was in doubt after the kill of an etcd
member, keel#195). `overlap` gives the time of such a wait inside the
interval, from spans the driver sampled; the product's part keeps its
budget, and the wait gets its own bound from etcd and the lease
(`doubt_bound`), with the round trip the case measured.
"""

import os
import sys
import time

STARVED_PSI = 20.0
STARVED_LOAD = 1.0
# Linux's least retransmission timeout over the round trip
RTO_MIN_S = 0.2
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
    `inclusive`); the measure and the runner's load are printed either
    way"""
    found = load(psi, start)
    hungry = starved(found)
    under = measured < budget or (inclusive and measured == budget)
    verdict = "under" if under else "over"
    print(f"{BUDGET_LINE}: {name} {measured:.2f} s of {budget:g} s,"
          f" {verdict}; runner {found}, starved: {hungry}",
          file=sys.stderr, flush=True)
    if under:
        return
    case.fail(f"{name}: {measured:.2f} s is not under {budget:g} s"
              f" (runner {found}, starved: {hungry}): {context}")


def sample_doubt(spans: list, root: str, now: float) -> None:
    """A span opens when the node marks the VIP's lease in doubt
    (keel#195) and closes when the mark goes; the drivers sample it"""
    from keel.mesh import vip as vipstate
    import vip_netns
    doubt = vipstate.unconfirmed(root, vip_netns.VIP)
    if doubt and (not spans or spans[-1][1] is not None):
        spans.append([now, None])
    elif not doubt and spans and spans[-1][1] is None:
        spans[-1][1] = now


def overlap(spans, begin: float, end: float | None) -> float:
    """Seconds of the spans ([on, off], off None while it lasts) inside
    [begin, end]; 0 when the interval did not end"""
    if end is None:
        return 0.0
    total = 0.0
    for on, off in spans:
        off = end if off is None else off
        total += max(0.0, min(off, end) - max(on, begin))
    return total


def doubt_bound(rtt_s: float) -> float:
    """The longest doubt of the VIP's lease that the link and etcd
    explain after the loss of an etcd member: an election takes up to
    twice the election timeout (etcd randomizes it in [T, 2T)); the
    doubt starts DOUBT after the last confirmed renewal and ends at the
    first confirmed one after the new leader, that is the next RENEW and
    up to four retransmissions of its round trips"""
    from keel.mesh import etcdconf, vipetcd
    rto = rtt_s + RTO_MIN_S
    return (2 * etcdconf.ELECTION_MS / 1000 + vipetcd.RENEW + 4 * rto
            - vipetcd.DOUBT)
