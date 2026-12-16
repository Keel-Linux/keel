# Copyright (c) 2026 KeelLinux maintainers
"""What systemd says about the units of an overlay (decision 0041)

One reading for the three commands that need it: inspect writes an
overlay's state from it, diff compares the spec's with it, and apply
plans what to enable, start, stop and disable from it. On the live
system systemctl is asked, `is-enabled` and `is-active`, whose words are
printed whatever the exit code. Under --root nothing runs: a unit is
enabled when a `.wants` link names it, which is what `systemctl enable`
makes, masked when it is linked to /dev/null, and whether it runs is
unknown.
"""

import subprocess
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from keel.inspect.tree import Tree

UNIT_DIR = "etc/systemd/system"
# systemctl is-enabled: the words keel may undo with `disable`
ENABLED = ("enabled", "enabled-runtime", "linked", "linked-runtime",
           "alias")
# enabled by something else, so neither `enable` nor `disable` moves them
FIXED = ("static", "generated", "indirect", "transient")
MASKED = ("masked", "masked-runtime")
# systemctl is-active: the words of a unit that runs or is starting
RUNNING = ("active", "activating", "reloading", "refreshing")
# the words of a unit that runs: not `activating`, which is also what a
# unit says between two starts of a restart loop (Restart= after a
# failure, keel#456); reloading and refreshing are a running unit's
UP = ("active", "reloading", "refreshing")
UNKNOWN = "unknown"


@dataclass(frozen=True)
class UnitState:
    unit: str
    enabled: str
    # None under --root, where nothing is asked
    active: str | None

    @property
    def is_enabled(self) -> bool:
        return self.enabled in ENABLED

    @property
    def is_fixed(self) -> bool:
        return self.enabled in FIXED

    @property
    def is_masked(self) -> bool:
        return self.enabled in MASKED

    @property
    def is_running(self) -> bool:
        """Runs or is starting: what a stop must stop"""
        return self.active in RUNNING

    @property
    def is_up(self) -> bool:
        """Runs: what a start need not start (keel#456)"""
        return self.active in UP

    def describe(self) -> str:
        if self.active is None:
            return f"{self.unit} {self.enabled}"
        return f"{self.unit} {self.enabled} and {self.active}"


Run = Callable[..., subprocess.CompletedProcess]


def read_units(tree: Tree, units: Iterable[str], live: bool,
               run: Run | None = None) -> dict[str, UnitState]:
    """Each unit's state, asked of systemctl or read off the links"""
    run = run or subprocess.run
    if not live:
        return {unit: UnitState(unit, linked(tree, unit), None)
                for unit in units}
    return {unit: UnitState(unit, ask(run, "is-enabled", unit),
                            ask(run, "is-active", unit, None))
            for unit in units}


def linked(tree: Tree, unit: str) -> str:
    if tree.readlink(f"{UNIT_DIR}/{unit}") == "/dev/null":
        return "masked"
    if tree.glob(f"{UNIT_DIR}/*.wants/{unit}"):
        return "enabled"
    return "disabled"


def ask(run: Run, verb: str, unit: str,
        missing: str | None = UNKNOWN) -> str | None:
    """systemctl's word for UNIT; `missing` when systemctl cannot run"""
    try:
        out = run(["systemctl", verb, unit], capture_output=True,
                  text=True, check=False)
    except OSError:
        return missing
    return out.stdout.strip().splitlines()[0] if out.stdout.strip() \
        else UNKNOWN


# where systemd finds a unit's file, the first one found the one it loads
# (systemd.unit(5), "Unit File Load Path"); drop-ins are not read
LOAD_PATH = ("etc/systemd/system", "run/systemd/system",
             "usr/lib/systemd/system", "lib/systemd/system")
CONDITION = "ConditionPathExists"
# keel starts etcd.service only when etcd's cluster forms, with the files
# it writes then (keel.mesh.etcd). Debian's unit has no condition, so a
# start before that, Monit's, ran etcd-server's own defaults: a lone
# member in /var/lib/etcd/default, which the formation then refused, and
# the node stayed out of the cluster (cloud_advanced first boot on a slow
# link, release round of keel 0.23.162)
ETCD_UNIT = "etcd.service"
ETCD_CLUSTER = "/var/lib/keel/etcd/cluster.json"


def unmet(tree: Tree, unit: str) -> str | None:
    """Why UNIT cannot run on this tree, or None: a ConditionPathExists=
    of its file that does not hold, so systemd skips every start of it
    (keel-vip.service without etcd's cluster.json). A triggering
    condition (`|`) is not judged: one of a set is enough. etcd.service
    waits for etcd's cluster as if it had that condition (ETCD_UNIT)"""
    if unit == ETCD_UNIT and not tree.exists(ETCD_CLUSTER.lstrip("/")):
        return (f"{unit} starts only when {ETCD_CLUSTER} exists: keel"
                " starts it when etcd's cluster forms")
    for where in LOAD_PATH:
        found = tree.read(f"{where}/{unit}")
        if found.readable:
            break
    else:
        return None
    section = ""
    for line in found.text.splitlines():
        line = line.strip()
        if line.startswith("["):
            section = line
            continue
        key, _, value = line.partition("=")
        if section != "[Unit]" or key.strip() != CONDITION:
            continue
        value = value.strip()
        if not value or value.startswith("|"):
            continue
        negated = value.startswith("!")
        path = value.lstrip("!")
        if tree.exists(path.lstrip("/")) == negated:
            state = "does not exist" if negated else "exists"
            return f"{unit} starts only when {path} {state} ({CONDITION})"
    return None


def waiting(tree: Tree, units: Iterable[str]) -> dict[str, str]:
    """Each of UNITS that cannot run on this tree, and why (unmet)"""
    return {unit: why for unit in units if (why := unmet(tree, unit))}


def met_by(why: str, made: Iterable[str] = (),
           removed: Iterable[str] = ()) -> bool:
    """Whether the condition that unmet() named holds once the paths in
    MADE exist and those in REMOVED are gone (an apply that makes them
    after it reads the tree, keel#342)"""
    return any(why.endswith(f" when {path} exists ({CONDITION})")
               for path in made) or any(
        why.endswith(f" when {path} does not exist ({CONDITION})")
        for path in removed)


def overlay_state(units: list[UnitState]) -> tuple[str | None, str]:
    """`enabled`, `disabled`, or None and what each unit says

    Enabled is every unit enabled, or static as apply leaves it, and,
    where it can be asked, up (active: a unit that is activating may be
    in a restart loop, keel#456); disabled is none enabled and none
    running or starting. Anything between is not a state of the
    manifest, and the units are named so the reader sees which one is
    off.
    """
    if all((unit.is_enabled or unit.is_fixed)
           and (unit.active is None or unit.is_up) for unit in units):
        return "enabled", ""
    if all(not unit.is_enabled and not unit.is_running for unit in units):
        return "disabled", ""
    return None, ", ".join(unit.describe() for unit in units)
