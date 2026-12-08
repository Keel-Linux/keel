# Copyright (c) 2026 KeelLinux maintainers
"""installation.role: the observer of the pairs, from the spec (decision
0045, section 11, point 2; 0101, point 3)

A node whose spec declares `installation.role: witness` (an etcd voter)
or `installation.role: observer` (no etcd member) observes the check
addresses of the cloud advanced pairs. `apply --system` writes the mark
/var/lib/keel/observer/enabled, which keel-observer.service needs
(ConditionPathExists), and enables and starts the unit. The unit asks
the root's holder for its certificate by itself (keel.mesh.observer).

What makes a node a voter or a client is the role, not the order of the
mark and the join (keel.mesh.observer.client_only): an installer writes
the spec and applies it before the join, and a witness stays a voter.

A spec with no role leaves the mark and the unit as they are: `keel mesh
observer enable` on a node of before the role still works, and nothing
an operator did by hand is undone.
"""

from dataclasses import dataclass

from keel.inspect.tree import Tree
from keel.mesh import observer
from keel.spec.validate_appliance import declared_role
from keel.system.actions import Action, Note, Run, Step, WriteFile

FIELD = "installation.role"
UNIT = observer.UNIT
WANTS = f"etc/systemd/system/multi-user.target.wants/{UNIT}"
MARK_TEXT = "enabled\n"
MODE = 0o600


@dataclass(frozen=True)
class ObserverState:
    marked: bool
    enabled: bool


def observe_observer(root: str) -> ObserverState:
    tree = Tree(root)
    return ObserverState(marked=tree.exists(observer.MARK),
                         enabled=tree.exists(WANTS))


def plan_observer(doc: dict, state: ObserverState, live: bool,
                  available: frozenset[str]) -> list[Step]:
    role = declared_role(doc)
    if role is None:
        return []
    if state.marked and state.enabled:
        return [Step(FIELD, (Note(f"unchanged ({role}: observes the pairs,"
                                  f" {UNIT} enabled)"),))]
    actions: list[Action] = []
    if not state.marked:
        actions.append(WriteFile(observer.MARK, MARK_TEXT, MODE, None,
                                 f"mark this node an observer ({role})"))
    if live and "systemctl" in available:
        actions.append(Run(("systemctl", "enable", "--now", UNIT),
                           f"enable and start {UNIT}"))
    elif not state.enabled:
        actions.append(Note(f"{UNIT} is enabled on the live system only"))
    return [Step(FIELD, tuple(actions))]


def observer_fields(declared: dict, root: str) -> list:
    """keel diff: the mark and the unit of a declared role"""
    from keel.diff.report import DRIFT, SAME, FieldDiff
    role = declared_role(declared)
    if role is None:
        return []
    state = observe_observer(root)
    if state.marked and state.enabled:
        return [FieldDiff(f"{FIELD}.observer", SAME, "observes",
                          "observes")]
    missing = [what for what, there in (
        ("the mark", state.marked), (UNIT, state.enabled)) if not there]
    return [FieldDiff(f"{FIELD}.observer", DRIFT, "observes",
                      "does not observe",
                      note=f"{' and '.join(missing)} missing: keel spec"
                      " apply --system writes the mark and enables the"
                      " unit")]
