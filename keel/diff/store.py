# Copyright (c) 2026 KeelLinux maintainers
"""Drift of the object store (decision 0103)

One row, object_store.files: what the next apply writes for Garage (the
node key, the copy of the RPC secret, /etc/garage.toml and the local
endpoint) and whether it starts or restarts garage.service. It is the
same observe and plan as the apply's (keel.system.objectstore), so a
render that changed is drift before the apply. The secret and the key
are never shown.
"""

from keel.diff.report import DRIFT, SAME, UNKNOWN, FieldDiff
from keel.system.actions import Note, Refuse
from keel.system.objectstore import observe_store, plan_object_store

FIELD = "object_store.files"
RENDERED = "the files apply renders for Garage"
DIFFERS = "files that differ from them"
AVAILABLE = frozenset(("systemctl",))


def object_store_fields(declared: dict, root: str,
                        live: bool) -> list[FieldDiff]:
    state = observe_store(root, declared, live)
    if state is None:
        return []
    actions = [action for step in plan_object_store(state, live, AVAILABLE)
               for action in step.actions]
    refused = [one.summary for one in actions if isinstance(one, Refuse)]
    if refused:
        return [FieldDiff(FIELD, UNKNOWN, RENDERED,
                          reason="; ".join(refused))]
    changes = [one.summary for one in actions if not isinstance(one, Note)]
    if not changes:
        return [FieldDiff(FIELD, SAME, RENDERED, RENDERED)]
    return [FieldDiff(FIELD, DRIFT, RENDERED, DIFFERS,
                      note="keel spec apply --system: " + "; ".join(changes))]
