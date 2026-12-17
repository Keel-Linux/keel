# Copyright (c) 2026 KeelLinux maintainers
"""An appliance resolved along its base chain down to Core

docs/manifest-v1.md, "Resolution: what a consuming appliance inherits":
overlays with their states, processes, checks, ports, secrets, options
and first boot hooks are inherited as they are, and a child only adds.
This is where the rules that need the whole chain are checked: 13 (the
chain), 14 (installed overlays, ask), 15 (requires, per mode), 16 to 19
(once in the chain), 21 (embedded services) and 23 (replicated paths
against the data of the overlays).
"""

from dataclasses import dataclass, field
from typing import Any

from keel.manifest.constants import (
    APP_SECTIONS,
    APPLIANCE,
    ASK,
    DISABLED,
    EMBEDDED,
    ENABLED,
    MIGRATE,
    MODES,
    NO_BASE,
    OVERLAY,
)
from keel.manifest.fields import inside
from keel.manifest.validate_app import excluded_inside, replicate_paths

STATE = "state"


@dataclass(frozen=True)
class Owned:
    """One thing of the chain, and who declared it"""

    item: Any
    appliance: str
    overlay: str | None = None

    @property
    def origin(self) -> str:
        """`core`, or `core (etcd)` for what an overlay of core declares"""
        if self.overlay is None:
            return self.appliance
        return f"{self.appliance} ({self.overlay})"


@dataclass(frozen=True)
class OverlayState:
    name: str
    appliance: str
    states: dict
    manifest: dict


@dataclass(frozen=True)
class Resolved:
    name: str
    title: str
    chain: tuple[str, ...]
    overlays: tuple[OverlayState, ...]
    processes: tuple[Owned, ...]
    checks: tuple[Owned, ...]
    secrets: tuple[Owned, ...]
    options: tuple[Owned, ...]
    hooks: tuple[Owned, ...]
    application: Owned | None
    state_paths: tuple[Owned, ...] = ()
    # the installation modes the whole chain allows, in the order of
    # 0028, and whether the appliance itself may be the witness (0076)
    modes: tuple[str, ...] = MODES
    witness: bool = False
    # the overlays an appliance of the chain refuses (keel-opencloud#12),
    # each to the appliance that refuses it; their states are disabled in
    # every mode
    refused: dict = field(default_factory=dict)


def overlay_units(resolved: Resolved, overlay: str) -> tuple[str, ...]:
    """The units of an overlay's processes, in its manifest's order"""
    return tuple(owned.item["unit"] for owned in resolved.processes
                 if owned.overlay == overlay)


def application_of(doc: dict) -> dict:
    """The application sections a manifest declares, hooks.migrate too"""
    found = {key: doc[key] for key in APP_SECTIONS if key in doc}
    hooks = doc.get("hooks") or {}
    if MIGRATE in hooks:
        found["hooks"] = {MIGRATE: hooks[MIGRATE]}
    return found


def resolve(catalog, top: dict) -> tuple[Resolved | None, list[str]]:
    """Resolve TOP, a valid appliance manifest, along its base chain

    Returns None and the reason when the chain cannot be built, else the
    resolved appliance and every error of the chain, which a caller that
    needs a sound chain (show) treats as a refusal.
    """
    chain, errors = _chain(catalog, top)
    if chain is None:
        return None, errors
    builder = _Builder(catalog, top["name"])
    for doc in chain:
        builder.add(doc)
    refused = builder.refuse(chain)
    errors = builder.errors + builder.requires_errors()
    application, paths, more = _application(chain, top["name"], builder)
    errors.extend(more)
    modes, more = chain_modes(chain, top["name"])
    errors.extend(more)
    return Resolved(
        name=top["name"], title=top["title"],
        chain=tuple(doc["name"] for doc in chain),
        overlays=tuple(builder.overlays.values()),
        processes=tuple(builder.items["process"].values()),
        checks=tuple(builder.items["check"].values()),
        secrets=tuple(builder.items["secret"].values()),
        options=tuple(builder.items["option"].values()),
        hooks=tuple(builder.hooks), application=application,
        state_paths=paths, modes=modes,
        witness=top.get("witness") is True, refused=refused,
    ), errors


def declared_modes(doc: dict) -> tuple[str, ...]:
    """The modes one manifest allows: its `modes`, all three when it
    says nothing (0076). What is not a mode of 0028 is passed over:
    validation reports it"""
    found = doc.get("modes", MODES)
    if not isinstance(found, list | tuple):
        return MODES
    return tuple(mode for mode in MODES if mode in found)


def chain_modes(chain: list[dict], top: str) -> tuple[tuple[str, ...],
                                                       list[str]]:
    """The modes the chain allows, bottom first. Each appliance narrows
    the modes of its base: one that says nothing takes them, and one
    that names a mode its base does not allow is an error"""
    allowed, errors = MODES, []
    base = None
    for doc in chain:
        own = declared_modes(doc)
        if "modes" in doc and base is not None:
            where = _where(doc["name"], top)
            errors.extend(
                f"{where}modes: {mode} is not a mode of the base {base}"
                f" (it allows {', '.join(allowed)})"
                for mode in own if mode not in allowed)
        allowed = tuple(mode for mode in allowed if mode in own)
        base = doc["name"]
    return allowed, errors


def _chain(catalog, top: dict) -> tuple[list[dict] | None, list[str]]:
    """Rule 13: the bases, bottom first, ending at core"""
    docs, names = [top], [top["name"]]
    doc = top
    while doc["base"] != NO_BASE:
        base = doc["base"]
        where = _where(doc["name"], top["name"])
        if base in names:
            cycle = ", ".join(names + [base])
            return None, [f"{where}base: the chain has a cycle: {cycle}"]
        found, reason = catalog.usable(APPLIANCE, base)
        if found is None and not reason:
            return None, [f"{where}base: {base} is not an installed"
                          " appliance"]
        if found is None:
            return None, [f"{where}base: {base} cannot be used: {reason}"]
        docs.append(found)
        names.append(base)
        doc = found
    return list(reversed(docs)), []


def _where(name: str, top: str) -> str:
    """How an error about a base of the chain names its appliance"""
    return "" if name == top else f"in {name}: "


@dataclass
class _Builder:
    catalog: Any
    top: str
    overlays: dict = field(default_factory=dict)
    items: dict = field(default_factory=lambda: {
        "process": {}, "check": {}, "secret": {}, "option": {}})
    ports: dict = field(default_factory=dict)
    hooks: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    def add(self, doc: dict) -> None:
        """One appliance of the chain: its own, then its overlays'"""
        name = doc["name"]
        where = _where(name, self.top)
        self._add_own(doc, Owned(None, name))
        for overlay, states in (doc.get("overlays") or {}).items():
            self._add_overlay(name, where, overlay, states)
        processes = set(self.items["process"])
        for index, check in enumerate(doc.get("checks") or []):
            process = check.get("process")
            if process is not None and process not in processes:
                self.errors.append(
                    f"{where}checks[{index}].process: {process} is not a"
                    f" process of the chain of {name}")

    def _add_overlay(self, name: str, where: str, overlay: str,
                     states: dict) -> None:
        if overlay in self.overlays:
            self.errors.append(f"{where}overlays.{overlay}: already carried"
                               f" by {self.overlays[overlay].appliance}")
            return
        doc, reason = self.catalog.usable(OVERLAY, overlay)
        if doc is None:
            why = (f"{overlay} cannot be used: {reason}" if reason
                   else "no installed overlay manifest")
            self.errors.append(f"{where}overlays.{overlay}: {why}")
            return
        for mode in MODES:
            if states[mode] == ASK and "screen" not in doc:
                self.errors.append(
                    f"{where}overlays.{overlay}.{mode}: ask needs a screen,"
                    f" and {overlay} declares none")
        self.overlays[overlay] = OverlayState(
            overlay, name, {mode: states[mode] for mode in MODES}, doc)
        self._add_own(doc, Owned(None, name, overlay))

    def _add_own(self, doc: dict, owner: Owned) -> None:
        """The processes, checks, secrets, options and hooks of DOC"""
        for kind, key in (("process", "processes"), ("check", "checks"),
                          ("secret", "secrets"), ("option", "options")):
            for item in doc.get(key) or []:
                self._add_item(kind, Owned(item, owner.appliance,
                                           owner.overlay))
        for process in doc.get("processes") or []:
            for listen in process.get("listen") or []:
                self._add_port(listen, Owned(process, owner.appliance,
                                             owner.overlay))
        for path in (doc.get("hooks") or {}).get("first_boot") or []:
            self.hooks.append(Owned(path, owner.appliance, owner.overlay))

    def _add_item(self, kind: str, owned: Owned) -> None:
        """Rule 18: a name once across the chain

        Only valid manifests reach here, and one file never repeats a
        name (rule 3), so a second one is always another manifest's.
        """
        name = owned.item["name"]
        first = self.items[kind].get(name)
        if first is None:
            self.items[kind][name] = owned
        else:
            self.errors.append(f"{kind} {name}: declared by {first.origin},"
                               f" and again by {owned.origin}")

    def _add_port(self, listen: dict, owned: Owned) -> None:
        """Rule 17: a (port, protocol) once, whatever the states

        As for names, a file never repeats a pair of its own.
        """
        pair = (listen["port"], listen["protocol"])
        first = self.ports.get(pair)
        if first is None:
            self.ports[pair] = owned
        else:
            self.errors.append(
                f"port {pair[0]}/{pair[1]}: declared by"
                f" {first.item['name']}, {first.origin}, and again by"
                f" {owned.item['name']}, {owned.origin}")

    def refuse(self, chain: list[dict]) -> dict:
        """`refuses` of each appliance of the chain (keel-opencloud#12):
        an overlay a base carries is disabled in every mode; the name of
        each refused overlay to the appliance that refuses it"""
        names = [doc["name"] for doc in chain]
        refused = {}
        for doc in chain:
            name = doc["name"]
            for overlay in doc.get("refuses") or []:
                state = self.overlays.get(overlay)
                if (state is None or names.index(state.appliance)
                        >= names.index(name)):
                    self.errors.append(
                        f"{_where(name, self.top)}refuses: {overlay} is not"
                        f" an overlay that a base of {name} carries")
                    continue
                refused.setdefault(overlay, name)
                self.overlays[overlay] = OverlayState(
                    overlay, state.appliance,
                    {mode: DISABLED for mode in MODES}, state.manifest)
        return refused

    def requires_errors(self) -> list[str]:
        """Rule 15: what an enabled (or ask) overlay requires is enabled"""
        errors = []
        for state in self.overlays.values():
            where = _where(state.appliance, self.top)
            key = f"{where}overlays.{state.name}"
            for required in state.manifest.get("requires") or []:
                other = self.overlays.get(required)
                if other is None:
                    errors.append(f"{key}: requires {required}, which no"
                                  " appliance of the chain carries")
                    continue
                for mode in MODES:
                    mine, theirs = state.states[mode], other.states[mode]
                    if mine in (ENABLED, ASK) and theirs != ENABLED:
                        errors.append(
                            f"{key}.{mode}: {mine}, but {state.name}"
                            f" requires {required}, which is {theirs} in"
                            f" {mode}")
        return errors


def _application(chain: list[dict], top: str, builder: _Builder
                 ) -> tuple[Owned | None, tuple[Owned, ...], list[str]]:
    """Rules 19, 21 and 23 for the application of the chain, if any

    services, workers, web and hooks.migrate have one owner: the one
    manifest of the chain that declares them, or the top when more than
    one does.  state adds up along the chain, base first (0068 section 3,
    keel#246), so a manifest that declares only state owns nothing.
    """
    owners = [doc for doc in chain if _owned_sections(doc)]
    if len(owners) > 1 and any(doc["name"] != top for doc in owners):
        names = [doc["name"] for doc in owners]
        return None, (), [f"application sections: declared by"
                          f" {' and by '.join(names)}; only the top of"
                          f" the chain ({top}) may declare them when"
                          " more than one manifest has them"]
    state, paths, errors = _merged_state(chain, top)
    owned = application_of(owners[0]) if owners else {}
    if state:
        owned[STATE] = state
    found = {key: owned[key] for key in (*APP_SECTIONS, "hooks")
             if key in owned}
    if not found:
        return None, (), []
    errors.extend(_embedded_errors(found.get("services") or {},
                                   builder.overlays))
    errors.extend(_state_data_errors(state, builder.overlays))
    return Owned(found, top), paths, errors


def _owned_sections(doc: dict) -> dict:
    """The single-owner application sections of DOC: all but state"""
    return {key: value for key, value in application_of(doc).items()
            if key != STATE}


def _merged_state(chain: list[dict], top: str
                  ) -> tuple[dict, tuple[Owned, ...], list[str]]:
    """state.replicate and state.exclude of the chain, base first, once each"""
    entries, paths, excludes, errors = [], [], [], []
    for doc in chain:
        state = doc.get(STATE) or {}
        for entry in state.get("replicate") or []:
            path = entry.get("path") if isinstance(entry, dict) else entry
            if all(path != owned.item for owned in paths):
                entries.append(entry)
                paths.append(Owned(path, doc["name"]))
        for index, path in enumerate(state.get("exclude") or []):
            if path not in excludes:
                excludes.append(path)
            errors.extend(_exclude_error(doc["name"], top, index, path))
    replicated = [owned.item for owned in paths]
    errors = _nested_errors(paths) + [
        error for error, path in errors
        if not excluded_inside(path, replicated)]
    state = {}
    if entries:
        state["replicate"] = entries
    if excludes:
        state["exclude"] = excludes
    return state, tuple(paths), errors


def _exclude_error(name: str, top: str, index: int,
                   path: str) -> list[tuple[str, str]]:
    """The error an exclude of NAME gets if no merged path holds it"""
    return [(f"{_where(name, top)}state.exclude[{index}]: {path} is inside"
             " no replicated path", path)]


def _nested_errors(paths: list[Owned]) -> list[str]:
    """Two manifests' replicated paths never sit one inside the other

    Within one file the shape check already refuses it.
    """
    errors = []
    for index, owned in enumerate(paths):
        for earlier in paths[:index]:
            if earlier.appliance == owned.appliance:
                continue
            if inside(owned.item, earlier.item):
                inner, outer = owned, earlier
            elif inside(earlier.item, owned.item):
                inner, outer = earlier, owned
            else:
                continue
            errors.append(f"state.replicate: {inner.item}, from"
                          f" {inner.appliance}, is inside {outer.item}, from"
                          f" {outer.appliance}")
    return errors


def _embedded_errors(services: dict, overlays: dict) -> list[str]:
    """Rule 21: an embedded service has its engine's overlay enabled"""
    errors = []
    for name, service in services.items():
        engine = service["engine"]
        engines = engine if isinstance(engine, list) else [engine]
        for mode in MODES:
            if service["placement"][mode] != EMBEDDED:
                continue
            if not any((state.manifest.get("provides") or {}).get("engine")
                       in engines and state.states[mode] == ENABLED
                       for state in overlays.values()):
                errors.append(
                    f"services.{name}.placement.{mode}: embedded, but no"
                    " overlay of the chain that provides"
                    f" {' or '.join(engines)} is enabled in {mode}")
    return errors


def _state_data_errors(state: Any, overlays: dict) -> list[str]:
    """Rule 23: a replicated path is never inside an overlay's data"""
    errors = []
    for index, path in replicate_paths(state):
        for overlay in overlays.values():
            for data in overlay.manifest.get("data") or []:
                if inside(path, data["path"]):
                    errors.append(
                        f"state.replicate[{index}]: {path} is inside"
                        f" {data['path']}, the data of {overlay.name}")
    return errors
