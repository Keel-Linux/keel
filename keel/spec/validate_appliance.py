# Copyright (c) 2026 KeelLinux maintainers
"""The spec's appliance, installation and overlays (decision 0041)

Two layers, as for secrets. The structure of the three sections is
checked on its own (validate_appliance): the names have the manifest's
shape, the mode is one of 0028's three, and a state is `enabled` or
`disabled`. Holding the spec against the installed manifests, rules 25
to 27 of docs/manifest-v1.md, needs facts the manifests declare
(against_manifests); keel.manifest.facts gathers them under a root, so
this module reads no file and imports nothing of keel.manifest.
"""

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any

from keel.spec.constants import INSTALLATION_MODES, OVERLAY_STATES, SECRET_VARS
from keel.spec.fields import mapping_error

# the manifest's name rule (docs/manifest-v1.md, "Top level"), matched
# whole: `$` would let a trailing newline through
NAME_RE = re.compile(r"[a-z][a-z0-9-]*\Z")
MAX_NAME = 32
NAME_RULE = "[a-z][a-z0-9-]*, at most 32 characters"
ASK = "ask"
SECTION_KEYS = {"appliance": ("name",), "installation": ("mode",)}
# optional keys of a section, checked by their own rule
OPTIONAL_KEYS = {"appliance": ("vip",), "installation": ("role",)}
ETCD = "etcd"
ETCD_MODE = "cloud_advanced"
# installation.role (decision 0045, section 11; 0101, point 3): the
# witness, an etcd voter that also observes the pairs, and the observer,
# no etcd member, that reads and writes etcd as a client of the voters.
# A node with no role is a data node, or a witness of before the role
WITNESS = "witness"
OBSERVER = "observer"
ROLES = (WITNESS, OBSERVER)


@dataclass(frozen=True)
class ManifestFacts:
    """What the resolved chain of the spec's appliance declares

    `overlays` maps each overlay of the chain, in chain order, to what it
    requires; `secrets` maps a secret's name to its generate policy and
    who declared it; `options` pairs each option with who declared it.
    `problems` says why the manifests cannot be used, which is rule 25's
    first error. `resolved` is the keel.manifest Resolved the facts came
    from, for the planners that need more than the rules do.

    `defaults` maps each overlay to its state per mode, as the manifests
    give it; `recorded` is what the spec declared when it was last
    applied (keel.spec.overlayrecord), None when nothing is recorded.
    Together they tell an overlay the chain gained on an upgrade from one
    the spec dropped (undeclared_defaults).
    """

    appliance: str
    chain: tuple[str, ...] = ()
    overlays: dict = field(default_factory=dict)
    secrets: dict = field(default_factory=dict)
    options: tuple = ()
    problems: tuple[str, ...] = ()
    resolved: Any = None
    defaults: dict = field(default_factory=dict)
    recorded: frozenset[str] | None = None
    # the installation modes the chain allows, and whether the appliance
    # may be the cloud advanced witness (decision 0076); what confconsole
    # offers on its Mode and Role screens
    modes: tuple[str, ...] = INSTALLATION_MODES
    witness: bool = False
    # the overlays an appliance of the chain refuses, each to that
    # appliance (keel-opencloud#12): never enabled, and the installer
    # does not ask about them
    refused: dict = field(default_factory=dict)


def is_name(value: Any) -> bool:
    return (isinstance(value, str) and len(value) <= MAX_NAME
            and bool(NAME_RE.fullmatch(value)))


def validate_appliance(doc: dict,
                       paired_vips: tuple[str, ...] = ()) -> list[str]:
    """The structure of appliance, installation and overlays;
    `paired_vips` as validate_vip takes them"""
    errors = []
    for key, fields in SECTION_KEYS.items():
        errors += _section(key, doc.get(key), fields)
    overlays = doc.get("overlays")
    error = mapping_error("overlays", overlays)
    if error:
        return errors + [error]
    if overlays and not isinstance(doc.get("appliance"), dict):
        errors.append("overlays: needs appliance.name, the appliance whose"
                      " overlays these are")
    for name, state in (overlays or {}).items():
        errors += _state(name, state)
    errors += _etcd_mode(doc, overlays or {})
    errors += _role(doc, overlays or {})
    return errors + validate_vip(doc, paired_vips)


def declared_role(doc: dict) -> str | None:
    """installation.role, or None"""
    installation = doc.get("installation")
    role = installation.get("role") if isinstance(installation,
                                                  dict) else None
    return role if role in ROLES else None


def _role(doc: dict, overlays: dict) -> list[str]:
    installation = doc.get("installation")
    if not isinstance(installation, dict) or "role" not in installation:
        return []
    role = installation["role"]
    if role not in ROLES:
        return [f"installation.role: must be witness or observer ({role})"]
    mode = installation.get("mode")
    if mode != ETCD_MODE:
        return ["installation.role: the witness and the observers are of"
                f" {ETCD_MODE} installations only, and installation.mode is"
                f" {mode or 'not declared'}"]
    errors = []
    appliance = doc.get("appliance")
    if isinstance(appliance, dict) and appliance.get("vip"):
        errors.append("installation.role: a member of a pair (appliance.vip)"
                      " is never the witness nor an observer")
    state = overlays.get(ETCD)
    if role == WITNESS and state != "enabled":
        errors.append("installation.role: witness is an etcd voter:"
                      " overlays.etcd must be enabled")
    if role == OBSERVER and state == "enabled":
        errors.append("installation.role: observer is no etcd member:"
                      " overlays.etcd must be disabled")
    return errors


def _etcd_mode(doc: dict, overlays: dict) -> list[str]:
    """etcd runs only in cloud advanced (0041, "Resolved"; 0048, second
    round, point 5): the mesh never changes the mode by itself"""
    if overlays.get(ETCD) != "enabled":
        return []
    installation = doc.get("installation")
    mode = installation.get("mode") if isinstance(installation, dict) \
        else None
    if mode == ETCD_MODE:
        return []
    return [f"overlays.{ETCD}: etcd runs in cloud advanced installations"
            f" only, and installation.mode is {mode or 'not declared'}"]


def _section(key: str, value: Any, fields: tuple[str, ...]) -> list[str]:
    error = mapping_error(key, value)
    if error or value is None:
        return [error] if error else []
    errors = [f"{key}.{name}: unknown key" for name in value
              if name not in fields + OPTIONAL_KEYS.get(key, ())]
    for name in fields:
        if name not in value:
            errors.append(f"{key}.{name}: required")
    if "name" in value and not is_name(value["name"]):
        errors.append(f"{key}.name: must match {NAME_RULE}"
                      f" ({value['name']})")
    if "mode" in value and value["mode"] not in INSTALLATION_MODES:
        errors.append(f"{key}.mode: must be simple, cloud_simple or"
                      " cloud_advanced")
    if key == "appliance" and "vip" in value:
        errors += _vip(value["vip"])
    return errors


def _vip(value: Any) -> list[str]:
    """appliance.vip: one IPv6 address, the pair's VIP (decision 0049);
    held against the overlay by validate_vip"""
    try:
        if not isinstance(value, str) or "/" in value:
            raise ValueError(value)
        ipaddress.IPv6Address(value)
    except ValueError:
        return [f"appliance.vip: must be one IPv6 address, a /128 of the"
                f" overlay prefix ({value})"]
    return []


def validate_vip(doc: dict, paired_vips: tuple[str, ...] = ()) -> list[str]:
    """appliance.vip inside the overlay's VIP range, nobody's address,
    and only beside an overlay (decisions 0049, 0051)

    `paired_vips` are the VIPs the machine keeps a signed pair record
    for (keel.mesh.vippair.kept_vips), which a caller that knows the root
    gathers: such a VIP, paired before the range (0.23.3), may stay
    outside it."""
    appliance = doc.get("appliance")
    value = appliance.get("vip") if isinstance(appliance, dict) else None
    if value is None or _vip(value):
        return []
    overlay = ((doc.get("network") or {}).get("overlay") or {}).get(
        "wireguard")
    if not isinstance(overlay, dict) or not overlay.get("address"):
        return ["appliance.vip: needs network.overlay.wireguard: the VIP is"
                " an address of the mesh"]
    from keel.mesh.vip import problem
    try:
        found = problem(str(ipaddress.IPv6Address(value)), overlay,
                        paired_vips)
    except ValueError:
        return []
    return [found] if found else []


def _state(name: Any, state: Any) -> list[str]:
    key = f"overlays.{name}"
    if not is_name(name):
        return [f"{key}: not an overlay name ({NAME_RULE})"]
    if isinstance(state, bool):
        return [f"{key}: YAML reads on, off, yes and no as true or false;"
                " write enabled or disabled"]
    if state == ASK:
        return [f"{key}: ask is the manifest's: the spec records the"
                " answer, enabled or disabled"]
    if state not in OVERLAY_STATES:
        return [f"{key}: must be enabled or disabled"]
    return []


def against_manifests(doc: dict, facts: ManifestFacts | None) -> list[str]:
    """Rules 25 to 27; nothing when the spec names no appliance

    A value of the wrong shape is the structure check's error, reported
    there once, so these rules pass over it.
    """
    if facts is None or not isinstance(doc.get("appliance"), dict):
        return []
    if facts.problems:
        return [f"appliance.name: {problem}" for problem in facts.problems]
    return (_overlays(doc, facts)
            + _role_allowed(doc, facts)
            + _generate(doc.get("secrets"), facts)
            + _options(doc.get("app"), facts))


def _role_allowed(doc: dict, facts: ManifestFacts) -> list[str]:
    """The witness and the observers are Keel Core (decisions 0057,
    0076): the manifest's `witness: true`"""
    role = declared_role(doc)
    if role is None or facts.witness:
        return []
    return [f"installation.role: {role} needs an appliance whose manifest"
            f" says witness: true (Keel Core), and {facts.appliance} does"
            " not"]


def _overlays(doc: dict, facts: ManifestFacts) -> list[str]:
    """Rule 25: exactly the overlays of the chain, requires enabled

    An overlay the chain gained since the spec was last applied is not
    an error: it takes its default (undeclared_defaults), and the
    requires are held against the states with the defaults in.
    """
    declared = doc.get("overlays")
    declared = declared if isinstance(declared, dict) else {}
    states = {**declared, **undeclared_defaults(doc, facts)}
    mode = _mode(doc)
    errors = []
    for name in facts.overlays:
        if name not in states:
            errors.append(
                f"overlays.{name}: not declared; every overlay of the chain"
                f" of {facts.appliance} is written out, enabled or disabled"
                f" (decisions 0027, 0041){_no_default(name, facts, mode)}")
    chain = ", ".join(facts.chain)
    for name, state in states.items():
        if name not in facts.overlays:
            errors.append(f"overlays.{name}: not an overlay of the chain of"
                          f" {facts.appliance} ({chain})")
            continue
        if state != "enabled":
            continue
        if name in facts.refused:
            errors.append(
                f"overlays.{name}: enabled, but {facts.refused[name]}"
                f" refuses {name} (its manifest, refuses:): write disabled:"
                f" change overlays.{name} to disabled in this file, then run"
                " keel spec apply --system")
            continue
        for required in facts.overlays[name]:
            if states.get(required) != "enabled":
                errors.append(
                    f"overlays.{name}: enabled, but {name} requires"
                    f" {required}, which is {states.get(required)}")
    return errors


def _no_default(name: str, facts: ManifestFacts, mode: str | None) -> str:
    """Why an overlay the chain gained still has to be written out: its
    default is ask; nothing more to say when the spec dropped it"""
    recorded = facts.recorded is not None and name in facts.recorded
    default = facts.defaults.get(name, {})
    if recorded or mode is None or mode not in default:
        return ""
    return (f"; its default in {mode} is {default.get(mode)}, which a spec"
            " cannot take: write the answer, enabled or disabled")


def _mode(doc: dict) -> str | None:
    installation = doc.get("installation")
    mode = installation.get("mode") if isinstance(installation,
                                                  dict) else None
    return mode if mode in INSTALLATION_MODES else None


def undeclared_defaults(doc: dict, facts: ManifestFacts | None) -> dict:
    """The overlays the spec leaves out that take their manifest default

    An overlay of the chain the spec does not declare, and did not
    declare when it was last applied (or nothing was recorded), takes
    the state its manifest gives for the spec's installation mode: it
    came with an upgrade, and an upgrade never breaks a working machine.
    Not without a mode, which picks the column, nor for `ask`, which is
    a question only the installer puts. Name to state, in chain order.
    """
    if (facts is None or facts.problems
            or not isinstance(doc.get("appliance"), dict)):
        return {}
    mode = _mode(doc)
    declared = doc.get("overlays")
    declared = declared if isinstance(declared, dict) else {}
    if mode is None:
        return {}
    found = {}
    for name in facts.overlays:
        state = facts.defaults.get(name, {}).get(mode)
        if (name in declared or state not in OVERLAY_STATES
                or (facts.recorded is not None and name in facts.recorded)):
            continue
        found[name] = state
    return found


def with_defaults(doc: dict, facts: ManifestFacts | None) -> tuple[
        dict, dict]:
    """A copy of DOC with the undeclared defaults in, and those defaults

    DOC itself when there are none; the spec on disk is never rewritten.
    """
    defaulted = undeclared_defaults(doc, facts)
    if not defaulted:
        return doc, {}
    overlays = doc.get("overlays")
    overlays = overlays if isinstance(overlays, dict) else {}
    return {**doc, "overlays": {**overlays, **defaulted}}, defaulted


def default_warnings(doc: dict, facts: ManifestFacts | None,
                     defaulted: dict) -> list[str]:
    """One line per overlay that took its default, for validate and the
    other commands that read the spec"""
    mode = _mode(doc)
    refused = facts.refused if facts is not None else {}
    return [_refused_default(name, refused[name]) if name in refused else
            f"overlays.{name}: not declared (default: {state}): the chain"
            f" of {facts.appliance} gained it after this spec was last"
            f" applied, so it takes the manifest's default for {mode};"
            " write it out (decisions 0027, 0041)"
            for name, state in defaulted.items()]


def _refused_default(name: str, by: str) -> str:
    """The warning for a refused overlay the spec leaves out: it takes
    disabled, so apply stops it where it runs (keel-opencloud#12)"""
    return (f"overlays.{name}: not declared: {by} refuses {name} (its"
            " manifest, refuses:), so apply turns it off; write"
            f" {name}: disabled under overlays")


def allowed_secret(name: str, facts: ManifestFacts | None) -> bool:
    """Rule 26: the three names of the spec, or one a manifest declares"""
    return name in SECRET_VARS or (facts is not None
                                   and name in facts.secrets)


def unknown_secret(key: str, facts: ManifestFacts | None) -> str:
    if facts is None:
        return f"{key}: unknown secret"
    return (f"{key}: unknown secret: neither {', '.join(SECRET_VARS)} nor"
            f" a name the manifests of {facts.appliance} declare")


def _generate(secrets: Any, facts: ManifestFacts) -> list[str]:
    """Rule 26: `generate: true` is refused where a manifest says never"""
    errors = []
    for name, reference in (secrets if isinstance(secrets, dict)
                            else {}).items():
        policy, origin = facts.secrets.get(name, (None, None))
        if (policy == "never" and isinstance(reference, dict)
                and reference.get("generate")):
            errors.append(
                f"secrets.{name}: generate, but the manifest of {origin}"
                " says a person chooses it (generate: never); give a file")
    return errors


def _options(app: Any, facts: ManifestFacts) -> list[str]:
    """Rule 27: declared options, of their type; required ones present"""
    options = (app or {}).get("options") if isinstance(app, dict) else None
    if options is not None and not isinstance(options, dict):
        return []
    options = options or {}
    declared = {item["name"]: (item, origin)
                for item, origin in facts.options}
    errors = []
    for item, origin in facts.options:
        if "default" not in item and item["name"] not in options:
            errors.append(f"app.options.{item['name']}: required by"
                          f" {origin}, which gives no default")
    for name, value in options.items():
        if name not in declared:
            errors.append(f"app.options.{name}: not an option the"
                          f" manifests of {facts.appliance} declare")
            continue
        problem = option_problem(declared[name][0], value)
        if problem:
            errors.append(f"app.options.{name}: {problem}")
    return errors


def option_problem(option: dict, value: Any) -> str | None:
    """Why VALUE is not of the option's declared type, or None"""
    kind = option["type"]
    if kind == "boolean":
        return None if isinstance(value, bool) else "must be true or false"
    if kind == "integer":
        return (None if isinstance(value, int) and not isinstance(value, bool)
                else "must be an integer")
    if kind == "enum":
        values = option["values"]
        return (None if value in values
                else f"must be one of {', '.join(map(str, values))}")
    if not isinstance(value, str):
        return "must be a string"
    pattern = option.get("pattern")
    if pattern and not re.fullmatch(pattern, value):
        return f"does not match {pattern}"
    return None
