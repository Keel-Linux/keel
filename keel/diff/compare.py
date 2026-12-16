# Copyright (c) 2026 KeelLinux maintainers
"""Compare a declared spec with what inspect observed, field by field

Both documents are flattened to dotted leaf paths, the same paths the
inspect report uses, and compared leaf by leaf after normalisation, so a
spelling difference that means the same thing (an upper case keyword, an
address written long hand, a trailing dot on a domain) is not drift.

A value inspect wrote is compared as it stands, even when inspect also
noted something about that field it could not express; that is what
makes inspecting a machine and then diffing the result against it report
no drift. A field inspect could not infer at all is unknown, with
inspect's reason.
"""

import ipaddress
from collections.abc import Iterator

from keel.diff.report import (
    DRIFT,
    NOT_COMPARED,
    NOT_DECLARED,
    SAME,
    UNKNOWN,
    Comparison,
    FieldDiff,
)
from keel.inspect.report import NOT_INFERRED, Finding, Inspection
from keel.network import wireguard
from keel.spec.constants import TOP_LEVEL_KEYS
from keel.spec.origins import canonical as canonical_origin
from keel.spec.validate_mail import DEFAULT_PORT, DEFAULT_TLS

OBSERVED_SECTIONS = (
    "instance", "network", "tls", "security", "hub", "users", "locale",
    "database", "monitor", "appliance", "mail",
)
NOT_COMPARED_REASONS = {
    "secrets": "values are never read, on either side",
    "app": "inithooks.conf is root only and consumed at first boot, so app"
    " values leave no trace to compare",
    "first_login_wizard": "a first boot switch that leaves no trace on the"
    " running machine",
    "preseed": "raw hook variables that leave no trace on the running"
    " machine",
    "installation": "the mode is chosen once, at installation, and"
    " nothing on the machine records it (decision 0041)",
}
SECRET_REASON = "a secret reference; values are never read"
# Where a secret reference can stand outside the `secrets` section. Each is
# a mapping naming a backend, so the flattened paths below it are the
# reference and not fields of the machine.
SECRET_PREFIXES = (
    "database.server.replication.secret",
    "database.client.primary.secret",
    "network.overlay.wireguard.private_key",
    "mail.relay.password",
)
# A feature the spec turns off with one field. Its other fields stay in
# the file, ready for the day the switch is turned on, and are not
# compared meanwhile: nothing on the machine is supposed to match them.
DISABLED_FEATURES = {"tls.acme": "enabled", "monitor": "enabled"}
# What keel database dump reads and nothing on the machine shows: the
# numbers are limits on a command, and keel database status and the watch
# say how the dumps do.
DUMP_FIELD = "database.server.dump"
DUMP_REASON = ("settings of keel database dump; keel database status says"
               " how the dumps do")
# Fields diff does not compare and never repeats: the channels of the
# monitor (decision 0021), whose URLs can be credentials. apply writes
# them to /etc/keel/monitor.json, root only, for keel notify.
READ_FROM_SPEC = {
    "monitor.notify":
        "the channels are not compared: a webhook or topic URL can be a"
        " credential, and apply writes them for keel notify to"
        " /etc/keel/monitor.json, root only",
}
# Thresholds, compared as numbers, so 2 and 2.0 are one value
NUMERIC_PREFIXES = ("monitor.checks.",)
KEYWORD_FIELDS = (
    "security.alerts", "security.updates_at_first_boot", "hub.api_key",
)
# A field the first boot consumes and the machine keeps no record of.
FIRST_BOOT_FIELDS = {
    "security.updates_at_first_boot":
        "a first boot input: 95secupdates installs the pending security"
        " updates once, and the appliance's update schedule, which is what"
        " the machine shows, is the same whichever value was used",
}
# Consent the spec gives apply, which the machine keeps no record of.
CONSENT_FIELDS = {
    "tls.acme.agree_tos":
        "consent for apply to register a Let's Encrypt account; the machine"
        " keeps no record of it, only of the account",
}
DOMAIN_LEAVES = ("hostname", "fqdn", "domains")
ADDRESS_LEAVES = ("address", "ipv4_address")
HOST_LEAVES = ("gateway", "nameservers", "host", "listen")
# a WireGuard endpoint: host:port, an IPv6 literal in brackets
ENDPOINT_LEAVES = ("endpoint",)
# An origin an authorization names: an address, a prefix, a host pattern
# or a name. The prefix and the pattern that authorize the same range are
# one value in two spellings (keel.spec.origins). A name is never resolved
# here, so a description that names a host and a server that holds an
# address are drift and not a match, which is the whole reason for reading
# the origins off the server (docs/spec.md).
ORIGIN_LEAVES = ("allowed_from", "allowed_ips")
# Lists whose order carries no meaning: group membership is a set, and so
# are the addresses a server answers on and the origins it authorizes,
# and the prefixes a WireGuard peer is routed.
UNORDERED_LEAVES = ("groups", "listen", "allowed_from", "allowed_ips")
# Fields inspect derives from another one, so they are unknown together.
DERIVED_FROM = {"network.managed_by": "network.interfaces"}
# A field that describes nothing unless the declared role is one of these.
# The same rule as DISABLED_FEATURES, keyed on a value instead of a switch:
# an operator prepares a primary's authorizations on a standalone before
# promoting it, the way a certificate configuration is prepared behind
# tls.acme.enabled, and comparing them meanwhile reports drift on a correct
# description.
ROLE_ONLY = {
    "database.server.replication.primary": ("replica",),
    "database.server.replication.allowed_from": ("primary",),
}
ROLE_FIELD = "database.server.role"
MANAGED_BY_FIELD = "network.managed_by"
CONTAINER_REMEDY = (
    "To remove this message, change network.managed_by to host in the spec"
    " (keel#238)"
)
CONTAINER_OWNER_REASON = (
    "this is a container, so its host writes its interfaces; a spec that"
    " keel inspect wrote before keel#238 says file, and that is not drift."
    f" {CONTAINER_REMEDY}"
)
ROLE_REASON = (
    "the declared role is {role}, so this field describes nothing; it is"
    " compared when the role is {roles}"
)
# Drift that must never be turned into an action. diff writes nothing
# anywhere, so this is a note on the line and a rule in docs/diff.md: the
# operator reading the report is the one who could do the damage.
NEVER_CORRECTED = {
    (ROLE_FIELD, "replica", "primary"): (
        "never correct this automatically: the machine is a primary and"
        " demoting one destroys the data written to it since the replica"
        " last agreed. Demotion is an operator action"
    ),
    (ROLE_FIELD, "primary", "replica"): (
        "never correct this automatically: promoting a replica splits the"
        " pair into two writable servers unless the old primary is known to"
        " be gone. Promotion is an operator action"
    ),
}


READ_ONLY_FIELD = "database.server.read_only"
SEMI_SYNC_FIELD = "database.server.semi_sync"
DIVERGED_FIELD = "database.server.diverged"
VIP_FIELD = "appliance.vip"
# On a paired node the role is the VIP's and runtime state (0020, 0049):
# the declared one is the installation's, so the difference is
# information, never drift to repair
PAIR_ROLE_REASON = (
    "the role is runtime state on a paired node (appliance.vip, decisions"
    " 0020 and 0049): the VIP makes this node the {vip_role}, the server is"
    " a {observed}, and the declared {declared} is the installation's;"
    " nothing converges it"
)
SEMI_SYNC_NOTE = (
    "the primary commits without the replica's acknowledgement: it fell"
    " back to asynchronous replication after waiting 10 s for it, and a"
    " failover now loses the commits the replica has not received."
    " It turns semi-synchronous again by itself once the replica is back"
    " and caught up; keel database status says what the replica does"
)
SEMI_SYNC_NO_REPLICA_NOTE = (
    "the setting is on but no replica is connected to acknowledge"
    " commits: every write goes through without waiting, the same as"
    " asynchronous replication, and a failover now loses what the"
    " replica has not received. Semi-synchronous replication resumes"
    " once a replica connects and catches up"
)
DIVERGED_NOTE = (
    "this old primary holds transactions the new primary lacks ({errant}),"
    " so it stays read only and is not connected (decision 0049)."
    " Reseed it with keel spec apply --system-only"
    " --destroy-local-database, or reconcile by hand and run keel database"
    " follow"
)
READ_ONLY_NOTES = {
    True: (
        "the server is a replica and takes writes of its own, which its"
        " primary does not have: the first row both write stops"
        " replication. keel spec apply turns read_only on"
    ),
    False: (
        "the server is a {role}, and read only it refuses the"
        " application's writes. keel spec apply turns read_only off"
    ),
}


def compare(declared: dict, inspection: Inspection) -> Comparison:
    """Every observable field of `declared` against `inspection.spec`"""
    unknowns = not_inferred(inspection.findings)
    fields: list[FieldDiff] = []
    for section in TOP_LEVEL_KEYS:
        if section in OBSERVED_SECTIONS:
            fields += compare_section(
                section, declared.get(section), inspection.spec.get(section),
                unknowns,
            )
            if section == "network":
                fields = owner_of_a_container(fields)
            if section == "database":
                fields = pair_listen(fields, declared)
                fields = pair_role(fields, declared, inspection)
                fields += read_only(declared, inspection)
                fields += semi_sync(declared, inspection)
                fields += diverged(declared, inspection)
        elif section in declared and section in NOT_COMPARED_REASONS:
            fields.append(
                FieldDiff(section, NOT_COMPARED,
                          reason=NOT_COMPARED_REASONS[section])
            )
    return Comparison(inspection.root, tuple(fields))


def owner_of_a_container(fields: list[FieldDiff]) -> list[FieldDiff]:
    """`file` declared where inspect reads `host`: only a container reads
    so, and only a spec from before keel#238 says so. An upgrade must not
    make drift on a running node, so the line says what to change instead"""
    return [
        FieldDiff(one.field, NOT_COMPARED, one.declared, one.observed,
                  CONTAINER_OWNER_REASON)
        if one.field == MANAGED_BY_FIELD and one.status == DRIFT
        and str(one.declared) == "file" and str(one.observed) == "host"
        else one
        for one in fields
    ]


def paired(declared: dict) -> bool:
    appliance = declared.get("appliance")
    return isinstance(appliance, dict) and bool(appliance.get("vip"))


LISTEN_FIELD = "database.server.listen"


def pair_listen(fields: list[FieldDiff], declared: dict) -> list[FieldDiff]:
    """On a paired node the server binds the VIP and the overlay beside
    the declared addresses (keel.system.dbpair.bind_addresses), so
    neither the VIP nor an undeclared overlay address among the observed
    listen addresses is drift: they are compared without them"""
    if not paired(declared):
        return fields
    vip = canonical_origin(str(declared["appliance"]["vip"]))
    # the overlay addresses bind_addresses adds (keel#233)
    wg = ((declared.get("network") or {}).get("overlay") or {}) \
        .get("wireguard") or {}
    overlay = set()
    for key in ("address", "ipv4_address"):
        raw = wg.get(key)
        if raw:
            try:
                overlay.add(canonical_origin(
                    str(ipaddress.ip_interface(str(raw)).ip)))
            except ValueError:
                pass
    found = []
    for one in fields:
        if one.field != LISTEN_FIELD or one.status != DRIFT or \
                not isinstance(one.observed, list):
            found.append(one)
            continue
        declared_set = set(
            canonical_origin(str(item)) for item in one.declared
        ) if isinstance(one.declared, list) else set()
        implicit = {vip}
        for addr in overlay:
            if addr not in declared_set:
                implicit.add(addr)
        observed = [item for item in one.observed
                    if canonical_origin(str(item)) not in implicit]
        same = isinstance(one.declared, list) and sorted(
            canonical_origin(str(item)) for item in one.declared) == sorted(
            canonical_origin(str(item)) for item in observed)
        found.append(FieldDiff(one.field, SAME if same else DRIFT,
                               one.declared, observed, one.reason, one.note))
    return found


def pair_role(fields: list[FieldDiff], declared: dict,
              inspection: Inspection) -> list[FieldDiff]:
    """On a paired node with a claim, the role line is information"""
    if not paired(declared) or inspection.role is None:
        return fields
    observed_server = (inspection.spec.get("database") or {}).get("server")
    observed = str((observed_server or {}).get("role"))
    server = (declared.get("database") or {}).get("server") or {}
    return [
        FieldDiff(one.field, NOT_COMPARED, one.declared, inspection.role,
                  PAIR_ROLE_REASON.format(vip_role=inspection.role,
                                          observed=observed,
                                          declared=server.get("role")))
        if one.field == ROLE_FIELD and one.status == DRIFT else one
        for one in fields
    ]


def semi_sync(declared: dict, inspection: Inspection) -> list[FieldDiff]:
    """On a paired primary, commits are to wait for the replica (0031):
    the fallback to asynchronous replication is drift, and so is the
    setting on with no replica connected (keel#107)"""
    if not paired(declared):
        return []
    finding = next((one for one in inspection.findings
                    if one.field == SEMI_SYNC_FIELD), None)
    if finding is None:
        return []
    if finding.status == NOT_INFERRED:
        return [FieldDiff(SEMI_SYNC_FIELD, UNKNOWN, "on", None,
                          finding.source)]
    found = finding.value.split(" ", 1)[0]
    if inspection.role != "primary":
        return [FieldDiff(SEMI_SYNC_FIELD, NOT_COMPARED, None, finding.value,
                          reason="compared on the primary, whose commits"
                          " wait for the replica; this node is the"
                          f" {inspection.role or 'node of a pair without a'
                              ' claim yet'}")]
    clients = _semi_sync_clients(finding.value)
    if found == "on" and clients is not None and clients >= 1:
        return [FieldDiff(SEMI_SYNC_FIELD, SAME, "on", finding.value)]
    if found == "on" and clients is None:
        return [FieldDiff(SEMI_SYNC_FIELD, UNKNOWN, "on", finding.value,
                          "the status names no"
                          " Rpl_semi_sync_master_clients")]
    if found == "on":
        # setting on but no replica connected (keel#107)
        return [FieldDiff(SEMI_SYNC_FIELD, DRIFT, "on", finding.value,
                          note=SEMI_SYNC_NO_REPLICA_NOTE)]
    return [FieldDiff(SEMI_SYNC_FIELD, DRIFT, "on", finding.value,
                      note=SEMI_SYNC_NOTE)]


def _semi_sync_clients(shown: str) -> int | None:
    """The number of replicas acknowledging, from the shown value

    The format is 'on (N replica(s) acknowledging, ...)'. Returns None
    when the count could not be read ('?' or absent), so the caller
    can distinguish zero from unknown.
    """
    token = shown[shown.find("(") + 1:].lstrip().split(" ", 1)[0]
    try:
        return int(token)
    except ValueError:
        return None


def diverged(declared: dict, inspection: Inspection) -> list[FieldDiff]:
    """An old primary that came back holding what the new one lacks"""
    if not paired(declared) or not inspection.diverged:
        return []
    from keel.system.dbfollow import described
    errant = described(inspection.diverged)
    return [FieldDiff(DIVERGED_FIELD, DRIFT, "none", errant,
                      note=DIVERGED_NOTE.format(errant=errant))]


def read_only(declared: dict, inspection: Inspection) -> list[FieldDiff]:
    """Whether read_only agrees with the role the server has

    Not a field of the description: a replica is read only and every
    other role is writable, so the value is derived and not declared.
    From the observed role and not the declared one, as decision 0020
    has everything that depends on the role follow the role the machine
    holds: a replica promoted by hand is a writable primary, and the
    role line already says the description disagrees. On a paired node
    the role is the VIP's (0049).
    """
    server = (declared.get("database") or {}).get("server") or {}
    if server.get("role") is None:
        return []
    finding = next((
        one for one in inspection.findings if one.field == READ_ONLY_FIELD
    ), None)
    if finding is None:
        return []
    observed_server = (inspection.spec.get("database") or {}).get("server")
    role = str((observed_server or {}).get("role"))
    if paired(declared) and inspection.role is not None:
        role = inspection.role
    wanted = role == "replica"
    if finding.status == NOT_INFERRED:
        return [FieldDiff(READ_ONLY_FIELD, UNKNOWN, wanted, None,
                          finding.source)]
    found = finding.value == "true"
    if found == wanted:
        return [FieldDiff(READ_ONLY_FIELD, SAME, wanted, found)]
    return [FieldDiff(READ_ONLY_FIELD, DRIFT, wanted, found,
                      note=READ_ONLY_NOTES[wanted].format(role=role))]


def not_inferred(findings: tuple[Finding, ...]) -> dict[str, str]:
    """The reasons inspect gave for every field it could not infer"""
    reasons: dict[str, list[str]] = {}
    for finding in findings:
        if finding.status == NOT_INFERRED:
            reasons.setdefault(finding.field, []).append(finding.source)
    return {field: "; ".join(found) for field, found in reasons.items()}


def compare_section(
    section: str, declared: object, observed: object, unknowns: dict[str, str]
) -> list[FieldDiff]:
    if section == "hub" and isinstance(
        (declared or {}).get("api_key"), dict
    ):
        return [FieldDiff("hub.api_key", NOT_COMPARED, reason=SECRET_REASON)]
    if section == "monitor" and isinstance(declared, dict) \
            and "enabled" not in declared:
        # apply turns off a declared section that does not say enabled:
        # true (keel#46), so diff reads it the same way; a section that is
        # not declared at all (None, a bare `monitor:` too) stays not
        # declared, as apply leaves it
        declared = {**declared, "enabled": False}
    if section == "network" and isinstance(declared, dict):
        # the access network is compared with what apply renders
        # (keel.diff.access), not with what inspect reads (decision 0098)
        declared = {key: value for key, value in declared.items()
                    if key != "access"}
        declared = with_overlay_defaults(with_slaac_default(declared))
    if section == "network":
        declared, observed = peers_by_key(declared), peers_by_key(observed)
    if section == "mail":
        declared = with_relay_defaults(declared)
    wanted = dict(flatten(section, declared or {}))
    found = dict(flatten(section, observed or {}))
    skipped = not_compared(section, wanted)
    # inspect reads the channels back (keel#60), so the observed side
    # carries them too, and is withheld like the declared one
    fields = [
        FieldDiff(path, NOT_COMPARED,
                  None if withheld(path) else value,
                  None if withheld(path) else found.get(path),
                  skipped[path])
        if path in skipped
        else compare_field(path, value, found.get(path), unknowns)
        for path, value in wanted.items()
    ]
    fields += [
        FieldDiff(path, NOT_DECLARED, None,
                  None if withheld(path) else value)
        for path, value in found.items()
        if path not in wanted
    ]
    return fields


def with_relay_defaults(mail: object) -> object:
    """The port and the TLS level apply writes when the relay names none
    (0092), so a relay declared without them is compared as written"""
    if not isinstance(mail, dict) or not isinstance(mail.get("relay"), dict):
        return mail
    relay = {"port": DEFAULT_PORT, "tls": DEFAULT_TLS, **mail["relay"]}
    return {**mail, "relay": relay}


def with_slaac_default(network: dict) -> dict:
    """A static ipv6 block without `slaac` keeps SLAAC (keel#45)

    The default is what apply writes, so a machine whose file turns SLAAC
    off is drift against a spec that does not say `slaac: false`, and
    removing that line from a spec gives SLAAC back. A copy; the spec is
    not changed.
    """
    interfaces = network.get("interfaces")
    if not isinstance(interfaces, dict):
        return network
    completed = {}
    for name, iface in interfaces.items():
        ipv6 = (iface or {}).get("ipv6") if isinstance(iface, dict) else None
        if isinstance(ipv6, dict) and ipv6.get("method") == "static" \
                and "slaac" not in ipv6:
            iface = {**iface, "ipv6": {**ipv6, "slaac": True}}
        completed[name] = iface
    return {**network, "interfaces": completed}


def with_overlay_defaults(network: dict) -> dict:
    """The overlay's interface and port, and each peer's keepalive, as
    apply renders them when the spec leaves them out, so a machine
    carrying them is not drift, and one without the keepalive is. A copy.
    """
    overlay = network.get("overlay")
    wg = overlay.get("wireguard") if isinstance(overlay, dict) else None
    if not isinstance(wg, dict):
        return network
    wg = {"interface": wireguard.DEFAULT_INTERFACE,
          "listen_port": wireguard.DEFAULT_PORT, **wg}
    if isinstance(wg.get("peers"), list):
        wg["peers"] = [
            {"persistent_keepalive": wireguard.DEFAULT_KEEPALIVE, **peer}
            if isinstance(peer, dict) else peer for peer in wg["peers"]]
    return {**network, "overlay": {**overlay, "wireguard": wg}}


def peers_by_key(network: object) -> object:
    """The overlay's peers keyed by public key, on either side

    A peer is known by its key and the order of the list means nothing,
    so each peer's fields are compared with the same peer's on the
    machine (`network.overlay.wireguard.peers.<key>.endpoint`), and a
    peer on one side only is one line, not a shifted list. A copy.
    """
    if not isinstance(network, dict):
        return network
    overlay = network.get("overlay")
    wg = overlay.get("wireguard") if isinstance(overlay, dict) else None
    if not isinstance(wg, dict) or not isinstance(wg.get("peers"), list):
        return network
    peers = {
        str(peer.get("public_key")): {
            name: value for name, value in peer.items()
            if name != "public_key"
        }
        for peer in wg["peers"] if isinstance(peer, dict)
    }
    wg = {**wg, "peers": peers}
    return {**network, "overlay": {**overlay, "wireguard": wg}}


def not_compared(section: str, wanted: dict[str, object]) -> dict[str, str]:
    """Every declared path of this section that diff deliberately skips"""
    skipped = {
        path: reason
        for path, reason in (FIRST_BOOT_FIELDS | CONSENT_FIELDS).items()
        if path in wanted
    }
    skipped.update({
        path: reason for field, reason in READ_FROM_SPEC.items()
        for path in wanted if _under(path, field)
    })
    skipped.update(disabled(section, wanted))
    skipped.update(other_role(wanted))
    skipped.update(secret_references(wanted))
    skipped.update({path: DUMP_REASON for path in wanted
                    if _under(path, DUMP_FIELD)})
    return skipped


def withheld(path: str) -> bool:
    """A declared value diff never repeats, even in its JSON: a webhook
    or ntfy topic URL is a credential of its own"""
    return any(_under(path, field) for field in READ_FROM_SPEC)


def other_role(wanted: dict[str, object]) -> dict[str, str]:
    """The declared paths that the declared role has nothing to say about

    A standalone or a replica may carry a primary's authorization list, and
    a primary may carry the endpoint it would replicate from after a
    demotion; both are a promotion or a demotion prepared in advance, and
    the machine is not supposed to carry either meanwhile. The role itself
    is always compared.
    """
    role = wanted.get(ROLE_FIELD)
    if role is None:
        return {}
    skipped = {}
    for field, roles in ROLE_ONLY.items():
        if str(role) in roles:
            continue
        reason = ROLE_REASON.format(role=role, roles=" or ".join(roles))
        skipped.update({
            path: reason for path in wanted if _under(path, field)
        })
    return skipped


def _under(path: str, field: str) -> bool:
    """Whether a flattened leaf path is that field or a leaf of it"""
    return path == field or path.startswith(f"{field}.")


def secret_references(wanted: dict[str, object]) -> dict[str, str]:
    """Every declared path that is part of a secret reference

    A credential is a reference and its value is never read, on either
    side, so the path that names the file is not a field to compare. The
    same rule as the `secrets` section and `hub.api_key`, written as a
    table because the database section has one on each side.
    """
    return {
        path: SECRET_REASON for path in wanted
        if any(_under(path, prefix) for prefix in SECRET_PREFIXES)
    }


def disabled(section: str, wanted: dict[str, object]) -> dict[str, str]:
    """The declared paths of a feature the spec turned off, and why

    The switch itself is always compared: turning a feature on behind the
    spec's back is drift. What the switch governs is not, because the
    machine is not supposed to carry it, and refusing the settings in the
    schema instead would leave an operator nowhere to prepare them.
    """
    off: dict[str, str] = {}
    for feature, switch in DISABLED_FEATURES.items():
        if feature != section and not feature.startswith(f"{section}."):
            continue
        key = f"{feature}.{switch}"
        if wanted.get(key):
            continue
        state = "false" if key in wanted else "not declared"
        reason = (
            f"{feature} is off in the spec ({switch} is {state}), so what it"
            f" governs is not compared; it takes effect when {switch}"
            " becomes true"
        )
        off.update({
            path: reason for path in wanted
            if path.startswith(f"{feature}.") and path != key
        })
    return off


def compare_field(
    path: str, declared: object, observed: object, unknowns: dict[str, str]
) -> FieldDiff:
    if observed is None:
        reason = unknown_reason(path, unknowns)
        if reason is not None:
            return FieldDiff(path, UNKNOWN, declared, None, reason)
        return FieldDiff(path, DRIFT, declared, None, note=note(
            path, declared, None
        ))
    if normalize(path, declared) == normalize(path, observed):
        return FieldDiff(path, SAME, declared, observed)
    return FieldDiff(path, DRIFT, declared, observed, note=note(
        path, declared, observed
    ))


def note(path: str, declared: object, observed: object) -> str:
    """The warning that belongs on this drift, when there is one

    Every drift is the operator's to act on, and one of them can destroy
    data if it is acted on the wrong way round, so the line says which.
    """
    return NEVER_CORRECTED.get(
        (path, str(declared), str(observed)), ""
    )


def unknown_reason(path: str, unknowns: dict[str, str]) -> str | None:
    """The most specific not-inferred finding covering `path`, if any"""
    matching = [
        field for field in unknowns
        if path == field or path.startswith(f"{field}.")
    ]
    if matching:
        return unknowns[max(matching, key=len)]
    source = DERIVED_FROM.get(path)
    if source is None:
        return None
    return unknown_reason(source, unknowns)


def flatten(prefix: str, mapping: dict) -> Iterator[tuple[str, object]]:
    """Dotted leaf paths; mappings recurse, lists and scalars are leaves

    A null value declares nothing (`users.bob:` with no keys) and is left
    out, as an absent key would be.
    """
    for key, value in mapping.items():
        path = f"{prefix}.{key}"
        if isinstance(value, dict):
            yield from flatten(path, value)
        elif value is not None:
            yield path, value


def normalize(path: str, value: object) -> object:
    """The comparable form of one value"""
    if isinstance(value, list):
        items = tuple(normalize(path, item) for item in value)
        if path.rsplit(".", 1)[-1] in UNORDERED_LEAVES:
            return tuple(sorted(items, key=str))
        return items
    if isinstance(value, bool):
        return "true" if value else "false"
    text = str(value).strip()
    leaf = path.rsplit(".", 1)[-1]
    if path in KEYWORD_FIELDS or leaf in DOMAIN_LEAVES:
        return text.lower().rstrip(".")
    if leaf in ORIGIN_LEAVES:
        return canonical_origin(text)
    if leaf in ADDRESS_LEAVES:
        return _address(text, ipaddress.ip_interface)
    if leaf in HOST_LEAVES:
        return _address(text, ipaddress.ip_address)
    if leaf in ENDPOINT_LEAVES:
        return wireguard.canonical_endpoint(text)
    if path.startswith(NUMERIC_PREFIXES):
        return _number(text)
    return text


def _address(text: str, parse) -> str:
    try:
        return str(parse(text))
    except ValueError:
        return text


def _number(text: str) -> str:
    try:
        return repr(float(text))
    except ValueError:
        return text


