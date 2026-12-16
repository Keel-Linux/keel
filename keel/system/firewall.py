# Copyright (c) 2026 KeelLinux maintainers
"""Plan the firewall derived from the manifests (decisions 0041, 0097)

Decision 0097: keel writes /etc/keel/firewall/keel-manifest.nft
(keel.manifest.firewall) in every mode, and loads it, in one of the
states of the spec's `firewall.state`:

- `enforce`: a drop policy;
- `report`: the same rules, which drop nothing and count what enforce
  would drop;
- `off`: keel's file and table are removed, and the plan warns.

`enabled: true` is enforce. With no word (no section, or `enabled:
false`), the node is in report, and rule B, the maintainer's answer of
2026-11-23, decides when it goes to enforce: only at an apply a person
runs (`attended`, which keel spec apply passes and keel mesh never
does), and only when each socket on an address that is not a loopback
belongs to a unit of the manifests (keel.system.listeners). Else it
stays in report and the plan says which sockets keep it there. Once
keel's file is in enforce, that file is the record: no apply without a
word moves it back. keel mesh applies the whole spec every 15 minutes
with no person, so it never begins enforcement, not even where the spec
says enforce: it keeps report until a person applies.

A firewall that cuts SSH on a VM is a lockout, so every guard is here,
before anything is written:

- the ruleset lets in the loopback, established and related traffic
  (the session that runs apply lives through the change), ICMPv6 and
  the DHCP client replies, whatever the manifests say;
- every port sshd listens on is opened, and named where the manifests
  do not open it; when those ports cannot be determined, the step is
  refused and nothing moves;
- nothing moves while a network change waits for `keel network
  confirm` (decision 0018): the confirmation comes over a new session,
  and a ruleset changed in the window could be what refuses it;
- `nft -c` checks the file before `nft -f` loads it, and the load is
  one transaction, so a file nft refuses leaves the table as it was;
- a file at that path keel did not write is never replaced.

keel-firewall.service loads the file at boot, so the table survives a
reboot; nothing but keel's own `inet keel` table is ever touched.

Decision 0098, answer 6, B: the ports sshd listens on open on IPv6 and
on the access interface only. Closing 22 on IPv4 can lock a person out,
so keel does it only where the live node has a global IPv6 address
(not a unique local one) and an IPv6 default route, and the first time
only at an apply a person runs; from then on keel's file is the record.
The first boot's run is not a person (keel#328), although its apply is
attended for rule B: it keeps IPv4 22 open. A run with no person keeps
what keel's file says of IPv4 22, also while IPv6 is gone for a moment. A node with no global IPv6 address
keeps 22 on both families, and the plan says that keel refuses to close
it. Under --root, where nothing live is seen, 22 stays on both.
"""

import ipaddress
from typing import NamedTuple

from keel.manifest.firewall import (
    ENFORCE,
    OFF,
    PATH,
    REPORT,
    Access,
    Allow,
    Patroni,
    Ruleset,
    exposed,
    file_ssh_ipv6_only,
    file_state,
    keel_owns,
    render,
)
from keel.network import access as accessnet
from keel.manifest.resolve import Resolved
from keel.network import wireguard
from keel.spec.validate_firewall import declared_state
from keel.system.actions import (
    Action,
    Attempt,
    Forewarn,
    InstallRuleset,
    KeepCopy,
    Note,
    Plan,
    RecordState,
    Refuse,
    RemoveFile,
    Run,
    Step,
    WriteFile,
)
from keel.system.dbmariadb import overlay_addresses
from keel.system.fwrecord import COPY, ruleset_hash
from keel.system.fwstate import (
    BOOT_UNIT,
    RECORD,
    WATCH_TIMER,
    WATCH_UNIT,
    FirewallState,
)
from keel.system.listeners import classify, declared_units, unopened

FIELD = "derived.firewall"
MODE = 0o600
TABLE_ARGS = ("inet", "keel")
OFF_WARNING = ("off in the spec: no inbound rule of keel's protects this"
               " node; `firewall.state: enforce` closes it")
UNATTENDED = ("report: only an apply a person runs (keel spec apply"
              " --system) moves this node to enforce")
UNATTENDED_DECLARED = ("report until an apply a person runs: the spec says"
                       " enforce, and keel mesh never begins enforcement"
                       " (decision 0097)")
KEPT = ("enforce, as keel's file already says; `firewall.state: report`"
        " goes back")
KEPT_RECORD = ("enforce, as keel's record says (/var/lib/keel/firewall/"
               "state): the file is empty, cut or missing;"
               " `firewall.state: report` goes back")
KEPT_TABLE = ("enforce, as the loaded table inet keel says (policy drop):"
              " its file and keel's record are gone; `firewall.state:"
              " report` goes back")
NO_APPLIANCE = ("no appliance manifest is resolved: keel writes no firewall,"
                " and no inbound rule of keel's protects this node")
PROMOTED = ("enforce: each socket on an address that is not a loopback"
            " belongs to a unit of the manifests (decision 0097, B)")


def written_by_keel(state: FirewallState) -> bool:
    """keel's file, also empty or cut (keel_owns): keel writes it again"""
    return state.file.readable and keel_owns(state.file.text)


def waiting_notice(sockets: list[str]) -> str:
    """What the administrator is told when rule B keeps a node in report

    The plan says it. When the ntfy notice of decision 0085 is built,
    this is the text it sends for a node that waits in report (decision
    0097, work item 15); keel has no such sender today.
    """
    return ("report: enforce waits, because these sockets belong to no"
            f" unit of the manifests: {'; '.join(sockets)}. Declare each in"
            " firewall.allow, or stop it, or set firewall.state: enforce;"
            " then run keel spec apply --system")


def plan_firewall(doc: dict, resolved: Resolved | None,
                  state: FirewallState | None, live: bool,
                  available: frozenset[str],
                  attended: bool = False) -> list[Step]:
    if resolved is None or state is None:
        if not live:
            return []
        return [Step(FIELD, (Note(NO_APPLIANCE),))]
    declared = declared_state(doc)
    if declared == OFF:
        return [Step(FIELD, (Note(OFF_WARNING),)
                     + off(state, live, available))]
    return [Step(FIELD, on(doc, resolved, state, live, available,
                           declared, attended))]


def off(state: FirewallState, live: bool,
        available: frozenset[str]) -> tuple[Action, ...]:
    actions: list[Action] = []
    if written_by_keel(state):
        actions.append(RemoveFile(PATH, f"remove /{PATH}, which keel wrote:"
                                  " the firewall is off in the spec"))
    if state.recorded != "off":
        actions.append(RecordState("off", (
            f"record /{RECORD}: off, so the watch knows it from a file of"
            " keel's")))
    if live and state.loaded is not None and "nft" in available:
        actions.append(Run(("nft", "delete", "table", *TABLE_ARGS),
                           "remove keel's table: the firewall is off in"
                           " the spec"))
    return tuple(actions) or (Note("unchanged (off)"),)


def overlay_of(doc: dict) -> dict | None:
    found = ((doc.get("network") or {}).get("overlay") or {}).get(
        "wireguard")
    return found if isinstance(found, dict) else None


def allow_of(doc: dict) -> tuple[Allow, ...]:
    """The spec's firewall.allow, validated before apply reads it"""
    firewall = doc.get("firewall")
    items = firewall.get("allow") if isinstance(firewall, dict) else None
    return tuple(Allow(item["port"], item["protocol"],
                       tuple(str(source) for source in item.get("from")
                             or ()))
                 for item in items or ())


def access_of(doc: dict, installed: str | None = None) -> Access | None:
    """The spec's network.access as the ruleset needs it; INSTALLED the
    node's database engine, for a spec that declares none (keel#340)"""
    found = accessnet.section(doc)
    if found is None:
        return None
    try:
        address = str(accessnet.address(found).ip)
    except (KeyError, ValueError):
        return None
    return Access(accessnet.interface(found), accessnet.port(found),
                  address, accessnet.relay_ports(doc, installed))


SSH_NARROWED = ("SSH: tcp {ports} on {where} only; IPv4 is closed"
                " (decision 0098, answer 6, B)")
SSH_NO_IPV6 = ("SSH stays open on IPv4 too: keel refuses to close tcp"
               " {ports} on IPv4 on a node with no global IPv6 address and"
               " IPv6 default route ({why}; decision 0098, answer 6)")
SSH_UNATTENDED = ("SSH stays open on IPv4 until an apply a person runs"
                  " (keel spec apply --system) closes it (decision 0098,"
                  " answer 6)")
SSH_BOOT_RUN = ("SSH stays open on IPv4: the first boot's run applies with"
                " no person there; an apply a person runs (keel spec apply"
                " --system) closes it (decision 0098, answer 6; keel#328)")


def by_person(state: FirewallState, attended: bool) -> bool:
    """Whether a person runs this apply, for SSH (keel#328). keel spec
    apply is attended for rule B of 0097, the first boot's hooks too;
    but the first boot's run has nobody there to keep a session, so it
    never closes IPv4 22"""
    return attended and not state.boot_run


def ssh_narrowed(state: FirewallState, person: bool
                 ) -> tuple[bool, str]:
    """Whether the ruleset opens SSH on IPv6 alone, and why (answer 6).
    Only an apply a person runs closes IPv4 22; any other run keeps what
    keel's file says, also while IPv6 is gone for a moment: the SSH guard
    opens IPv4 22 live then (firewall/firewall-ssh-guard)"""
    ports = ", ".join(str(port) for port in state.ssh_ports)
    if state.global_ipv6 is None:
        # --root, or a state no one observed: nothing narrows, and
        # nothing is refused
        return False, ""
    if state.global_ipv6 is True and state.ssh_ipv6 is not True:
        return False, SSH_NO_IPV6.format(
            ports=ports, why="sshd does not listen on IPv6 (sshd -T:"
            " addressfamily and listenaddress)")
    if not person and state.ssh_ipv6 is True and \
            file_ssh_ipv6_only(state.file.text):
        return True, ""
    if state.global_ipv6 is False:
        return False, SSH_NO_IPV6.format(ports=ports,
                                         why=state.global_ipv6_source)
    if person:
        return True, ""
    return False, SSH_BOOT_RUN if state.boot_run else SSH_UNATTENDED


def build(doc: dict, resolved: Resolved, state: FirewallState,
          target: str, attended: bool = False,
          person: bool | None = None) -> Ruleset:
    """`person` None: by_person of `attended`"""
    if person is None:
        person = by_person(state, attended)
    narrowed, _ = ssh_narrowed(state, person)
    return render(resolved, doc.get("overlays") or {}, overlay_of(doc),
                  state.bridges, state=target, ssh=state.ssh_ports,
                  allow=allow_of(doc), fence=state.fence,
                  access=access_of(doc, state.db_engine),
                  ssh_ipv6_only=narrowed, patroni=patroni_of(doc))


def patroni_of(doc: dict) -> Patroni | None:
    """The database that Patroni elects, as the ruleset needs it (keel
    issue 391); None when the spec declares none"""
    from keel.spec.validate_patroni import declared_patroni, etcd_voter
    patroni = declared_patroni(doc)
    if patroni is None:
        return None
    return Patroni(
        tuple(str(one["address"]) for one in patroni.get("copies") or []
              if isinstance(one, dict) and one.get("address")),
        tuple(str(one) for one in patroni.get("clients") or []),
        etcd_voter(patroni))


def units_of(doc: dict, units: frozenset[str]) -> frozenset[str]:
    """The manifests' units, and patroni.service on a Patroni copy: its
    REST API and the server it starts are sockets of
    patroni@<scope>.service, which keel starts from the spec"""
    if patroni_of(doc) is None:
        return units
    return units | {"patroni.service"}


def opened_ports(ruleset: Ruleset, doc: dict) -> frozenset:
    """What the ruleset opens to someone: public, the mesh on the
    overlay, the administrator's ports and the fence's redirected ones"""
    return frozenset(ruleset.public) | frozenset(ruleset.mesh) | frozenset(
        ruleset.access) | {
        (item.port, item.protocol) for item in allow_of(doc)} | {
        (port, "tcp") for port in ruleset.fence} | frozenset(ruleset.patroni)


def choose(doc: dict, resolved: Resolved, state: FirewallState,
           declared: str | None, attended: bool) -> tuple[str, list[str]]:
    """The state to write, and what the plan says about it. The state the
    node is in comes from evidence (prior_state): a repair keeps enforce,
    rule B is only for the first move, and only the spec moves a node out
    of enforce"""
    found = settled(state, declared, attended)
    if found is not None:
        return found
    if state.listeners is None:
        return REPORT, [f"report: the sockets cannot be listed"
                        f" ({state.listeners_source}), so enforce waits;"
                        " `firewall.state: enforce` enforces anyway"]
    found_sockets = sorting(doc, resolved, state)
    if found_sockets.undeclared:
        return REPORT, [waiting_notice(found_sockets.named())]
    return ENFORCE, [PROMOTED]


def settled(state: FirewallState, declared: str | None,
            attended: bool) -> tuple[str, list[str]] | None:
    """The state where the spec, the evidence or the absence of a person
    decides it; None where rule B must look at the sockets"""
    current, kept = prior_state(state)
    if declared == ENFORCE:
        if attended or current == ENFORCE:
            return ENFORCE, []
        return REPORT, [UNATTENDED_DECLARED]
    if declared == REPORT:
        return REPORT, []
    if current == ENFORCE:
        return ENFORCE, [kept]
    if not attended:
        return REPORT, [UNATTENDED]
    return None


class Foretold(NamedTuple):
    """What an apply writes: the ruleset, what chose its state, and what
    it closes or would close of the sockets seen"""
    ruleset: Ruleset
    reasons: list[str]
    closes: list[str]


def foretell(doc: dict, resolved: Resolved, state: FirewallState,
             declared: str | None, attended: bool,
             person: bool | None = None) -> Foretold:
    """The one decision of rule B: apply's plan (on) and keel diff
    (keel.diff.appliance) both ask it, so diff never foretells another
    state than the apply writes (keel#318). `person` is for SSH alone
    (by_person); keel diff passes False, since the close of IPv4 22 is a
    person's act and not a field of the spec, so diff keeps the file's"""
    target, reasons = choose(doc, resolved, state, declared, attended)
    ruleset = build(doc, resolved, state, target, attended, person)
    return Foretold(ruleset, reasons, told(doc, resolved, state, ruleset))


def mesh_context(doc: dict, resolved: Resolved
                 ) -> tuple[frozenset, frozenset[str]]:
    """The manifests' mesh ports, with or without an overlay, and this
    node's overlay addresses and VIP, the only addresses whose mesh
    ports enforce serves"""
    _, by_process = exposed(resolved, doc.get("overlays") or {})
    mesh = frozenset(port for ports in by_process.values()
                     for port in ports)
    addresses = set(overlay_addresses(doc))
    from keel.spec.validate_patroni import declared_patroni
    # the VIP of a pair, or the VIP that the leader of a Patroni cluster
    # carries and its server listens on (keel issue 391)
    vips = [(doc.get("appliance") or {}).get("vip"),
            (declared_patroni(doc) or {}).get("vip")]
    for vip in vips:
        try:
            if vip:
                addresses.add(str(ipaddress.ip_interface(str(vip)).ip))
        except ValueError:
            pass
    return mesh, frozenset(addresses)


def untrusted_and_broken(state: FirewallState, declared: str | None,
                        attended: bool) -> bool:
    """An unattended run (the boot's repair, keel mesh) with an untrusted
    record and a ruleset file that has lost its state: it must not guess
    report (the fifth real test)"""
    return (not attended and declared is None and bool(
        state.recorded_warning) and file_state(state.file.text) is None
        and state.loaded_policy != "drop")


def prior_state(state: FirewallState) -> tuple[str | None, str]:
    """The state the node is in, and how the plan says it kept enforce:
    its file's policy; else keel's record (the file empty, cut or
    missing); else the loaded table's policy drop (file and record both
    lost: the fourth real test, where the apply then opened the node)"""
    found = file_state(state.file.text)
    if found:
        return found, KEPT
    if state.recorded in (ENFORCE, REPORT):
        return state.recorded, KEPT_RECORD
    if state.loaded_policy == "drop":
        return ENFORCE, KEPT_TABLE
    return None, KEPT


def sorting(doc: dict, resolved: Resolved, state: FirewallState):
    """The sockets, sorted by rule B against the enforce ruleset"""
    enforcing = build(doc, resolved, state, ENFORCE)
    overlay = overlay_of(doc)
    access = access_of(doc, state.db_engine)
    return classify(
        state.listeners or (),
        units_of(doc, declared_units(resolved, doc.get("overlays") or {})),
        ssh=state.ssh_ports,
        allow=frozenset((item.port, item.protocol)
                        for item in allow_of(doc)),
        opened=opened_ports(enforcing, doc),
        overlay=None if overlay is None else (
            overlay.get("interface") or wireguard.DEFAULT_INTERFACE,
            overlay.get("listen_port") or wireguard.DEFAULT_PORT),
        fence=state.fence,
        mesh=mesh_context(doc, resolved)[0],
        overlay_addresses=mesh_context(doc, resolved)[1],
        access=None if access is None else (access.iface, access.port),
        access_addresses=accessnet.addresses_of(doc))


def told(doc: dict, resolved: Resolved, state: FirewallState,
         ruleset: Ruleset) -> list[str]:
    """What enforce closes, or would close, of the sockets seen"""
    if state.listeners is None:
        return []
    if ruleset.state == ENFORCE:
        found = sorting(doc, resolved, state)
        return [f"closes {item.describe()}: the manifests declare its"
                " process, not this port" for item in found.closed] + [
            f"{line}: listens, not declared, closed by the firewall"
            for line in found.named()]
    overlay = overlay_of(doc)
    device = None if overlay is None else (
        overlay.get("interface") or wireguard.DEFAULT_INTERFACE)
    mesh, addresses = mesh_context(doc, resolved)
    access = access_of(doc, state.db_engine)
    return [f"enforce would close {item.describe()}" for item in unopened(
        state.listeners, opened_ports(ruleset, doc), device, mesh,
        addresses, access.iface if access else None,
        accessnet.addresses_of(doc))]


def ssh_said(resolved: Resolved, doc: dict, state: FirewallState,
             ruleset: Ruleset | None = None,
             person: bool = False) -> list[str]:
    """Name sshd's ports where the manifests do not open them all, and
    where SSH is narrowed to IPv6, or why it is not (answer 6)"""
    ports = ", ".join(str(port) for port in state.ssh_ports)
    if ruleset is not None and ruleset.ssh_ipv6_only:
        where = (f"IPv6 and on {ruleset.access_iface}"
                 if ruleset.access_iface else "IPv6")
        return [SSH_NARROWED.format(ports=ports, where=where)]
    found = [] if ruleset is None else [ssh_narrowed(state, person)[1]]
    return [one for one in found if one] + ssh_public(resolved, doc, state)


def ssh_public(resolved: Resolved, doc: dict, state: FirewallState
               ) -> list[str]:
    public, _ = exposed(resolved, doc.get("overlays") or {})
    if all((port, "tcp") in public for port in state.ssh_ports):
        return []
    ports = ", ".join(str(port) for port in state.ssh_ports)
    return [f"SSH stays open: tcp {ports}, the ports sshd listens on"
            f" ({state.ssh_source})"]


def on(doc: dict, resolved: Resolved, state: FirewallState, live: bool,
       available: frozenset[str], declared: str | None,
       attended: bool) -> tuple[Action, ...]:
    refusal = guard(state, live, available)
    if refusal is not None:
        if declared == ENFORCE:
            return (refusal,)
        return (Note(f"NOT APPLIED, the node keeps the firewall it has:"
                     f" {refusal.summary}; `firewall.state: enforce` makes"
                     " this an error"),)
    if state.pending:
        return (Note(
            "a network change waits for keel network confirm (decision"
            " 0018): the firewall is left as it is until it is confirmed"
            " or reverted, so it cannot refuse the session that confirms;"
            " apply again then"),)
    if untrusted_and_broken(state, declared, attended):
        return (Note(
            "NOT APPLIED, the node keeps the firewall it has: keel's record"
            " is not trusted and the ruleset file is broken, so the state"
            " this node was in is unknown; an apply a person runs decides"
            f" and puts the record right ({state.recorded_warning})"),)
    ruleset, reasons, closes = foretell(doc, resolved, state, declared,
                                        attended)
    said = reasons + closes
    said += ssh_said(resolved, doc, state, ruleset,
                     by_person(state, attended))
    said += [state.ssh_note] if state.ssh_note else []
    said += [state.recorded_warning] if state.recorded_warning else []
    said += [state.fence_note] if state.fence_note else []
    actions: list[Action] = [Note(note) for note in
                             said + list(ruleset.notes)]
    first = first_closes(state, ruleset, closes, ports=", ".join(
        str(port) for port in state.ssh_ports), live=live)
    actions += [Forewarn(FOREWARN.format(closed="; ".join(first)))] \
        if first else []
    return tuple(actions + load(ruleset, state, live, overlay_of(doc),
                                declared == ENFORCE))


FOREWARN = (
    "the firewall closes these public ports for the first time, and a new"
    " connection to them is refused: {closed}. To see it with no change:"
    " keel spec apply --system --dry-run; to keep a port open:"
    " firewall.allow; to close nothing: firewall.state: report (decisions"
    " 0097, 0098, 0106)"
)
SSH_IPV4 = ("tcp {ports} on IPv4 (sshd; SSH stays open on IPv6 and on the"
            " access network)")
CLOSES = "closes "
UNSEEN = ("every public port that the manifests do not declare (the"
          " listening sockets could not be read: {why})")


def first_closes(state: FirewallState, ruleset, closes: list[str],
                 ports: str, live: bool = True) -> list[str]:
    """What this apply closes that was open: the sockets enforce closes
    on a node that was not in enforce, and IPv4 SSH where the file kept
    it (handbook decision 0106). On the live system, sockets that ss
    could not list are said as every undeclared port; under a root no
    socket runs, so nothing is closed that a person uses."""
    found: list[str] = []
    if ruleset.state != ENFORCE:
        return found
    if prior_state(state)[0] != ENFORCE:
        found += [line[len(CLOSES):].split(": the manifests")[0]
                  for line in closes if line.startswith(CLOSES)]
        found += [line.split(": listens")[0] for line in closes
                  if line.endswith("closed by the firewall")]
        if live and state.listeners is None:
            found.append(UNSEEN.format(why=state.listeners_source
                                       or "unknown"))
    if ruleset.ssh_ipv6_only and not file_ssh_ipv6_only(state.file.text):
        found.insert(0, SSH_IPV4.format(ports=ports))
    return found


def forewarned(plan: Plan) -> list[str]:
    """The forewarnings of a plan, in its order"""
    return [action.summary for step in plan.steps
            for action in step.actions if isinstance(action, Forewarn)]


NOT_LOADED = ("the node keeps the firewall it had; `firewall.state:"
              " enforce` makes this an error")


def load(ruleset: Ruleset, state: FirewallState, live: bool,
         wg: dict | None, required: bool = True) -> list[Action]:
    """Write and load the ruleset where it differs from what is there"""
    # keel#308: the copy and the record first, then the ruleset file and
    # its load. Where the state directory cannot be written (read-only,
    # full), the step stops before any rule changes: the node stays on
    # the ruleset of its last complete apply, which the copy and the
    # record still name, so the repair never restores an older one. The
    # copy before the record that names its hash: a copy that fails to be
    # written leaves the record of the copy that is there.
    actions: list[Action] = []
    if state.copy != ruleset.text:
        actions.append(KeepCopy(ruleset.text, (
            f"keep /{COPY}: the last good copy keel firewall repair"
            " restores first")))
    digest = ruleset_hash(ruleset.text)
    if (state.recorded, state.recorded_digest) != (ruleset.state, digest):
        actions.append(RecordState(ruleset.state, (
            f"record /{RECORD}: {ruleset.state} and the hash of this"
            " ruleset, which a broken file cannot lose"), digest))
    written = state.file.text != ruleset.text
    summary = (f"write /{PATH} ({ruleset.state}):"
               f" {opened(ruleset, wg, state.bridges)}")
    nft_load = Run(("nft", "-f", f"/{PATH}"),
                   "load it in one transaction, replacing table inet keel"
                   " only")
    if not live:
        if written:
            actions.append(WriteFile(PATH, ruleset.text, MODE, None,
                                     summary))
        actions.append(Note("not loaded: not the live system;"
                            " keel-firewall.service loads it at boot"))
        if not written:
            actions.append(Note(f"unchanged (/{PATH})"))
    elif written:
        actions += [InstallRuleset(PATH, ruleset.text, summary,
                                   None if required else NOT_LOADED),
                    nft_load if required else Attempt(
                        nft_load.argv, nft_load.summary, NOT_LOADED)]
    elif state.loaded != ruleset.digest and not required:
        actions.append(Attempt(nft_load.argv, nft_load.summary, NOT_LOADED))
    elif state.loaded != ruleset.digest:
        actions += [
            Run(("nft", "-c", "-f", f"/{PATH}"),
                "check the ruleset; a file nft refuses changes nothing"),
            nft_load,
        ]
    else:
        actions.append(Note(f"unchanged (/{PATH}, loaded as table inet"
                            " keel)"))
    if live and state.boot_failed:
        actions.append(Attempt(("systemctl", "restart", BOOT_UNIT), (
            f"restart {BOOT_UNIT}, failed since the boot: it loads this"
            " file, and the node is not degraded any more"),
            f"{BOOT_UNIT} stays failed: systemctl reset-failed clears it"))
    if live and state.watch_failed:
        actions.append(Attempt(("systemctl", "reset-failed", WATCH_UNIT), (
            f"clear {WATCH_UNIT}: the ruleset is loaded, and the node is"
            " not degraded any more"),
            f"{WATCH_UNIT} stays failed until its next run"))
    if live and state.watch is False:
        actions.append(watch_start(state))
    return actions


LEFT_ALONE = ("masked", "disabled")
WITHOUT_WATCH = ("a lost table comes back only by the drop-in of"
                 " nftables.service, a reboot or the next apply")


def watch_start(state: FirewallState) -> Action:
    """Start the watch timer; one the administrator masked or disabled
    is left alone and said. Its start never fails the apply, also under
    enforce: the table is loaded either way, and the timer only brings a
    lost one back"""
    if state.watch_enabled in LEFT_ALONE:
        return Note(f"{WATCH_TIMER} is {state.watch_enabled}: left alone;"
                    f" {WITHOUT_WATCH}")
    return Attempt(("systemctl", "start", WATCH_TIMER), (
        f"start {WATCH_TIMER}: it loads a lost table again within about"
        " 35 s, whatever the spec says"), f"not started: {WITHOUT_WATCH}")


def guard(state: FirewallState, live: bool,
          available: frozenset[str]) -> Refuse | None:
    """Why nothing may be written or loaded, or None"""
    if not state.ssh_ports:
        return Refuse(
            f"the ports sshd listens on cannot be determined"
            f" ({state.ssh_source}): no firewall is applied, since one"
            " could close SSH; nothing is written or loaded")
    if state.file.readable and not written_by_keel(state):
        return Refuse(
            f"/{PATH} is there and keel did not write it: it is not"
            " replaced; move it away and apply again")
    if live and "nft" not in available:
        return Refuse("nft not found: install nftables (apt install"
                      " nftables), and keel installs no package")
    return None


def opened(ruleset: Ruleset, wg, bridges: tuple[str, ...] = ()) -> str:
    """What the ruleset opens, in one phrase"""
    def ports(found, protocol):
        return ", ".join(str(port) for port, proto in found
                         if proto == protocol)
    public = " and ".join(f"{protocol} {ports(ruleset.public, protocol)}"
                          for protocol in ("tcp", "udp")
                          if ports(ruleset.public, protocol))
    phrase = f"public {public}"
    if ruleset.mesh:
        iface = (wg or {}).get("interface") or wireguard.DEFAULT_INTERFACE
        mesh = " and ".join(f"{protocol} {ports(ruleset.mesh, protocol)}"
                            for protocol in ("tcp", "udp")
                            if ports(ruleset.mesh, protocol))
        phrase += f", mesh {mesh} on {iface}"
    if bridges:
        phrase += f", DHCP and DNS for the guests of {', '.join(bridges)}"
    return phrase
