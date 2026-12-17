# Copyright (c) 2026 KeelLinux maintainers
"""What each CLI subcommand does

Every function here takes the parsed arguments and returns an exit code.
Nothing here prompts, so confconsole can call the same functions.

Decision 0070: diff, inspect, layers, network and system are imported
inside the handlers that use them, not at module import time, so that
the CLI parser can be built without loading the library.
"""

from __future__ import annotations

import contextlib
import dataclasses
import os
import sys

from keel import exits, manifest, spec
from keel.constants import DEFAULT_WINDOW, ROOT_DEFAULT
from keel.monitor import channelfile
from keel.monitor import notify as notifier
from keel.manifest.facts import gather as gather_facts
from keel.spec import overlayrecord
from keel.spec.validate_appliance import default_warnings, with_defaults
from keel.spec.validate_appliance import is_name as is_manifest_name
from keel.spec.validate_pair import pair_problems
from keel.system.ovstate import overlay_of


def warn(message: str) -> None:
    print(f"Warning: {message}", file=sys.stderr)


def error(message: str) -> None:
    print(f"Error: {message}", file=sys.stderr)


def read_spec(
    path: str, check_secret_files: bool = True,
    root: str = ROOT_DEFAULT, check_pair: bool = False,
    check_conf_secrets: bool | None = None,
) -> tuple[dict | None, int]:
    """Load and validate a spec file

    Returns (document, exit code). The document is None when the caller
    has nothing to do, which includes the successful no-op of an absent
    file, so the caller checks the code first. `check_secret_files` is
    passed to spec.validate(): a command that never reads a secret value
    passes False, so the spec is usable on a machine that does not hold
    the secret files. `check_conf_secrets`, when given, decides it for
    the `secrets` section alone (spec.validate).

    A spec that names an appliance is held against the manifests
    installed under `root` (decision 0041, rules 25 to 27), the root the
    command works on: what apply converges or diff compares is what those
    manifests say.

    A field under a deprecated name is warned about once, naming the
    current name, and the document every command works on is the
    canonical one (keel.spec.compat), so nothing downstream knows about
    the old names.

    An overlay the chain gained since the spec was last applied is warned
    about, with the default it takes; the document returned is the spec
    as written, and apply and diff fill the defaults in themselves
    (keel.spec.validate_appliance.with_defaults).

    `check_pair` also holds the spec against the pair record under `root`
    (keel.spec.validate_pair). The conf phase and the mesh commands do not
    ask for it, because they read the spec before a record can exist.
    """
    if not os.path.exists(path):
        print(f"{path}: not found, nothing to do", file=sys.stderr)
        return None, exits.OK

    try:
        doc = spec.load(path)
    except spec.SpecError as e:
        error(str(e))
        return None, exits.SPEC_UNREADABLE

    for message in spec.deprecations(doc):
        warn(f"{path}: {message}")
    doc = spec.canonical(doc)

    facts = manifest_facts(doc, root)
    errors = spec.validate(doc, check_secret_files=check_secret_files,
                           facts=facts, paired_vips=paired_vips(root),
                           check_conf_secrets=check_conf_secrets)
    if check_pair:
        errors = errors + pair_problems(doc, recorded_vips(root))
    if errors:
        for message in errors:
            error(f"{path}: {message}")
        return None, exits.SPEC_INVALID
    _, defaulted = with_defaults(doc, facts)
    for message in default_warnings(doc, facts, defaulted):
        warn(f"{path}: {message}")
    return doc, exits.OK


def recorded_vips(root: str) -> tuple[str, ...]:
    """The VIPs the machine under `root` has a pair record file for"""
    from keel.mesh.vippair import recorded_vips as recorded
    return recorded(root)


def paired_vips(root: str) -> tuple[str, ...]:
    """The VIPs the machine under `root` keeps a signed pair record for
    (keel.mesh.vippair): one paired before the VIP range stays valid"""
    from keel.mesh.vippair import kept_vips
    return kept_vips(root)


def manifest_facts(doc: dict, root: str):
    """What the manifests of the spec's appliance declare, or None

    None when the spec names no appliance, or a name of the wrong shape,
    which the structure check reports on its own.
    """
    appliance = doc.get("appliance")
    name = appliance.get("name") if isinstance(appliance, dict) else None
    if not is_manifest_name(name):
        return None
    return gather_facts(root, name)


def spec_validate(args) -> int:
    """Check the spec and say whether the secret files were checked too

    --no-secret-files checks the structure only, for an operator who
    validates a spec on a machine that does not hold the secrets.
    """
    check_secret_files = not getattr(args, "no_secret_files", False)
    warn_first_boot(getattr(args, "root", ROOT_DEFAULT))
    doc, code = read_spec(args.spec, check_secret_files,
                          getattr(args, "root", ROOT_DEFAULT),
                          check_pair=True)
    if doc is None:
        return code
    checked = "checked" if check_secret_files else "not checked"
    print(f"{args.spec}: ok (secret files {checked})")
    return exits.OK


COMPLETE_NEXT = (
    "next: keel spec apply --system --dry-run, which says each public"
    " port the firewall closes, then keel spec apply --system (handbook"
    " decision 0106)"
)
COMPLETE_COPY = ".before-complete"


def spec_complete(args) -> int:
    """Write the appliance and the overlays the spec leaves out, at the
    state the machine has now (keel.spec.complete); --dry-run prints
    them and writes nothing"""
    from keel.inspect.overlays import (
        LIVE_ROOT, WIREGUARD, overlay_states, probe_appliance_sections,
        wireguard_state)
    from keel.manifest.resolve import overlay_units
    from keel.network import live as live_link
    from keel.inspect.tree import Tree
    import yaml

    from keel.spec import complete as completion
    path, root = args.spec, getattr(args, "root", ROOT_DEFAULT)
    if not os.path.exists(path):
        error(f"{path}: not found, nothing to complete")
        return exits.SPEC_UNREADABLE
    try:
        doc = spec.load(path)
        with open(path) as fob:
            text = fob.read()
    except (spec.SpecError, OSError) as e:
        error(str(e))
        return exits.SPEC_UNREADABLE
    if completion.mode_of(doc) is None:
        error(f"{path}: {completion.NO_MODE}")
        return exits.SPEC_INVALID
    tree = Tree(root)
    name = completion.declared_name(doc)
    if name is None:
        sections, findings = probe_appliance_sections(tree)
        name = (sections.get("appliance") or {}).get("name")
        if name is None:
            why = "; ".join(f.source for f in findings) or (
                "no appliance manifest is installed")
            error(f"{path}: appliance.name: not found on this machine:"
                  f" {why}")
            return exits.SPEC_INVALID
    facts = gather_facts(root, name)
    if facts.resolved is None:
        error(f"{path}: appliance.name: {'; '.join(facts.problems)}")
        return exits.SPEC_INVALID
    observed, findings = overlay_states(tree, facts.resolved, {}, path)
    why = {f.field.split(".", 1)[1]: f.source for f in findings
           if f.field.startswith("overlays.")}
    chain = tuple(state.name for state in facts.resolved.overlays)
    # an overlay with units, or the mesh with an interface or a unit to
    # read: the machine says its state, so no clear state is a conflict
    probed = frozenset(overlay for overlay in chain
                       if overlay_units(facts.resolved, overlay)
                       or (overlay == WIREGUARD and wireguard_state(
                           tree, tree.root == LIVE_ROOT,
                           live_link.link_up) is not None))
    found = completion.complete(doc, name, chain, observed, why,
                                facts.defaults, probed, facts.refused)
    if found.unsettled:
        for line in found.said:
            print(f"{path}: {line}")
        error(f"{path}: not written: {', '.join(found.unsettled)}: the"
              " machine gives no clear state; declare each in overlays,"
              " then run keel spec complete again")
        return exits.SPEC_INVALID
    if found.empty:
        print(f"{path}: nothing to complete: it names the appliance and"
              " every overlay of its chain")
        return exits.OK
    for line in found.said:
        print(f"{path}: {line}")
    if getattr(args, "dry_run", False):
        print("dry run: nothing written")
        return exits.OK
    added = completion.appended_text(doc, found)
    want = completion.completed(doc, found)
    new = (text + ("" if text.endswith("\n") else "\n") + added
           if added is not None else None)
    if new is None or not reads_as(new, want):
        # a file that ends a document (...), holds several or is in flow
        # style does not take an appended section: write it all again
        new = yaml.safe_dump(want, sort_keys=False,
                             default_flow_style=False)
    try:
        write_private(path + COMPLETE_COPY, text)
        write_private(path, new)
    except OSError as e:
        error(f"{path}: not written: {e.strerror or e}")
        return exits.CONF_ERROR
    print(f"{path}: written; the spec as it was is in {path}"
          f"{COMPLETE_COPY}")
    print(COMPLETE_NEXT)
    return exits.OK


def reads_as(text: str, want: dict) -> bool:
    """Whether TEXT is one YAML document equal to WANT"""
    import yaml
    try:
        return yaml.safe_load(text) == want
    except yaml.YAMLError:
        return False


def write_private(path: str, text: str) -> None:
    """Replace PATH with TEXT, mode 0600, through a new file beside it
    (mkstemp: no link is followed), synced before and after the rename;
    a failed write leaves PATH as it was and no file beside it"""
    import tempfile
    folder = os.path.dirname(os.path.abspath(path))
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{os.path.basename(path)}.", dir=folder)
    try:
        with os.fdopen(descriptor, "w") as fob:
            fob.write(text)
            fob.flush()
            os.fsync(fob.fileno())
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise
    directory = os.open(folder, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def spec_render(args) -> int:
    """Print the conf that apply would write, with the secrets masked

    Rendering never reads or generates a real secret.
    """
    doc, code = read_spec(args.spec)
    if doc is None:
        return code
    rendered = spec.render_env(doc, spec.masked_secrets(doc))
    print(spec.mask(rendered), end="")
    return exits.OK


def spec_apply(args) -> int:
    """Write the conf; with --system, converge the system state as well

    The conf phase is unchanged: a populated conf is never clobbered.
    The system phase (docs/apply.md) runs with --system or --system-only,
    refuses the live system without root before anything is written, and
    with --dry-run prints its plan and changes nothing at all.

    --system-only runs the system phase and nothing else, for a boot that
    has already run the conf phase: the conf is neither read nor written
    and no secret is resolved, so a `generate: true` password the earlier
    hooks already applied is never regenerated behind their back. The
    secret files therefore need not exist.

    Once the first boot is over (first_boot_over), --system does the
    same: the conf is read by the first boot only, and the secret files
    a preseed gave it can be gone. A populated conf is kept, so no
    `secrets.*` file is read either. The system phase still reads the
    files of database, hub, network and monitor, so these are checked.
    --dry-run checks the secret files that the same run without it
    reads, and no other.

    A caller that builds the Namespace by hand, as confconsole does, gets
    the conf only.
    """
    certificate_only = getattr(args, "certificate_only", False)
    system_only = getattr(args, "system_only", False) or certificate_only
    with_system = system_only or getattr(args, "system", False)
    label = phase_label(system_only, certificate_only)
    dry_run = getattr(args, "dry_run", False)
    root = getattr(args, "root", ROOT_DEFAULT)
    after_boot = with_system and not system_only and first_boot_over(root)
    reads_secrets = not (system_only or after_boot
                         or spec.conf_is_populated(args.conf))
    doc, code = read_spec(args.spec, not system_only, root,
                          check_pair=with_system,
                          check_conf_secrets=reads_secrets)
    if doc is None:
        return code

    if with_system and not dry_run:
        from keel import system
        refusal = system.needs_root(root, label)
        if refusal:
            error(refusal)
            return exits.APPLY_NEEDS_ROOT

    if system_only:
        print(f"{label}: {args.conf} not read or written")
    elif after_boot:
        print(FIRST_BOOT_OVER.format(label=label, conf=args.conf))
    elif dry_run:
        print(f"dry run: {args.conf} not written")
    else:
        code = apply_conf(args, doc, with_system)
        if code != exits.OK:
            return code
    if not with_system:
        return exits.OK
    try:
        code = locked_apply(args, doc, root, dry_run, label)
    except LockError as e:
        error(f"keel spec apply: {e}; nothing was applied")
        return exits.APPLY_FAILED
    # a refusal of the whole spec is cleared by a run that converged it all
    if code == exits.OK and not dry_run and not certificate_only:
        from keel.system import bootrefusal
        bootrefusal.clear(root)
    return code


FIRST_BOOT_OVER = (
    "{label}: the first boot is over (RUN_FIRSTBOOT=false in"
    " /etc/default/inithooks): {conf} is not written and no secret of"
    " `secrets` is read, since only the first boot reads them"
)


def first_boot_over(root: str) -> bool:
    """Whether inithooks says its first boot is over: RUN_FIRSTBOOT=false,
    the last such line, as bash reads it (98finalize writes it). A machine
    with no inithooks keeps the conf phase"""
    from keel.system.fwstate import INITHOOKS_DEFAULT, RUN_FIRSTBOOT_RE
    try:
        with open(os.path.join(root, INITHOOKS_DEFAULT)) as fob:
            lines = fob.read().splitlines()
    except OSError:
        return False
    value = ""
    for line in lines:
        found = RUN_FIRSTBOOT_RE.match(line)
        if found:
            value = found.group(2)
    return value.lower() == "false"


def locked_apply(args, doc: dict, root: str, dry_run: bool,
                 label: str) -> int:
    with apply_lock(root, dry_run) as held:
        if not held:
            error("keel spec apply: a keel mesh operation holds the sync"
                  " lock and did not let it go; nothing was applied, apply"
                  " again")
            return exits.APPLY_FAILED
        return apply_system(
            doc, root, dry_run, label,
            getattr(args, "destroy_local_database", False),
            getattr(args, "defer_certificate", False),
            getattr(args, "network_window", DEFAULT_WINDOW),
            getattr(args, "skip_network", False),
            getattr(args, "skip_uplink", False),
            spec_path=args.spec, attended=True,
            certificate_only=getattr(args, "certificate_only", False),
        )


class LockError(Exception):
    """The sync lock's file cannot be opened"""


MESH_DIR = "var/lib/keel/mesh"


@contextlib.contextmanager
def apply_lock(root: str, dry_run: bool):
    """The live apply holds the lock of keel mesh's applies, so the two
    never interleave: keel mesh could write the firewall's report over
    the enforce a person's apply just wrote (decision 0097). A dry run,
    a --root apply and a node with no mesh directory (no mesh apply can
    run there; none is made) take none."""
    if dry_run or os.path.abspath(root) != ROOT_DEFAULT or \
            not os.path.isdir(os.path.join(root, MESH_DIR)):
        yield True
        return
    from keel.mesh import sync
    entered = False
    try:
        with sync.sync_lock(root, sync.LOCK_WAIT, "keel spec apply",
                            say=warn) as held:
            entered = True
            yield held
    except OSError as e:
        if entered:
            raise
        raise LockError(f"the sync lock of keel mesh cannot be taken:"
                        f" {e.strerror or e}") from e


def phase_label(system_only: bool, certificate_only: bool = False) -> str:
    """How the run names itself in its own output: the flag that asked"""
    if certificate_only:
        return "apply --certificate-only"
    return "apply --system-only" if system_only else "apply --system"


def apply_conf(args, doc: dict, with_system: bool) -> int:
    if spec.conf_is_populated(args.conf):
        warn(f"{args.conf} is not empty, ignoring {args.spec} for the conf")
        return exits.OK

    try:
        secrets = spec.resolve_secrets(doc)
    except spec.SpecError as e:
        error(str(e))
        return exits.SECRET_ERROR

    try:
        spec.write_conf(spec.render_env(doc, secrets), args.conf)
    except OSError as e:
        error(f"{args.conf}: {e}")
        return exits.CONF_ERROR

    print(f"{args.spec} applied to {args.conf}")
    for message in spec.check_network(doc) + spec.unsupported(doc, with_system):
        warn(message)
    return exits.OK


def apply_system(
    doc: dict, root: str, dry_run: bool, label: str = "apply --system",
    confirmed: bool = False, defer_certificate: bool = False,
    network_window: int = DEFAULT_WINDOW, skip_network: bool = False,
    skip_uplink: bool = False, spec_path: str | None = None,
    attended: bool = False, certificate_only: bool = False,
) -> int:
    """Observe, plan, then carry out or only print; one line per action

    A spec that declares none of the fields this phase converges is a
    no-op that says so, so a first boot hook reading the log can tell an
    empty plan from a run that did nothing because it failed.

    `confirmed` is --destroy-local-database, and it reaches exactly one
    decision: whether becoming a replica may drop the databases this
    server holds. Nothing else in keel passes it, so a first boot cannot.

    A run that is not a dry run may start the database server it
    converges before asking it anything (keel.system.dbready).

    `attended` is keel spec apply, a person's command (the first boot
    hook and confconsole run it for the person who installs or
    configures the node); keel mesh applies with no person and leaves it
    false, so it never begins the firewall's enforcement (decision 0097).

    An overlay the chain gained since the spec was last applied is
    converged to its manifest default; a run that did not fail then
    records the overlays the spec itself declared (keel.spec.overlayrecord).

    `certificate_only` keeps the tls.acme step alone (keel#320): no
    database server is started, and no overlay is recorded.
    """
    from keel import system
    from keel.system import filesync
    facts = manifest_facts(doc, root)
    declared = doc
    problem = filesync.undeclared_problem(root, doc)
    if problem:
        error(problem)
        return exits.SPEC_INVALID
    doc, _ = with_defaults(doc, facts)
    state = system.observe(root, doc,
                           start=not (dry_run or certificate_only),
                           spec=spec_path)
    plan = system.plan(doc, state, confirmed, defer_certificate,
                       network_window, skip_network, skip_uplink, spec_path,
                       attended=attended)
    if certificate_only:
        from keel.system.actions import Plan
        from keel.system.tls import FIELD as TLS_FIELD
        plan = Plan(tuple(step for step in plan.steps
                          if step.field == TLS_FIELD))
    if not plan.steps:
        print(f"{label}: nothing declared that this phase converges")
        return exits.OK
    from keel.system.firewall import forewarned
    for line in forewarned(plan):
        print(f"{label}: before any change: {line}")
    with firewall_lock(root, dry_run) as held:
        if not held:
            error(f"{label}: keel firewall repair still holds the firewall"
                  " lock; nothing was applied, apply again")
            return exits.APPLY_FAILED
        outcome = system.execute(plan, system.Effects(root), dry_run, label)
    for line in outcome.lines:
        print(line)
    print(outcome.summary())
    if outcome.failed:
        return exits.APPLY_FAILED
    if not dry_run and not certificate_only:
        record_overlays(declared, facts, root)
    return exits.OK


# how long an apply waits for keel firewall repair, which holds the lock
# a few seconds: a repair never makes an apply fail
FIREWALL_LOCK_WAIT = 120.0


@contextlib.contextmanager
def firewall_lock(root: str, dry_run: bool):
    """The live apply carries out its plan under the lock keel firewall
    repair holds (decision 0097, the sixth real test); a dry run and a
    --root apply take none"""
    if dry_run or os.path.abspath(root) != ROOT_DEFAULT:
        yield True
        return
    from keel.system import fwlock
    with fwlock.held(root, FIREWALL_LOCK_WAIT) as held:
        yield held


def record_overlays(doc: dict, facts, root: str) -> None:
    """What the spec declared of the chain, for the next validation"""
    if facts is None or facts.problems:
        return
    overlays = doc.get("overlays")
    names = [name for name in (overlays if isinstance(overlays, dict)
                               else {}) if name in facts.overlays]
    try:
        overlayrecord.write(root, facts.appliance, names)
    except OSError as e:
        warn(f"/{overlayrecord.RECORD} not written: {e.strerror or e}; an"
             " overlay left out of the spec is not refused until it is")


def network_confirm(args) -> int:
    """Keep a pending network change; only over the new configuration

    Decision 0018: the proof that the machine is reachable on the network
    it was just given is a session that could only have been opened on
    it, and a shell that survived the change is not one.
    """
    from keel import system
    from keel.network import confirm as netconfirm, live, session
    root = getattr(args, "root", ROOT_DEFAULT)
    refusal = system.needs_root(root, "network confirm")
    if refusal:
        error(refusal)
        return exits.APPLY_NEEDS_ROOT
    origin = session.origin("/proc", os.getpid(), live.sockets)
    confirmed, lines = netconfirm.confirm(root, origin, live.probes(),
                                          live.run)
    for line in lines:
        if confirmed:
            print(line)
        else:
            error(line)
    return exits.OK if confirmed else exits.NETWORK_NOT_CONFIRMED


def network_revert(args) -> int:
    """Put back the interfaces file a pending change replaced

    What the revert timer runs, and the boot unit with --boot; by hand it
    is the way to give up on a change without waiting for the window.
    """
    from keel import system
    from keel.network import live, switch
    root = getattr(args, "root", ROOT_DEFAULT)
    refusal = system.needs_root(root, "network revert")
    if refusal:
        error(refusal)
        return exits.APPLY_NEEDS_ROOT
    worked, line = switch.revert(root, live.run, getattr(args, "boot", False))
    if worked:
        print(line)
    else:
        error(line)
    return exits.OK if worked else exits.APPLY_FAILED


def network_mtu(args) -> int:
    """Each WireGuard interface up whose MTU is not its file's, set live
    (keel#139); what the package's postinst runs, so an upgrade needs no
    reboot. Only on the live system"""
    from keel import system
    root = getattr(args, "root", ROOT_DEFAULT)
    refusal = system.needs_root(root, "network mtu")
    if refusal:
        error(refusal)
        return exits.APPLY_NEEDS_ROOT
    from keel.network import mtu
    failed = False
    for line in mtu.converge(root):
        bad = "failed" in line or "cannot be read" in line
        failed = failed or bad
        (error if bad else print)(line)
    return exits.APPLY_FAILED if failed else exits.OK


def firewall_check(args) -> int:
    """Whether the kernel holds the table keel's file says (decision
    0097); with --restore, load a lost table again from a sound file,
    and say nothing when all is well (keel-firewall-watch.timer)"""
    root = getattr(args, "root", ROOT_DEFAULT)
    if getattr(args, "restore", False):
        from keel.system import fwwatch
        code, lines = fwwatch.watch(root)
        for line in lines:
            (warn if code == exits.OK else error)(line)
        return code
    from keel.system import fwcheck
    found = fwcheck.check(root)
    (print if found.code == exits.OK else error)(found.message)
    return found.code


def firewall_repair(args) -> int:
    """An empty, cut or missing ruleset file of a node in enforce, written
    again by the apply's firewall step, else a closed fallback loaded and
    a failure (decision 0097); silent when there is nothing to repair"""
    from keel.system import fwrepair
    root = getattr(args, "root", ROOT_DEFAULT)
    code, lines = fwrepair.repair(root, os.path.abspath(root) == ROOT_DEFAULT,
                                  boot=getattr(args, "boot", False))
    for line in lines:
        (print if code == exits.OK else error)(line)
    return code


def firewall_refresh(args) -> int:
    """The ruleset written again once the init fence is no longer enabled
    (decision 0097, keel#322); never fails, so the fence's stop succeeds"""
    from keel.system import fwrepair
    root = getattr(args, "root", ROOT_DEFAULT)
    # systemd sets SERVICE_RESULT for ExecStopPost: not success after a
    # start that failed (keel-nextcloud PR 10)
    result = os.environ.get("SERVICE_RESULT", "")
    code, lines = fwrepair.refresh(root,
                                   os.path.abspath(root) == ROOT_DEFAULT,
                                   failed=result not in ("", "success"),
                                   started=getattr(args, "started", False))
    for line in lines:
        print(line)
    return code


def network_wireguard_key(args) -> int:
    """Print this node's WireGuard public key, making the key pair first

    The key file is the one network.overlay.wireguard names, or the
    default for its interface; without a spec, or without an overlay in
    it, wg0's. A missing key is made here as apply would make it, on the
    live system only (keel-core#8), so an operator can hand the public key
    to the other nodes before declaring anything. Only the public key is
    printed, on standard output, alone, for a caller to read.
    """
    from keel.network import wgkeys, wireguard
    from keel.system.ovstate import overlay_of
    root = getattr(args, "root", ROOT_DEFAULT)
    overlay: dict = {}
    if os.path.exists(args.spec):
        doc, code = read_spec(args.spec, False, root)
        if doc is None:
            return code
        overlay = overlay_of(doc) or {}
    key = wireguard.key_path(overlay)
    path = os.path.join(os.path.abspath(root), key.lstrip("/"))
    if not os.path.exists(path):
        code = make_key(root, key, path)
        if code != exits.OK:
            return code
    public, problem = wgkeys.public(path)
    if public is None:
        error(str(problem))
        return exits.APPLY_FAILED
    print(public)
    return exits.OK


def make_key(root: str, key: str, path: str) -> int:
    from keel import system
    from keel.network import wgkeys
    if os.path.abspath(root) != ROOT_DEFAULT:
        error(f"{key} is not made under --root: a private key is made on"
              " the machine that uses it, never in an image (keel-core#8)")
        return exits.APPLY_FAILED
    refusal = system.needs_root(root, "network wireguard key")
    if refusal:
        error(refusal)
        return exits.APPLY_NEEDS_ROOT
    problem = wgkeys.generate(path)
    if problem:
        error(problem)
        return exits.APPLY_FAILED
    print(f"generated {key}, mode 0600", file=sys.stderr)
    return exits.OK


def network_wireguard_suggest(args) -> int:
    """Print a fresh unique local address (RFC 4193) for a first node

    Random, so two sets formed apart do not collide when joined later;
    the other nodes take ::2, ::3 on the same /64.
    """
    from keel.network import wireguard
    print(wireguard.suggest_address(
        os.urandom(wireguard.GLOBAL_ID_BYTES)))
    return exits.OK


def notify(args) -> int:
    """Tell the operator about one monit alert, on every declared channel

    What keel.conf's exec lines run (decision 0021). It reads no spec:
    the channels come from the settings apply wrote as root
    (keel.monitor.channelfile), refused unless root owns them and nobody
    else can write them. A token that cannot be read fails its own
    channel and not the others. When no channel takes the message, it is
    logged to syslog at user.crit and mailed to root, and the exit code
    is NOTIFY_FAILED, which is all monit could do anything with.
    """
    event = notifier.event_from(
        args.level, args.check, args.name or args.path or args.iface,
        args.threshold, dict(os.environ), args.direction, args.unit,
    )
    try:
        settings, reason = channelfile.load(args.settings), ""
    except spec.SpecError as e:
        settings, reason = {}, str(e)
    message = notifier.compose(
        event, str(settings.get("host") or notifier.hostname()),
        str(settings.get("address") or ""), settings.get("details") is True,
        notifier.run_probe,
    )
    return deliver(settings, reason, message, args.level, args.settings)


def deliver(settings: dict, reason: str, message: notifier.Message,
            level: str, settings_path: str) -> int:
    """Send to each channel, else to syslog and root's mailbox"""
    deliveries = notifier.send(settings, message, level)
    for delivery in deliveries:
        if delivery.problem is None:
            print(delivery.line())
        else:
            error(delivery.line())
    if any(delivery.problem is None for delivery in deliveries):
        return exits.OK
    reason = reason or ("every channel failed" if deliveries
                        else f"{settings_path} declares no channel")
    took = notifier.last_resort(message, reason)
    if took:
        error(f"notify: {reason}; told {' and '.join(took)} instead")
    else:
        error(f"notify: {reason}; syslog and root's mailbox failed too")
    return exits.NOTIFY_FAILED


def spec_record_refusal(args) -> int:
    """What firstboot.d/10keel-system runs when keel refused the spec: keep
    the refusal (keel#268) and fire one alert. The reason comes on standard
    input. The channels may not exist yet, because the phase that writes them
    did not run, so the alert then goes to syslog and root's mailbox"""
    from keel.system import bootrefusal
    root = os.path.abspath(args.root)
    reason = sys.stdin.read()
    if not bootrefusal.record(root, args.spec, reason):
        return exits.OK
    found = bootrefusal.read(root)
    try:
        settings, problem = channelfile.load(args.settings), ""
    except spec.SpecError as e:
        settings, problem = {}, str(e)
    host = str(settings.get("host") or notifier.hostname())
    message = notifier.Message(
        f"[critical] {host}: first boot refused its spec",
        f"{host}: {found.line()}",
        {"host": host, "address": str(settings.get("address") or ""),
         "check": "first_boot", "target": args.spec, "direction": "",
         "value": "", "threshold": "", "level": "critical", "service": "",
         "event": "spec refused"})
    deliver(settings, problem, message, "critical", args.settings)
    return exits.OK


def warn_first_boot(root: str) -> None:
    """Say a refused first boot on a command that may not reach keel diff"""
    from keel.system import bootrefusal
    found = bootrefusal.read(root)
    if found is not None:
        warn(found.line())


def database_promote(args) -> int:
    """Make this replica a primary; never something apply decides

    Its own command because it is its own decision, and the one keel
    makes the operator type. Replication here has no automatic failover:
    whether the old primary is gone is knowledge this machine does not
    have, and two writable servers on one dataset is what promoting the
    wrong node produces.
    """
    from keel import system
    root = getattr(args, "root", ROOT_DEFAULT)
    dry_run = getattr(args, "dry_run", False)
    doc, code = read_spec(args.spec, False, root)
    if doc is None:
        return code
    if not dry_run:
        refusal = system.needs_root(root, "database promote")
        if refusal:
            error(refusal)
            return exits.APPLY_NEEDS_ROOT
    gone = getattr(args, "old_primary_gone", False)
    from keel.system.dbpatroni import patroni_spec
    patroni = patroni_spec(doc)
    if patroni is not None:
        # Patroni elects this database (decision 0101): the move goes
        # through its REST API, never keel's pair code (keel issue 391)
        from keel.system import patroniswitch
        if dry_run:
            print("database promote: would ask this copy's Patroni for a"
                  f" {'failover' if gone else 'switchover'} to"
                  f" {patroni.get('name')}")
            return exits.OK
        problem = patroniswitch.promote(patroni, gone)
        if problem:
            error(f"database promote: {problem}")
            return exits.APPLY_FAILED
        print(f"database promote: Patroni moved the leader to"
              f" {patroni.get('name')}; keel moves the VIP after it")
        return exits.OK
    engine = (((doc.get("database") or {}).get("server") or {})
              .get("engine"))
    if gone and not dry_run and engine == "postgresql":
        # the operator's statement, for the follow the claim starts
        # (keel.system.dbpgfollow.ALONE_MARK, 0054's one exception)
        from keel.system import dbpgfollow
        dbpgfollow.mark_alone(root)
    reached: list[bool] = []

    def database_step() -> int:
        # run by the VIP's promote once the VIP moved, before it joins
        # the late asks of a gone old primary (keel#169)
        reached.append(True)
        state = system.observe(root, doc, start=not dry_run,
                               spec=args.spec)
        plan = system.Plan(tuple(system.plan_promote(
            doc, state.database, args.spec, gone)))
        outcome = system.execute(
            plan, system.Effects(root), dry_run, "database promote"
        )
        for line in outcome.lines:
            print(line)
        print(outcome.summary())
        return exits.APPLY_FAILED if outcome.failed else exits.OK

    from keel.system import dbposition
    accepting = (dbposition.accepting(root)
                 if getattr(args, "accept_lost_writes", False) and not dry_run
                 else contextlib.nullcontext())
    with accepting:
        code = promote_vip(args, doc, root, dry_run, database_step)
    if not reached and gone and not dry_run and engine == "postgresql":
        dbpgfollow.unmark_alone(root)
    return code


def database_position(args) -> int:
    """The holder's position kept in etcd (keel.system.dbposition)"""
    from keel import system
    root = getattr(args, "root", ROOT_DEFAULT)
    refusal = system.needs_root(root, "database position")
    if refusal:
        error(refusal)
        return exits.APPLY_NEEDS_ROOT
    from keel.system import dbpositionunit
    return dbpositionunit.main(root, args.spec)


def database_follow(args) -> int:
    """The server made to follow the pair's VIP (keel.system.dbfollow)"""
    from keel import system
    from keel.system import dbfollow
    root = getattr(args, "root", ROOT_DEFAULT)
    refusal = system.needs_root(root, "database follow")
    if refusal:
        error(refusal)
        return exits.APPLY_NEEDS_ROOT
    if getattr(args, "needed", False):
        return dbfollow.needed(os.path.abspath(root), args.spec, lambda line:
                               print(f"database.server.role: {line}"))
    found = dbfollow.Followed(lambda line: print(
        f"database.server.role: {line}"))
    found.nothing_without_vip = True
    dbfollow.follow_settled(os.path.abspath(root), args.spec,
                            getattr(args, "destroy_local_database", False),
                            found)
    return exits.APPLY_FAILED if found.problem else exits.OK


def database_guard(args) -> int:
    """The PostgreSQL unit's ExecStartPre on a pair (keel.system.dbpgguard)"""
    from keel import system
    from keel.system import dbpgguard
    root = getattr(args, "root", ROOT_DEFAULT)
    refusal = system.needs_root(root, "database guard")
    if refusal:
        error(refusal)
        return exits.APPLY_NEEDS_ROOT
    return dbpgguard.guard(os.path.abspath(root), args.spec,
                           lambda line: print(f"keel database guard: {line}",
                                              file=sys.stderr))


def database_watch(args) -> int:
    from keel import system
    from keel.system import dbwatch
    root = getattr(args, "root", ROOT_DEFAULT)
    refusal = system.needs_root(root, "database watch")
    if refusal:
        error(refusal)
        return exits.APPLY_NEEDS_ROOT
    return dbwatch.main(args)


def database_fallback(args) -> int:
    import sys
    from keel import system
    from keel.system import dbwatch
    root = getattr(args, "root", ROOT_DEFAULT)
    refusal = system.needs_root(root, "database fallback")
    if refusal:
        error(refusal)
        return exits.APPLY_NEEDS_ROOT
    def err(line: str) -> None:
        print(line, file=sys.stderr, flush=True)

    def out(line: str) -> None:
        print(line, flush=True)
    every = getattr(args, "every", None)
    if every:
        return dbwatch.fallback_loop(os.path.abspath(root), args.spec,
                                     max(every, 1.0), out, err)
    return dbwatch.fallback(os.path.abspath(root), args.spec, out, err)


def database_hold_files(args) -> int:
    import sys
    from keel import system
    from keel.mesh.node import Node, NodeError
    from keel.system import filehold
    root = getattr(args, "root", ROOT_DEFAULT)
    refusal = system.needs_root(root, "database hold-files")
    if refusal:
        error(refusal)
        return exits.APPLY_NEEDS_ROOT
    try:
        doc = Node(root, args.spec).document()
    except (NodeError, ValueError) as e:
        print(f"keel database hold-files: no spec, nothing to hold ({e})",
              file=sys.stderr)
        return exits.OK
    limit = args.limit if args.limit is not None else filehold.HOLD_LIMIT
    return filehold.hold_files(root, doc, lambda line: print(
        line, file=sys.stderr), always=args.always, limit=limit)


def database_patroni_role(args) -> int:
    from keel import system
    from keel.mesh.node import Node, NodeError
    from keel.network import live
    from keel.system import patronirole
    root = os.path.abspath(getattr(args, "root", ROOT_DEFAULT))
    refusal = system.needs_root(root, "database patroni-role")
    if refusal:
        error(refusal)
        return exits.APPLY_NEEDS_ROOT
    try:
        doc = Node(root, args.spec).document()
    except (NodeError, ValueError) as e:
        error(f"database patroni-role: {e}")
        return exits.APPLY_FAILED
    problems = patronirole.reconcile(root, doc, live.run, live.output)
    for one in problems:
        error(f"database patroni-role: {one}")
    return exits.APPLY_FAILED if problems else exits.OK


def database_dump(args) -> int:
    from keel import system
    from keel.system import dbdump
    root = getattr(args, "root", ROOT_DEFAULT)
    refusal = system.needs_root(root, "database dump")
    if refusal:
        error(refusal)
        return exits.APPLY_NEEDS_ROOT
    return dbdump.main(args)


def database_status(args) -> int:
    from keel.system import dbstatus
    return dbstatus.main(args)


def promote_vip(args, doc: dict, root: str, dry_run: bool,
                then=lambda: exits.OK) -> int:
    """The pair's VIP first, when the spec declares one (decision 0049,
    third round): the old primary releases it before this node's
    database takes writes. With --old-primary-gone the release is not
    waited for: with etcd the old primary's lease fences it; without
    etcd an old primary that is alive but cannot be reached stays
    writable until it learns the newer claim, which is why only the
    operator may say it is gone. A database left read only by a promote
    that failed after it is reachable at the VIP and refuses writes
    until the promote is run again"""
    from keel.mesh import vipcli, vippromote
    appliance = doc.get("appliance")
    if not isinstance(appliance, dict) or not appliance.get("vip"):
        return then()
    if dry_run:
        print(f"would move the VIP {appliance['vip']} to this node first"
              " (keel vip promote)")
        return then()
    gone = getattr(args, "old_primary_gone", False)
    return vippromote.promote(vipcli.here_of(args), gone, print, then,
                              alone=gone)


def manifest_validate(args) -> int:
    """Check one manifest, the manifests of a name, or every installed one

    Every error at once, with the exit codes of spec validate (decision
    0041, docs/manifest.md). An appliance is resolved along its chain as
    well, since most of what can go wrong between manifests shows there.
    """
    return manifest_report(manifest.validate_target(
        args.root, args.target, args.kind))


def manifest_show(args) -> int:
    """Print a manifest as its file says it, or resolved along its chain"""
    return manifest_report(manifest.show(
        args.root, args.name, args.resolved, args.kind))


def manifest_report(outcome: manifest.Outcome) -> int:
    print(outcome.out, end="")
    for note in outcome.notes:
        print(note, file=sys.stderr)
    for message in outcome.errors:
        error(message)
    return outcome.code


def check_channel(args, result):
    """Ask the mirror what its channel now holds; adds one report line

    Returns the inspection to report, the exit code and the message to
    print when the pointer was refused. An expired or unverifiable
    pointer is an error here exactly as it is in `keel pull`: the whole
    point of signing the pointer is that "nothing new" and "you are
    being held back" are different answers.
    """
    import dataclasses
    from keel import inspect as inspection, layers
    state = result.channel
    if state is None:
        return (
            _add_finding(
                dataclasses, result,
                inspection.inferred(
                    inspection.AVAILABLE_FIELD, inspection.NO_CHANNEL,
                    args.root,
                ),
            ),
            exits.OK,
            None,
        )
    try:
        found = layers.fetch_channel_at(
            state.source, state.channel, args.channel_keyring,
            signers(args),
        )
    except layers.LayerError as e:
        return result, e.code, str(e)
    line = inspection.available(state, found)
    return _add_finding(dataclasses, result, line), exits.OK, None


def _add_finding(dataclasses, result, finding):
    return dataclasses.replace(result, findings=result.findings + (finding,))


def inspect(args) -> int:
    """Write a spec from the machine under --root, and report every field

    The spec goes to stdout or --output (mode 0600), the report to stderr
    or --report. A required field that could not be inferred makes the
    exit code INSPECT_INCOMPLETE, but the spec is written all the same,
    with placeholders, so the operator edits instead of starting over.

    --check-channel adds the one question that costs a fetch: what the
    channel this instance follows now holds. Its refusals win over
    INSPECT_INCOMPLETE, because a mirror that cannot be believed is a
    worse answer than a spec field nobody could infer.
    """
    from keel import inspect as inspection
    result = inspection.inspect_root(args.root, args.secrets_dir)
    channel_code, refusal = exits.OK, None
    if getattr(args, "check_channel", False):
        result, channel_code, refusal = check_channel(args, result)
    text = inspection.to_yaml(result)
    report = "".join(f"{line}\n" for line in inspection.report_lines(result))
    try:
        if args.output:
            spec.write_conf(text, args.output)
        else:
            print(text, end="")
        if args.report:
            with open(args.report, "w") as fob:
                fob.write(report)
        else:
            print(report, end="", file=sys.stderr)
    except OSError as e:
        error(f"inspect: {e}")
        return exits.CONF_ERROR
    if refusal is not None:
        error(refusal)
        return channel_code
    if not result.complete:
        error(
            "inspect: required fields not inferred: "
            + ", ".join(result.missing_required)
        )
        return exits.INSPECT_INCOMPLETE
    return exits.OK


def diff(args) -> int:
    """Report drift between the spec and the machine under --root

    The declared side is the spec, loaded and validated like every other
    command reads it, except that the secret files are not required to
    exist: diff never compares secrets, and the machine being compared
    may not hold them (a spec fresh from inspect names files nobody has
    created yet). The observed side is what the inspect collector finds.
    One line per field on stdout, or one JSON document with --format
    json, and nothing is written anywhere. Drift decides the exit code
    before unknown fields do (docs/diff.md).
    """
    doc, code = read_spec(args.spec, False, args.root, check_pair=True)
    if doc is None:
        if code != exits.OK:
            warn_first_boot(args.root)
        return code
    from keel import diff as drift
    comparison = drift.diff_root(doc, args.root)
    if args.format == "json":
        print(drift.to_json(comparison, args.spec), end="")
    else:
        for line in drift.report_lines(comparison):
            print(line)
    return comparison.code


def verify(args) -> int:
    """Check the layers, then their package lists and, with --root, a root

    One line per layer and a summary, then one line per package list and
    the installed packages line (brief section 5.4). A layer that is
    invalid or a mismatch decides the exit code and stops there; a
    package problem is PACKAGES_MISMATCH; otherwise the layers' code
    (0, or 8 for a hash file not verified) is the result.
    """
    from keel import layers
    if getattr(args, "release_manifest", None):
        return verify_release_manifest(args)
    root, layer = getattr(args, "root", None), getattr(args, "layer", None)
    if (root is None) != (layer is None):
        error("verify: --root and --layer go together")
        return exits.USAGE
    code = verify_layers(args)
    if code not in (exits.OK, exits.SIGNATURE_UNVERIFIED):
        return code
    report = layers.verify_packages_dir(args.layers_dir, root, layer)
    for line in report.lines():
        print(line)
    return report.code if report.code != exits.OK else code


def image_keyrings(args) -> tuple[str, ...]:
    """The keyrings a .hash file or a release MANIFEST is verified with"""
    from keel import layers
    named = getattr(args, "keyrings", None)
    if named is None:
        named = os.environ.get(layers.IMAGE_KEYRINGS_ENV, "").split(":")
        named = [path for path in named if path] or list(
            layers.IMAGE_KEYRINGS_DEFAULT
        )
    return tuple(named)


def verify_release_manifest(args) -> int:
    """keel verify --release-manifest: one line, then one per file"""
    from keel import layers
    report = layers.verify_release_manifest(
        args.release_manifest, image_keyrings(args)
    )
    for line in report.lines():
        print(line)
    return report.code


def verify_layers(args) -> int:
    from keel import layers
    report = layers.verify_layers(
        args.layers_dir, args.tarballs_dir, image_keyrings(args)
    )
    if not report.results:
        print(
            f"{args.layers_dir}: no layer manifests found", file=sys.stderr
        )
    for result in report.results:
        print(result.line())
    print(report.summary())
    return report.code


def signers(args) -> tuple[str, ...]:
    """The fingerprints that may move a channel, from flags or the env

    One reader, because there are two call sites and a mutation run showed
    that dropping either of them left every test passing.
    """
    from keel import layers
    named = getattr(args, "channel_signers", None)
    if named is None:
        named = os.environ.get(layers.SIGNER_ENV, "").split()
    return tuple(named)


def resolution(args) -> layers.Resolution:
    """The layout keel pull was told to resolve through

    A bad combination of options raises ValueError here, before anything
    is fetched, so the CLI turns it into a usage error rather than the
    mirror answering 404 for a path that was never going to exist.
    """
    from keel import layers
    return layers.Resolution(
        channel=getattr(args, "channel", None),
        release=getattr(args, "release", None),
        rev=getattr(args, "rev", None),
        keyring=getattr(args, "channel_keyring", None),
        signers=signers(args),
        state=getattr(args, "channel_state", None),
        allow_rollback=getattr(args, "allow_rollback", False),
    )


def pull(args) -> int:
    """Fetch the layers of `args.layer` that the cache does not have

    One line per layer on stdout, fetched or cached, then a summary with
    the bytes transferred. When a channel or a release revision was
    named, a line above them says which one was resolved and, for a
    channel, when its pointer was signed and when it expires. A failure
    prints the reason and returns the code that names it.
    """
    from keel import layers
    try:
        report = layers.pull(
            args.layer, args.source, args.cache_dir, resolution(args)
        )
    except layers.LayerError as e:
        error(str(e))
        return e.code
    print(report.resolution_line())
    for result in report.results:
        print(result.line())
    print(report.summary())
    return exits.OK


def assemble(args) -> int:
    """Extract the chain of `args.layer` into a rootfs; pack it when asked

    Runs as root only. An OSError that the library did not turn into a
    LayerError (tar or zstd missing, a disk full) is reported the same
    way and returns ASSEMBLE_FAILED.
    """
    from keel import layers
    try:
        report = layers.assemble(
            args.layer, args.cache_dir, args.rootfs, args.template,
            args.sha256,
        )
    except layers.LayerError as e:
        error(str(e))
        return e.code
    except OSError as e:
        error(f"assemble: {e}")
        return exits.ASSEMBLE_FAILED
    for line in report.lines():
        print(line)
    return exits.OK


def loaded(path: str) -> dict:
    """The spec as written, not validated: what keel mail reads of it
    must not depend on a secret file a first boot removed"""
    try:
        doc = spec.load(path)
    except (spec.SpecError, OSError):
        return {}
    return doc if isinstance(doc, dict) else {}


def mail_test(args) -> int:
    """keel mail test: one message, and the status= line Postfix logs"""
    import socket
    from keel.system import mailops
    doc = loaded(args.spec)
    to = args.to or str((doc.get("security") or {}).get("alerts") or "")
    if not to or to.lower() == "skip":
        to = str((doc.get("app") or {}).get("email") or "")
    from keel.spec.validate_mail import _address_errors
    if _address_errors("to", to):
        error("no address to send to: give --to, or security.alerts or"
              " app.email in the spec, one plain email address")
        return exits.USAGE
    result = mailops.test(to, "root", socket.getfqdn(), args.wait)
    for line in result.lines:
        print(line)
    return result.code


def mail_check(args) -> int:
    from keel.system import mailops
    result = mailops.check(args.older_than)
    for line in result.lines:
        (print if result.code == mailops.OK else error)(line)
    return result.code


def mail_flush(args) -> int:
    from keel.system import mailops
    result = mailops.flush()
    for line in result.lines:
        (print if result.code == mailops.OK else error)(line)
    return result.code


def mail_refresh(args) -> int:
    """keel mail refresh: the mail section alone, converged again, so an
    upgrade of keel puts new Postfix tables in place (keel#463)"""
    import shutil
    from keel.system.effects import Effects
    from keel.system.execute import execute
    from keel.system.mail import observe_mail, plan_mail
    from keel.system.actions import Plan
    from keel.system.state import COMMANDS
    root = args.root
    live = os.path.abspath(root) == ROOT_DEFAULT
    available = frozenset(name for name in COMMANDS
                          if shutil.which(name)) if live else frozenset()
    doc = loaded(args.spec)
    steps = plan_mail(doc, observe_mail(root, doc), live, available)
    if not steps:
        print("mail refresh: no mail section; nothing to do")
        return exits.OK
    outcome = execute(Plan(tuple(steps)), Effects(root),
                      label="mail refresh")
    for line in outcome.lines:
        print(line)
    print(outcome.summary())
    return exits.OK if outcome.failed == 0 else exits.APPLY_FAILED


def mail_adopt(args) -> int:
    """The relay of the old console screen, moved to keel's tables"""
    import shutil
    from keel.system import mailops
    from keel.system.effects import Effects
    from keel.system.execute import execute
    from keel.system.state import COMMANDS
    root = args.root
    live = os.path.abspath(root) == ROOT_DEFAULT
    available = frozenset(name for name in COMMANDS
                          if shutil.which(name)) if live else frozenset()
    plan = mailops.adopt(root, live, available, loaded(args.spec))
    if plan is None:
        print("mail adopt: no relay of the old console screen; nothing"
              " to do")
        return exits.OK
    print("mail adopt: tls encrypt, which does not check the certificate"
          " of the relay; save the Mail Relay screen to choose verify")
    outcome = execute(plan, Effects(root), label="mail adopt")
    for line in outcome.lines:
        print(line)
    print(outcome.summary())
    if live and outcome.failed == 0:
        # what waits since the old relay failed goes out now, rewritten
        for line in mailops.flush().lines:
            print(f"mail adopt: {line}")
    return exits.OK if outcome.failed == 0 else exits.APPLY_FAILED
