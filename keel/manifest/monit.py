# Copyright (c) 2026 KeelLinux maintainers
"""Monit's checks, derived from the resolved manifests; pure

docs/manifest-v1.md, "What is derived, and how": every process and every
check of the appliance itself and of each overlay the spec has
`enabled`, and nothing of an overlay that is `disabled`. So turning an
overlay on or off adds or removes exactly its checks.

- A process is a `check program` on its unit, with the unit's own start
  and restart commands: Monit restarts through systemd, never around it
  (decision 0041, 5). Its restart limit is the manifest's, and reaching
  it stops the restarts and says so (0040, "Resolved"): a loop is
  reported, not hidden.
- A check is a `check host` (http, tcp, a Monit protocol) or a `check
  program` (an argv command). `on_failure: restart` restarts the unit of
  its process; `alert` only tells.
- Every failure, every recovery and a restart limit reached run keel
  notify, as the checks of decision 0021 do, so the operator hears of it
  on the channels of the spec's monitor section.
- Where keel writes the firewall (decision 0097, every state but off),
  `keel-firewall` runs `keel firewall check`: a table that is absent or
  is not the file's restarts keel-firewall.service, which loads it. It
  runs through systemd-run, because Debian's monit.service keeps no
  CAP_NET_ADMIN, which nft needs. A command check of a manifest runs
  under Monit's capabilities too: as root, but with no CAP_DAC_OVERRIDE
  or CAP_NET_ADMIN.

Names are `keel-unit-<process>` and `keel-check-<check>`: a process and a
check may share a name (Core's sshd), and Monit refuses two services of
one name. The file is keel.system's to write and include; nothing here
reads a file.
"""

import re
from dataclasses import dataclass

from keel.manifest.constants import DEFAULT_EVERY, DEFAULT_RESTART, NEVER
from keel.manifest.resolve import Owned, Resolved
from keel.monitor.settings import reminder

# where apply writes the file, and the link in monit's include directory
# that exists only while the spec's monitor is enabled (0041, "Resolved")
PATH = "etc/keel/monit/keel-manifest.conf"
LINK = "etc/monit/conf.d/keel-manifest.conf"
# a node of a pair includes the checks with no monitor section (keel#389):
# keel-init writes none, and monit then never restarted a stopped
# service of the pair
PAIR_MODES = ("cloud_simple", "cloud_advanced")
HEADER = (
    "# written by keel spec apply --system from the appliance manifests\n"
    "# (handbook decisions 0040 and 0041); a change made here is"
    " overwritten"
)
# the keel that rendered the file (keel#252): keel diff compares only a
# file that its own version rendered
VERSION_LINE = "# rendered by keel {version}"
VERSION_RE = re.compile(r"^# rendered by keel (\S+)$", re.MULTILINE)
SYSTEMCTL = "/usr/bin/systemctl"
INDENT = "    "
HOLD = "for 2 cycles"
LOOPBACK = "::1"
ENABLED = "enabled"
FIREWALL_SERVICE = "keel-firewall"
FIREWALL_UNIT = "keel-firewall.service"
# Debian's monit.service keeps only CAP_DAC_READ_SEARCH, CAP_NET_RAW and
# CAP_SYS_PTRACE, and nft needs CAP_NET_ADMIN: the check runs in a
# transient unit, as root with every capability, and its exit code and
# output come back to Monit (--wait --pipe)
FIREWALL_CHECK = ("/usr/bin/systemd-run", "--quiet", "--wait", "--pipe",
                  "--collect", "/usr/bin/python3", "-B", "-m", "keel",
                  "firewall", "check")
# a character Monit's quoted program string cannot carry inside one
# argument: it splits the string at spaces and has no escape
UNQUOTABLE = (" ", "\t", "\n", '"', "'")


@dataclass(frozen=True)
class Rendered:
    text: str
    services: tuple[str, ...]
    notes: tuple[str, ...]


def unit_service(process: str) -> str:
    return f"keel-unit-{process}"


def check_service(check: str) -> str:
    return f"keel-check-{check}"


def watched(owned: Owned, states: dict) -> bool:
    """The appliance's own, or an overlay's that the spec has enabled"""
    return owned.overlay is None or states.get(owned.overlay) == ENABLED


def render(resolved: Resolved, states: dict, mesh: str | None,
           notify: tuple[str, ...], cycle: int,
           waiting: dict[str, str] | None = None,
           firewall: bool = False,
           version: str | None = None) -> Rendered:
    """The file, what it watches, and what it could not watch and why

    `states` are the spec's overlays; `mesh` the overlay address of
    network.overlay.wireguard, with or without its prefix; `notify` the
    argv prefix of keel notify; `cycle` monit's, in seconds, which the
    reminders count in; `waiting` the units that cannot run on this
    machine, and why (keel.inspect.units.waiting). A process of such a
    unit is not watched: systemd skips each start of it, so it would
    fail its check at every cycle and reach its restart limit
    (keel-vip.service in cloud_simple, where etcd forms no cluster).
    `firewall` adds the check of keel's table (decision 0097).
    """
    writer = _Writer(notify, reminder(cycle))
    waiting = waiting or {}
    if version is None:
        from keel import version as installed
        version = installed()
    blocks, services, notes = [HEADER + "\n" + VERSION_LINE.format(
        version=version) + "\n"], [], []
    processes = {}
    skipped = {}
    for owned in resolved.processes:
        if not watched(owned, states):
            continue
        why = waiting.get(owned.item["unit"])
        if why:
            skipped[owned.item["name"]] = why
            notes.append(f"{owned.item['name']} not watched: {why}")
            continue
        processes[owned.item["name"]] = owned.item
    owners = {owned.item["name"]: owned.overlay
              for owned in resolved.processes}
    for process in processes.values():
        blocks.append(writer.process(process))
        services.append(unit_service(process["name"]))
    address = mesh.split("/")[0] if mesh else None
    for owned in resolved.checks:
        if not watched(owned, states):
            continue
        check = owned.item
        process = check.get("process")
        if process in skipped:
            notes.append(f"{check['name']} not watched: its process"
                         f" {process} is not watched: {skipped[process]}")
            continue
        if process is not None and process not in processes:
            # a check of the appliance's own on an overlay's process:
            # depending on a service the file does not hold would make
            # monit refuse the whole file
            notes.append(f"{check['name']} not watched: its process"
                         f" {process} belongs to the overlay"
                         f" {owners[process]}, which is disabled")
            continue
        block, why = writer.check(check, processes, resolved, address)
        if block is None:
            notes.append(f"{check['name']} not watched: {why}")
            continue
        blocks.append(block)
        services.append(check_service(check["name"]))
    if firewall:
        blocks.append(writer.firewall())
        services.append(FIREWALL_SERVICE)
    return Rendered("\n".join(blocks), tuple(services), tuple(notes))


def limit(process: dict) -> dict | None:
    """The restart limit of a process, None for `restart: never`"""
    restart = process.get("restart", DEFAULT_RESTART)
    return None if restart == NEVER else restart


def loopback_address(port: int, resolved: Resolved) -> str:
    """`::1`, or the literal a process binds that port on (rule 6)"""
    for owned in resolved.processes:
        for listen in owned.item.get("listen") or []:
            if listen["port"] == port and listen.get("address"):
                return listen["address"]
    return LOOPBACK


def probe(check: dict) -> str:
    """The Monit test of an http, tcp or protocol check"""
    port = f"port {check['port']}"
    kind = check["type"]
    if kind == "http":
        scheme = "https" if check.get("tls") else "http"
        return (f'{port} protocol {scheme} request "{check["path"]}"'
                f" status = {check['expect']}")
    if kind == "protocol":
        return f"{port} protocol {check['protocol']}"
    return f"{port} type tcp"


class _Writer:
    def __init__(self, notify: tuple[str, ...], every: int):
        self.prefix = " ".join(notify)
        self.every = every

    def notify(self, level: str, check: str, name: str,
               unit: str | None) -> str:
        words = [self.prefix, "--level", level, "--check", check,
                 "--name", name]
        if unit:
            words += ["--unit", unit]
        return f'exec "{" ".join(words)}"'

    def told(self, test: str, name: str, unit: str | None) -> list[str]:
        """The alert of a failed test, its reminder and its recovery"""
        return [
            f"{INDENT}if {test} {HOLD} then"
            f" {self.notify('critical', 'service', name, unit)}",
            f"{INDENT}{INDENT}repeat every {self.every} cycles",
            f"{INDENT}else if succeeded then"
            f" {self.notify('recovery', 'service', name, unit)}",
        ]

    def restarted(self, test: str, name: str, unit: str, restart: dict,
                  depends: list[str]) -> list[str]:
        """Restart through systemd, tell, and stop at the limit"""
        loop = (f"{restart['attempts']} restarts within"
                f" {restart['within_cycles']} cycles")
        return [
            f'{INDENT}start program = "{SYSTEMCTL} start {unit}"',
            f'{INDENT}restart program = "{SYSTEMCTL} restart {unit}"',
            *depends,
            f"{INDENT}if {test} {HOLD} then restart",
            *self.told(test, name, unit),
            f"{INDENT}if {loop} then unmonitor",
            f"{INDENT}if {loop} then"
            f" {self.notify('critical', 'restarts', name, unit)}",
        ]

    def process(self, process: dict) -> str:
        unit, name = process["unit"], process["name"]
        head = (f'check program {unit_service(name)} with path'
                f' "{SYSTEMCTL} is-active --quiet {unit}"')
        restart = limit(process)
        if restart is None:
            lines = self.told("status != 0", name, unit)
        else:
            lines = self.restarted("status != 0", name, unit, restart, [])
        return _block(head, lines)

    def firewall(self) -> str:
        """keel's table, loaded again by its unit when it is lost"""
        head = (f"check program {FIREWALL_SERVICE} with path"
                f' "{" ".join(FIREWALL_CHECK)}"')
        return _block(head, self.restarted(
            "status != 0", FIREWALL_SERVICE, FIREWALL_UNIT, DEFAULT_RESTART,
            []))

    def check(self, check: dict, processes: dict, resolved: Resolved,
              mesh: str | None) -> tuple[str | None, str]:
        name = check["name"]
        if check["type"] == "command":
            if any(char in part for part in check["command"]
                   for char in UNQUOTABLE):
                return None, ("monit splits its command at spaces, and an"
                              " argument holds a space or a quote")
            head = (f"check program {check_service(name)} with path"
                    f' "{" ".join(check["command"])}"')
            test = "status != 0"
        else:
            if check["address"] == "loopback":
                address = loopback_address(check["port"], resolved)
            elif mesh:
                address = mesh
            else:
                return None, ("its address is the mesh, and the spec"
                              " declares no"
                              " network.overlay.wireguard.address")
            head = f"check host {check_service(name)} with address {address}"
            test = f"failed {probe(check)}"
        lines = []
        every = check.get("every_cycles", DEFAULT_EVERY)
        if every != DEFAULT_EVERY:
            lines.append(f"{INDENT}every {every} cycles")
        process = processes.get(check.get("process"))
        depends = ([f"{INDENT}depends on {unit_service(process['name'])}"]
                   if process else [])
        restart = limit(process) if process else None
        if check["on_failure"] == "restart" and restart is not None:
            return _block(head, lines + self.restarted(
                test, name, process["unit"], restart, depends)), ""
        unit = process["unit"] if process else None
        return _block(head, lines + depends
                      + self.told(test, name, unit)), ""


def _block(head: str, lines: list[str]) -> str:
    return "".join(f"{line}\n" for line in [head, *lines])


def wanted_or_none(doc: dict) -> bool | None:
    """Whether the spec wants the manifest's checks included: the
    monitor section's `enabled` where there is one; with none, True on
    a node of a pair (keel#389), else None (the include is left as it
    is)"""
    monitor = doc.get("monitor")
    if monitor is not None:
        return isinstance(monitor, dict) and monitor.get("enabled") is True
    mode = (doc.get("installation") or {}).get("mode")
    return True if mode in PAIR_MODES else None


def wanted(doc: dict, included: bool) -> bool:
    """wanted_or_none, with `included` where the spec does not say"""
    found = wanted_or_none(doc)
    return included if found is None else found


def rendered_by(text: str | None) -> str | None:
    """The keel version a file of keel's names; None when it names none
    (an older keel wrote it, before keel#252)"""
    found = VERSION_RE.search(text or "")
    return found.group(1) if found else None
