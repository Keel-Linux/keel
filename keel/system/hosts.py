# Copyright (c) 2026 KeelLinux maintainers
"""Plan the instance section: the fully qualified name in /etc/hosts

Upstream 09hostname writes /etc/hostname and replaces the old name
wherever it appears, /etc/hosts included, but it never writes a fully
qualified entry. A container that declares `instance.fqdn` therefore
boots with `127.0.1.1 forum2`, `hostname -f` answers `forum2`, and
inspect reports the field as not inferred: the spec declares a name the
machine does not carry.

apply --system writes the entry, and asks the same reader inspect uses
(keel.inspect.hostname.fqdn_in_hosts) whether the name is already there,
so what apply writes is what inspect reads back.

The address is the static IPv6 address the spec declares for an
interface, when it declares one, which is the Debian convention for a
machine with a permanent address; otherwise 127.0.1.1, because an
address a router hands out is a lease and must never be frozen into a
file. Either way the entry is for local resolution: what the appliance
is reachable at is its global address, not this line.

Proxmox VE writes its own block of /etc/hosts at each start of a
container, between `# --- BEGIN PVE ---` and `# --- END PVE ---`
(PVE::LXC::Setup::Base): it replaces those lines and keeps every other
line. With no DNS domain on the container the block holds
`127.0.1.1 NAME` and no fully qualified name (keel#362). The block is
Proxmox's: the entry is never written into it but before it, so it
answers first and outlives each start, and Proxmox keeps the rest of the
file. `/etc/.pve-ignore.hosts` would take the whole file from Proxmox,
which is more than the entry needs.
"""

import ipaddress
import re

from keel.inspect.hostname import fqdn_in_hosts
from keel.inspect.tree import File
from keel.system.actions import Note, Step, WriteFile
from keel.system.state import SystemState
from keel.system.users import readable_or_absent

HOSTS = "etc/hosts"
HOSTS_MODE = 0o644
LOOPBACK = "127.0.1.1"
FIELD = "instance.fqdn"
# The markers Proxmox VE looks for (ct_modify_file)
PVE_BEGIN = re.compile(r"^#\s*---\s*BEGIN\s*PVE\s*")
PVE_END = re.compile(r"^#\s*---\s*END\s*PVE\s*", re.IGNORECASE)


def plan_hosts(
    instance: dict, network: dict, state: SystemState
) -> list[Step]:
    """One step, or none when the spec declares no fully qualified name"""
    fqdn = instance.get("fqdn")
    if fqdn is None:
        return []
    fqdn = str(fqdn)
    name = str(instance.get("hostname") or fqdn.split(".")[0])
    hosts = state.hosts
    if not readable_or_absent(hosts):
        return [Step(FIELD, (Note(
            f"cannot plan: {hosts.path} {hosts.problem}"
        ),))]

    names = [fqdn] if name == fqdn else [fqdn, name]
    address = entry_address(network)
    kept = [Note(
        f"kept: {shadow!r} names {name} beside another name and answers"
        f" before the entry, so hostname -f keeps answering {name};"
        f" edit that line by hand"
    ) for shadow in _shadowing(hosts, address, set(names))]
    first_label = fqdn.split(".")[0]
    if name != fqdn and name.lower() != first_label.lower():
        kept.append(Note(
            f"{fqdn} has {first_label} as its first label, not the hostname"
            f" {name}; the entry names both, so check the spec"
        ))
    entry = " ".join([address, *names])
    wanted = with_entry(hosts, address, entry, set(names))
    settled = _settled(hosts, fqdn, name, address, wanted)
    if settled is not None:
        return [Step(FIELD, (Note(f"unchanged ({settled})"), *kept))]
    return [Step(FIELD, (WriteFile(
        HOSTS, wanted, HOSTS_MODE, None,
        f"write /{HOSTS} with {entry!r}",
    ), *kept))]


def entry_address(network: dict) -> str:
    """The declared static IPv6 address of any interface, else 127.0.1.1

    IPv6 first: a static IPv4 address alone does not put the name on an
    address, because the family the appliance is reached on is IPv6.
    """
    for iface in (network.get("interfaces") or {}).values():
        ipv6 = (iface or {}).get("ipv6") or {}
        address = ipv6.get("address")
        if str(ipv6.get("method")) == "static" and address:
            return str(ipaddress.ip_interface(str(address)).ip)
    return LOOPBACK


def _settled(
    hosts: File, fqdn: str, name: str, address: str, wanted: str
) -> str | None:
    """Why there is nothing to write, or None when there is

    Either the reader inspect uses already finds the declared name, at
    whatever address the operator chose for it, or the file the write
    would produce is the file that is there, which is the only way a name
    with no dot in it can be settled.

    The second test is the produced text and not the presence of the
    entry, because the entry can be in the file and still not be what a
    resolver answers: with `127.0.1.1 blog` standing before it, the write
    has that line to drop, so the field is converged and not settled.
    """
    found = fqdn_in_hosts(name, hosts)
    if (found is not None and found.lower() == fqdn.lower()
            and not _answered_by_pve(hosts, name)):
        return f"/{HOSTS} maps {name} to {found}"
    if wanted == (hosts.text or ""):
        return f"/{HOSTS} already has {address} {fqdn}"
    return None


def with_entry(
    hosts: File, address: str, entry: str, names: set[str]
) -> str:
    """The file with `entry` in place of the lines it supersedes

    The line 09hostname left behind (`127.0.1.1 forum2`) is replaced where
    it stood, so the entry keeps its position in the file and nothing
    resolves the short name ahead of the fully qualified one, whether or
    not the entry goes at that same address. Every other line, comments
    and blanks included, is kept as it was.

    The lines of a Proxmox block are kept as they are, and the entry goes
    before the block when it would otherwise land in it or after it.
    """
    lines = (hosts.text or "").splitlines()
    pve = pve_lines(lines)
    kept: list[str] = []
    at: int | None = None
    for index, line in enumerate(lines):
        if index in pve and at is None and PVE_BEGIN.match(line):
            at = len(kept)
        if index in pve or not _superseded(line, address, names):
            kept.append(line)
            continue
        if at is None:
            at = len(kept)
    kept.insert(len(kept) if at is None else at, entry)
    return "".join(f"{line}\n" for line in kept)


def pve_lines(lines: list[str]) -> set[int]:
    """The indexes of the lines of each Proxmox block, markers included

    A begin marker with no end marker after it is no block: Proxmox then
    adds a new block of its own and leaves that line alone.
    """
    found: set[int] = set()
    begin: int | None = None
    for index, line in enumerate(lines):
        if begin is None and PVE_BEGIN.match(line):
            begin = index
        elif begin is not None and PVE_END.match(line):
            found.update(range(begin, index + 1))
            begin = None
    return found


def _answered_by_pve(hosts: File, name: str) -> bool:
    """Whether the first line that names the host is in a Proxmox block

    Such a line holds only until the next start of the container.
    """
    lines = (hosts.text or "").splitlines()
    pve = pve_lines(lines)
    return next((
        index in pve for index, line in enumerate(lines)
        if not line.strip().startswith("#")
        and any(n == name or n.split(".")[0] == name
                for n in line.split()[1:])
    ), False)


def _superseded(line: str, address: str, names: set[str]) -> bool:
    """Whether the entry being written stands in for this line

    Two kinds of line are replaced. One at the address being written that
    names the host: that is the entry itself, wherever the operator put it.
    And one that names the host and nothing else without giving it a fully
    qualified name, at any address: that is the `127.0.1.1 blog` line
    09hostname leaves behind. The second has to go, because a name is
    resolved from the first line that carries it, so the short entry would
    answer first and `hostname -f` would keep answering the short name
    although the fully qualified entry is in the file.

    A line that names the host beside another name (`127.0.0.1 localhost
    blog`) is not this phase's to rewrite, and is kept; the plan says so.
    """
    fields = line.split()
    if line.strip().startswith("#") or len(fields) < 2:
        return False
    listed = set(fields[1:])
    if not (names & listed):
        return False
    if fields[0] == address:
        return True
    return listed <= names and not any("." in one for one in listed)


def _shadowing(hosts: File, address: str, names: set[str]) -> list[str]:
    """The kept lines that name the host and would answer before the entry

    The lines of a Proxmox block come after the entry, so none is named.
    """
    lines = (hosts.text or "").splitlines()
    pve = pve_lines(lines)
    return [
        line.strip() for index, line in enumerate(lines)
        if index not in pve
        and not _superseded(line, address, names)
        and _names_the_host_alone(line, names)
    ]


def _names_the_host_alone(line: str, names: set[str]) -> bool:
    fields = line.split()
    if line.strip().startswith("#") or len(fields) < 2:
        return False
    listed = set(fields[1:])
    return bool(names & listed) and not any("." in one for one in listed)
