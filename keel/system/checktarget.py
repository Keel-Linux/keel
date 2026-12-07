# Copyright (c) 2026 KeelLinux maintainers
"""The check target of a pair's member, for the observers (decision
0045, section 11, point 2; keel#372)

`keel database watch` runs this on each member of a pair under etcd. It
writes, under `/keel/<mesh>/check/<vip>/<own overlay address>`, what
an observer needs to check this node's check address (section 10 A):

- `name`: the name the check sends as SNI and `Host`: the first name of
  `tls.acme.domains`, else `instance.fqdn`, else `instance.hostname`;
- `addresses`: this node's public addresses per family: the stable
  global IPv6 addresses, and the global IPv4 addresses (no private, no
  shared, no documentation address). A family with none has no check;
- `token`: the token of the check address (keel.system.pairtoken). The
  body of the check address is public, so the token is no secret.

It writes only when the value changed. Only the two members of the pair
may write under `/keel/<mesh>/check/<vip>/` (their role `keel-vip-<vip>`,
keel.mesh.etcdauth): a false target makes the observers miss the holder,
which the move of the pair (0045, section 11) takes for a failure, so no
other member may write it. It is not under `/vip/<vip>/`, where
keel.mesh.vipetcd takes each key for a claim. On a mesh whose holder has
not yet converged the role (an older keel), etcd refuses the write and
the next run tries again.
"""

import ipaddress
import json
import subprocess
from collections.abc import Callable

from keel.inspect.tree import Tree
from keel.mesh import etcdstate, observer
from keel.mesh.etcdclient import EtcdError
from keel.mesh.node import NodeError
from keel.mesh.vipnode import VipError
from keel.system import dbpair, fwstate, pairtoken

CALL_TIMEOUT = 5
IP_ADDRESSES = ("ip", "-j", "-4", "address", "show", "scope", "global")


def check_name(doc: dict) -> str | None:
    domains = ((doc.get("tls") or {}).get("acme") or {}).get("domains")
    if isinstance(domains, list) and domains and isinstance(domains[0], str):
        return domains[0]
    instance = doc.get("instance") or {}
    for one in ("fqdn", "hostname"):
        if isinstance(instance.get(one), str) and instance[one]:
            return instance[one]
    return None


def global_ipv4(text: str) -> list[str]:
    """The global IPv4 addresses in `ip -j -4 address` output"""
    try:
        links = json.loads(text)
    except ValueError:
        return []
    found = []
    for link in links if isinstance(links, list) else ():
        for one in link.get("addr_info") or ():
            try:
                value = ipaddress.IPv4Address(one.get("local"))
            except (ValueError, TypeError):
                continue
            if value.is_global:
                found.append(str(value))
    return found


def public_addresses(root: str = "/") -> dict[str, list[str]]:
    try:
        done = subprocess.run(IP_ADDRESSES, capture_output=True, text=True,
                              check=False, timeout=10)
        four = global_ipv4(done.stdout) if done.returncode == 0 else []
    except (OSError, subprocess.TimeoutExpired):
        four = []
    six = [one for one in fwstate.global_addresses(Tree(root), stable=True)
           if ipaddress.IPv6Address(one).is_global]
    return {"6": six, "4": four}


def publish(root: str, spec: str, doc: dict, pair: dbpair.PairState,
            out: Callable[[str], None], here=None,
            found: dict[str, list[str]] | None = None) -> bool:
    """This member's check target in etcd, when it changed. Never fails
    the watch: what goes wrong is said"""
    if pair.role not in (dbpair.PRIMARY, dbpair.REPLICA) or \
            etcdstate.cluster(root) is None:
        return True
    token = pairtoken.read(root)
    if token is None:
        return True
    name = check_name(doc)
    if name is None:
        out("check: no name for the observers' check (tls.acme.domains,"
            " instance.fqdn or instance.hostname)")
        return True
    try:
        here = here or pairtoken.here_of(root, spec)
        value = observer.target_value(name, found or public_addresses(root),
                                      token)
        key = observer.target_key(here.mesh_id(), pair.vip,
                                  here.own_address())
        client = here.local()
        client.timeout = CALL_TIMEOUT
        held = [one.value for one in client.prefix(key) if one.key == key]
        if held and held[0] == value.encode():
            return True
        client.put(key, value)
    except (EtcdError, VipError, NodeError, OSError) as e:
        out(f"check: the check target for the observers was not published:"
            f" {e}")
        return True
    out("check: published this member's check target for the observers")
    return True
