# Copyright (c) 2026 KeelLinux maintainers
"""The spec's object_store section (decision 0103)

Garage on the mesh, for the files of an application in the cloud modes:

- `zone`: the zone of this node, one zone per site;
- `capacity`: the space this node gives to the store, in G or T;
- `rpc_secret`: a `file:` reference to the RPC secret that every store
  node holds the same (64 hexadecimal characters). A generated value is
  refused, because it differs on each node;
- `peers`: the other store nodes, each its mesh address, its zone and
  its capacity: the same list on each node, less the node itself.

Garage keeps 3 copies, one in each zone, so the store needs at least 2
peers, and each zone is a different one. The section is refused in the
simple mode, which keeps the data directory, and without
`overlays.garage: enabled`. keel cannot see the site of a peer, so the
commissioning checks that each zone is in a different site.
"""

import ipaddress
import re
from typing import Any

from keel.spec.fields import list_error, mapping_error
from keel.spec.validate_secret import validate_secret

KEY = "object_store"
OVERLAY = "garage"
KEYS = ("zone", "capacity", "rpc_secret", "peers")
PEER_KEYS = ("address", "zone", "capacity")
CLOUD_MODES = ("cloud_simple", "cloud_advanced")
MIN_PEERS = 2
ZONE_RE = re.compile(r"^[a-z0-9-]{1,32}$")
CAPACITY_RE = re.compile(r"^[1-9][0-9]{0,8}[GT]$")
SECRET_RE = re.compile(r"^[0-9A-Fa-f]{64}$")
ZONE_ERROR = "must be 1 to 32 of a-z, 0-9 and -"
CAPACITY_ERROR = "must be a size in G or T, as 200G or 2T"
SECRET_ERROR = ("must hold 64 hexadecimal characters, as openssl rand -hex"
                " 32 writes them")


def own_address(doc: dict) -> str | None:
    """The mesh address of this node without its prefix, compressed; None
    when the spec gives none that is an IPv6 address"""
    network = doc.get("network")
    overlay = network.get("overlay") if isinstance(network, dict) else None
    wg = overlay.get("wireguard") if isinstance(overlay, dict) else None
    if not isinstance(wg, dict):
        return None
    try:
        return ipaddress.IPv6Interface(str(wg.get("address"))).ip.compressed
    except ValueError:
        return None


def secret_value_error(value: str) -> str | None:
    """Why the text of the RPC secret is not one Garage takes, or None"""
    return None if SECRET_RE.match(value.strip()) else SECRET_ERROR


def validate_object_store(doc: dict,
                          check_secret_files: bool = True) -> list[str]:
    section = doc.get(KEY)
    garage = (doc.get("overlays") or {}) if isinstance(
        doc.get("overlays"), dict) else {}
    if section is None:
        if garage.get(OVERLAY) == "enabled":
            return [f"overlays.{OVERLAY}: enabled needs an {KEY} section:"
                    " Garage has no configuration without it (decision"
                    " 0103)"]
        return []
    error = mapping_error(KEY, section)
    if error:
        return [error]
    mode = (doc.get("installation") or {}).get("mode") if isinstance(
        doc.get("installation"), dict) else None
    if mode not in CLOUD_MODES:
        return [f"{KEY}: only in installation.mode cloud_simple or"
                " cloud_advanced; standalone keeps the data directory"
                " (decision 0103)"]
    if garage.get(OVERLAY) != "enabled":
        return [f"{KEY}: needs overlays.{OVERLAY}: enabled"]
    own = own_address(doc)
    if own is None:
        return [f"{KEY}: needs network.overlay.wireguard.address: Garage"
                " binds to the mesh address of the node"]
    errors = [f"{KEY}.{key}: unknown key" for key in section
              if key not in KEYS]
    errors += [f"{KEY}.{key}: required" for key in KEYS
               if key not in section]
    errors += _zone_capacity(KEY, section)
    if "rpc_secret" in section:
        errors += _secret(section["rpc_secret"], check_secret_files)
    if "peers" in section:
        errors += _peers(section["peers"], own, str(section.get("zone")),
                         _vips(doc))
    return errors


def _zone_capacity(key: str, found: dict) -> list[str]:
    errors = []
    if "zone" in found and not ZONE_RE.match(str(found["zone"])):
        errors.append(f"{key}.zone: {ZONE_ERROR}")
    if "capacity" in found and not CAPACITY_RE.match(str(found["capacity"])):
        errors.append(f"{key}.capacity: {CAPACITY_ERROR}")
    return errors


def _secret(value: Any, check_secret_files: bool) -> list[str]:
    key = f"{KEY}.rpc_secret"
    if isinstance(value, str) and value.startswith("file:"):
        return [f"{key}: must be a mapping: write"
                f" {{file: {value[len('file:'):].strip()}}}"]
    if isinstance(value, dict) and set(value) == {"generate"}:
        return [f"{key}: only a file: every store node must hold the same"
                " secret, and a generated one differs on each"]
    errors = validate_secret(key, value, check_secret_files)
    if errors or not check_secret_files:
        return errors
    from keel.spec.secretstore import read_secret_file
    problem = secret_value_error(read_secret_file(str(value["file"])))
    return [f"{key}: {problem}"] if problem else []


def _vips(doc: dict) -> ipaddress.IPv6Network | None:
    from keel.mesh.vip import vip_range
    wg = doc["network"]["overlay"]["wireguard"]
    return vip_range(ipaddress.IPv6Interface(str(wg["address"])).network)


def _peers(peers: Any, own: str, zone: str,
           vips: ipaddress.IPv6Network | None) -> list[str]:
    key = f"{KEY}.peers"
    error = list_error(key, peers)
    if error:
        return [error]
    errors = []
    if len(peers) < MIN_PEERS:
        errors.append(f"{key}: at least {MIN_PEERS} peers: Garage keeps 3"
                      " copies, one in each of 3 zones (decision 0103)")
    addresses: set[str] = set()
    zones: set[str] = set()
    for index, peer in enumerate(peers):
        at = f"{key}[{index}]"
        if not isinstance(peer, dict):
            errors.append(f"{at}: must be a mapping of address, zone and"
                          " capacity")
            continue
        errors += [f"{at}.{name}: unknown key" for name in peer
                   if name not in PEER_KEYS]
        errors += [f"{at}.{name}: required" for name in PEER_KEYS
                   if name not in peer]
        if "address" in peer:
            errors += _peer_address(at, peer["address"], own, vips,
                                    addresses)
        errors += _zone_capacity(at, peer)
        if "zone" in peer and ZONE_RE.match(str(peer["zone"])):
            errors += _peer_zone(at, str(peer["zone"]), zone, zones)
    return errors


def _peer_address(at: str, value: Any, own: str,
                  vips: ipaddress.IPv6Network | None,
                  seen: set[str]) -> list[str]:
    try:
        found = ipaddress.IPv6Address(str(value))
    except ValueError:
        found = None
    if found is None or not found.is_private or found.is_link_local:
        return [f"{at}.address: must be an IPv6 address of the mesh"]
    text = found.compressed
    if text == own:
        return [f"{at}.address: {text} is the address of this node"]
    if vips is not None and found in vips:
        return [f"{at}.address: {text} is in the VIP range: Garage binds"
                " to the address of a node, never to a VIP"]
    if text in seen:
        return [f"{at}.address: {text} is there twice"]
    seen.add(text)
    return []


def _peer_zone(at: str, value: str, own: str, seen: set[str]) -> list[str]:
    if value == own:
        return [f"{at}.zone: {value} is the zone of this node: two copies"
                " in one zone are lost together (decision 0103)"]
    if value in seen:
        return [f"{at}.zone: {value} is there twice: each store node is a"
                " zone of its own (decision 0103)"]
    seen.add(value)
    return []
