# Copyright (c) 2026 KeelLinux maintainers
"""Validation of database.server.replication.manager and .patroni (0101)

`manager` selects who elects the primary of a PostgreSQL database:
`keel` (the default: keel's own pair, 0054, 0057) or `patroni` (decision
0101, point 2: Patroni elects, keel declares). The key is per database,
so a node can move to Patroni while other pairs stay on keel's code.

The `patroni` mapping declares the cluster. The rules come from 0101:

- three data copies, each with a name, a literal address and a centre;
- two or three centres. With two centres the primary centre holds two
  copies and the other centre one (point 3); with three centres each
  centre holds one copy (point 4);
- `name` is this node's copy;
- `clients` are the prefixes the applications connect from, with a
  password (pg_hba);
- `etcd.hosts` are the etcd members whose gateway Patroni asks, as
  literal addresses, and `etcd.secret` the file of the password of
  Patroni's etcd user;
- a Patroni database is never in a keel pair as well (`appliance.vip`),
  because two elections for one server can make two primaries;
- **one etcd voter per centre** (0101, point 3; keel issue 391): a copy
  is an etcd voter only when `etcd.hosts` names its address, and at most
  one copy of each centre is named. With two voters in the primary
  centre, the loss of that centre leaves no majority. The other copy of
  that centre is an etcd client only: it joins no etcd cluster
  (keel.mesh.observer.client_only), its spec says `overlays.etcd:
  disabled`, and Patroni on it asks the gateways of the other voters.
  `etcd.hosts` names at least MIN_GATEWAYS members, so each copy still
  reaches a gateway when one voter is down. The rule reads the spec
  only, so each copy finds the same voters.
"""

import ipaddress
import re
from typing import Any

from keel.spec.fields import list_error, literal_address_error, mapping_error
from keel.spec.validate_secret import validate_secret

MANAGERS = ("keel", "patroni")
PATRONI = "patroni"
KEY = "database.server.replication"
PATRONI_KEYS = ("scope", "name", "primary_centre", "copies", "etcd", "vip",
                "clients")
COPY_KEYS = ("name", "address", "centre")
ETCD_KEYS = ("hosts", "secret")
COPIES = 3
MIN_GATEWAYS = 2
ETCD_OVERLAY = "etcd"
# Patroni's member names and scopes go into etcd keys and into
# application_name: lower case letters, digits and hyphens
NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,30}$")


def manager(server: Any) -> str:
    """The declared manager of a server mapping; `keel` when absent"""
    if not isinstance(server, dict):
        return "keel"
    replication = server.get("replication")
    if not isinstance(replication, dict):
        return "keel"
    return str(replication.get("manager") or "keel")


def declared_patroni(doc: Any) -> dict | None:
    """The patroni mapping of a description whose server Patroni
    manages, or None"""
    if not isinstance(doc, dict):
        return None
    database = doc.get("database")
    server = database.get("server") if isinstance(database, dict) else None
    if manager(server) != PATRONI:
        return None
    patroni = server["replication"].get(PATRONI)
    return patroni if isinstance(patroni, dict) else None


def _address(value: Any) -> str:
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return str(value)


def etcd_voter(patroni: dict) -> bool:
    """Whether this node's copy is the etcd voter of its centre:
    `etcd.hosts` names its address"""
    hosts = {_address(one) for one in
             (patroni.get("etcd") or {}).get("hosts") or []}
    own = next((one for one in patroni.get("copies") or []
                if isinstance(one, dict)
                and str(one.get("name")) == str(patroni.get("name"))), None)
    return own is not None and _address(own.get("address")) in hosts


def client_only(doc: Any) -> bool:
    """A Patroni copy that is not the etcd voter of its centre: an etcd
    client, never a member (keel issue 391)"""
    patroni = declared_patroni(doc)
    return patroni is not None and not etcd_voter(patroni)


def validate_voter(doc: dict) -> list[str]:
    """The copy's overlays.etcd against the voter rule: enabled on the
    voter of a centre, disabled on the other copy; nothing when the spec
    declares no Patroni database or no etcd overlay"""
    patroni = declared_patroni(doc)
    overlays = doc.get("overlays") if isinstance(doc, dict) else None
    if patroni is None or not isinstance(overlays, dict) or \
            ETCD_OVERLAY not in overlays:
        return []
    state = overlays[ETCD_OVERLAY]
    if etcd_voter(patroni):
        if state != "enabled":
            return [f"overlays.{ETCD_OVERLAY}: {KEY}.{PATRONI}.etcd.hosts"
                    " names this copy, the etcd voter of its centre:"
                    f" overlays.{ETCD_OVERLAY} must be enabled"]
        return []
    if state == "enabled":
        return [f"overlays.{ETCD_OVERLAY}: this copy is not in {KEY}."
                f"{PATRONI}.etcd.hosts, so it is no etcd voter (one voter"
                f" per centre, decision 0101): overlays.{ETCD_OVERLAY} must"
                " be disabled"]
    return []


def validate_manager(replication: dict, engine: str, paired: bool,
                     check_secret_files: bool) -> list[str]:
    """Every error of `manager` and `patroni`; empty when valid"""
    chosen = replication.get("manager", "keel")
    if chosen not in MANAGERS:
        return [f"{KEY}.manager: must be one of {MANAGERS}"]
    patroni = replication.get(PATRONI)
    if chosen != PATRONI:
        return ([f"{KEY}.{PATRONI}: only with manager {PATRONI}"]
                if patroni is not None else [])
    errors = []
    if engine != "postgresql":
        errors.append(f"{KEY}.manager: {PATRONI} manages postgresql only")
    if paired:
        errors.append(f"{KEY}.manager: {PATRONI} cannot run with"
                      " appliance.vip: two elections for one server")
    if replication.get("secret") is None:
        errors.append(f"{KEY}.secret: required with manager {PATRONI}:"
                      " the password of the replication user")
    if not isinstance(patroni, dict):
        return errors + [f"{KEY}.{PATRONI}: required, a mapping, with"
                         f" manager {PATRONI}"]
    return errors + validate_patroni(patroni, check_secret_files)


def validate_patroni(patroni: dict, check_secret_files: bool) -> list[str]:
    key = f"{KEY}.{PATRONI}"
    errors = [f"{key}.{name}: unknown key" for name in patroni
              if name not in PATRONI_KEYS]
    for name in ("scope", "name"):
        if not NAME_RE.match(str(patroni.get(name) or "")):
            errors.append(f"{key}.{name}: required, lower case letters,"
                          " digits and hyphens, a letter first")
    copies = patroni.get("copies")
    copy_errors = _copies(key, copies)
    errors.extend(copy_errors)
    if not copy_errors:
        errors.extend(_layout(key, patroni, copies))
        errors.extend(_voters(key, patroni, copies))
    if patroni.get("vip") is not None:
        error = literal_address_error(f"{key}.vip", patroni["vip"])
        if error:
            errors.append(error)
        elif any(str(one["address"]) == str(patroni["vip"])
                 for one in copies or [] if isinstance(one, dict)):
            errors.append(f"{key}.vip: is the address of a copy")
    errors.extend(_clients(f"{key}.clients", patroni.get("clients")))
    errors.extend(_etcd(f"{key}.etcd", patroni.get("etcd"),
                        check_secret_files))
    return errors


def _copies(key: str, copies: Any) -> list[str]:
    key = f"{key}.copies"
    error = list_error(key, copies)
    if error or not isinstance(copies, list) or len(copies) != COPIES:
        return [error or f"{key}: must list {COPIES} copies (0101)"]
    errors: list[str] = []
    for index, one in enumerate(copies):
        where = f"{key}[{index}]"
        error = mapping_error(where, one)
        if error or not one:
            errors.append(error or f"{where}: must be a mapping")
            continue
        errors.extend(f"{where}.{name}: unknown key" for name in one
                      if name not in COPY_KEYS)
        for name in ("name", "centre"):
            if not NAME_RE.match(str(one.get(name) or "")):
                errors.append(f"{where}.{name}: required, lower case"
                              " letters, digits and hyphens")
        error = literal_address_error(f"{where}.address", one.get("address"))
        if error:
            errors.append(error)
    if errors:
        return errors
    for name in ("name", "address"):
        values = [str(one[name]) for one in copies]
        if len(set(values)) != len(values):
            errors.append(f"{key}: each copy needs its own {name}")
    return errors


def _layout(key: str, patroni: dict, copies: list) -> list[str]:
    errors = []
    names = [str(one["name"]) for one in copies]
    if patroni.get("name") is not None and str(patroni["name"]) not in names:
        errors.append(f"{key}.name: must be one of the copies {names}")
    count: dict[str, int] = {}
    for one in copies:
        count[str(one["centre"])] = count.get(str(one["centre"]), 0) + 1
    primary = str(patroni.get("primary_centre") or "")
    if primary not in count:
        errors.append(f"{key}.primary_centre: must be the centre of a copy"
                      f" {sorted(count)}")
    elif len(count) == 1:
        errors.append(f"{key}.copies: one centre only; a centre loss would"
                      " lose every copy")
    elif len(count) == 2 and count[primary] != 2:
        errors.append(f"{key}.copies: with two centres the primary centre"
                      " holds two copies and the other one (0101, point 3)")
    return errors


def _voters(key: str, patroni: dict, copies: list) -> list[str]:
    """At most one etcd voter per centre (0101, point 3)"""
    etcd = patroni.get("etcd")
    hosts = etcd.get("hosts") if isinstance(etcd, dict) else None
    if not isinstance(hosts, list):
        return []
    named = {_address(one) for one in hosts}
    voters: dict[str, list[str]] = {}
    for one in copies:
        if _address(one["address"]) in named:
            voters.setdefault(str(one["centre"]), []).append(str(one["name"]))
    return [f"{key}.etcd.hosts: names the copies {names} of centre {centre}:"
            " one etcd voter per centre, or the loss of that centre leaves"
            " no majority (0101, point 3)"
            for centre, names in sorted(voters.items()) if len(names) > 1]


def _clients(key: str, clients: Any) -> list[str]:
    """The prefixes the applications connect from, with a password"""
    error = list_error(key, clients)
    if error:
        return [error]
    errors = []
    for one in clients or []:
        try:
            ipaddress.ip_network(str(one), strict=False)
        except ValueError:
            errors.append(f"{key}: {one!r} is not an address or a prefix")
    return errors


def _etcd(key: str, etcd: Any, check_secret_files: bool) -> list[str]:
    error = mapping_error(key, etcd)
    if error or not etcd:
        return [error or f"{key}: required, a mapping"]
    errors = [f"{key}.{name}: unknown key" for name in etcd
              if name not in ETCD_KEYS]
    hosts = etcd.get("hosts")
    error = list_error(f"{key}.hosts", hosts)
    if error or not hosts:
        errors.append(error or f"{key}.hosts: name at least one member")
    else:
        errors.extend(error for one in hosts if (
            error := literal_address_error(f"{key}.hosts", one)))
        if len({_address(one) for one in hosts}) < MIN_GATEWAYS:
            errors.append(f"{key}.hosts: name at least {MIN_GATEWAYS}"
                          " members, so a copy reaches a gateway when one"
                          " voter is down")
    if etcd.get("secret") is None:
        errors.append(f"{key}.secret: required, the password of Patroni's"
                      " etcd user")
    else:
        errors.extend(validate_secret(f"{key}.secret", etcd["secret"],
                                      check_secret_files))
    return errors
