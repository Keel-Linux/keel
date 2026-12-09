# Copyright (c) 2026 KeelLinux maintainers
"""Patroni's configuration, rendered from the spec; pure (decision 0101)

keel declares, Patroni elects (0101, point 2). This module turns the
`database.server.replication.patroni` mapping of the spec into the YAML
file of `patroni@<scope>.service` (Debian's unit reads
/etc/patroni/<scope>.yml). The values that are not in the spec come from
0101 and from its real tests:

- **the commit rule, two centres** (point 3, amended 2026-12-07):
  `synchronous_mode: true`, `synchronous_node_count` 2, not strict.
  While both other copies are up, each commit waits for both, so every
  acknowledged write is on all 3 copies. When copies are out, Patroni
  waits for the ones that are left, and with none left the leader
  commits alone. So the loss of a whole centre moves with no wait: the
  survivor holds the leader key with the etcd majority (the tie-breaker
  agrees) and commits with what is left, and keel alerts. An old primary
  without the leader key demotes, so two primaries cannot write. The
  named limit: a second failure of the survivor before the other copies
  return loses the writes it acknowledged alone;
- **the commit rule, three centres** (point 4): `synchronous_mode:
  quorum`, strict, `synchronous_node_count` 1: `ANY 1 (the other two)`.
  A centre loss leaves 2 copies, so no copy needs to commit alone;
- **the order of the candidates**: the tag `failover_priority` is 2 on
  the copies of the primary centre and 1 on the others, so a copy in the
  primary centre takes the role when the positions are equal;
- **the lease**: a TTL of 20 s, a loop of 2 s, and 9 s for a retry of
  etcd, the values of the real test of 0101;
- **the WAL segment**: `initdb --wal-segsize=1`. A replica that follows a
  new primary asks for the stream from the start of its current segment,
  once per timeline, and the first commit after a move waits for it. With
  16 MB segments this took up to 389 s at the netem profile of 0101; with
  1 MB segments it is at most 2 MB (handbook evidence of 2026-12-07);
- **etcd**: Patroni speaks to etcd's JSON gateway only. keel's members
  serve the gateway on a listener of its own (keel.mesh.etcdconf), which
  refuses a client certificate with a common name, so Patroni presents a
  client certificate without one and authenticates as the etcd user
  `keel-patroni-<scope>` with a password; that user's role holds only
  the keys of its cluster, under NAMESPACE. `use_proxies` keeps Patroni
  on the gateway listeners: etcd's member list names the gRPC ports;
- **the local gateway of a copy that is no etcd voter** (keel issue
  410): such a copy has no gateway of its own. Patroni reads etcd's
  version from its first host only when it starts and exits when that
  host does not answer, and after a failure it stays on whichever host
  it moved to, also in the other centre. So when haproxy is installed,
  Patroni on such a copy has one host only, a TCP proxy on
  [::1]:LOCAL_GATEWAY_PORT (keel.system.dbpatroni starts it). The proxy
  sends the TLS stream on unchanged (the members' certificates carry
  ::1) to the nearest gateway that is healthy: the copies of its centre
  first, the others as backups. It checks each gateway's /health with
  Patroni's client certificate each second, so a member that accepts
  connections but does not serve is left too, and it moves the open
  streams back when the nearest gateway is healthy again. A proxy that
  does not run takes the store from Patroni: Patroni demotes as when no
  member answers;
- **pg_hba**: the replication user from each copy and from ::1. The
  line from ::1 is required: without it Patroni cannot read the timeline
  of a replica and does not elect (the real test of 0101);
- **the REST API** (keel issue 391): Patroni guards its unsafe calls
  (PATCH /config, POST /switchover, /failover, /restart, /reload) by
  `restapi.allowlist`: the copies' addresses and ::1, with
  `allowlist_include_members`. A mesh peer that is not a copy gets 403,
  so it cannot turn off the synchronous mode. The GET calls (/patroni,
  /cluster, the health checks) are not guarded, so keel's watch and the
  checks still read them. keel calls the unsafe ones only on its own
  copy, at the copy's own address, where the REST API listens: the
  source of that call is the copy's address. The leader carries the VIP
  as a deprecated address (`preferred_lft 0`, keel.mesh.vipnet.carry),
  which the kernel never takes as a source, so the VIP is not in the
  list;
- **the watchdog**: on a VM Patroni arms /dev/watchdog (softdog) in
  mode `automatic`: a copy whose watchdog cannot be armed still leads,
  and Patroni logs it. `required` is not used until a real test on a VM
  shows the device works. In a container it stays off, because the
  kernel is the host's and a softdog there resets the whole host (0101,
  "Form A").
"""

import ipaddress

import yaml

SCOPE_DIR = "etc/patroni"
NAMESPACE = "/keel-patroni/"
GATEWAY_PORT = 2378
LOCAL_GATEWAY_PORT = 23780
GATEWAY_CONF = "etc/keel/patroni/gateway.cfg"
REST_PORT = 8008
PG_PORT = 5432
PG_VERSION = "17"
BIN_DIR = f"/usr/lib/postgresql/{PG_VERSION}/bin"
CLIENT_DIR = "etc/keel/patroni"
# the mesh's root, written beside Patroni's client certificate
# (keel.system.patronicert): a copy that is no etcd member has no
# /etc/etcd/keel, and postgres reads this one
ETCD_CA = f"/{CLIENT_DIR}/ca.crt"
# run by Patroni as postgres: it only writes the new role to ROLE_DIR;
# keel-patroni-role.path then runs keel database patroni-role as root
CALLBACK = "/usr/lib/keel/patroni-callback"
ROLE_DIR = "run/keel/patroni"
REPLICATION_USER = "replicator"
REWIND_USER = "rewind"
TTL = 20
LOOP_WAIT = 2
RETRY_TIMEOUT = 9
WAL_SEGSIZE_MB = 1
PRIMARY_PRIORITY = 2
OTHER_PRIORITY = 1


def config_path(scope: str) -> str:
    return f"{SCOPE_DIR}/{scope}.yml"


def client_cert(scope: str) -> str:
    return f"/{CLIENT_DIR}/{scope}.crt"


def client_key(scope: str) -> str:
    return f"/{CLIENT_DIR}/{scope}.key"


def etcd_user(scope: str) -> str:
    return f"keel-patroni-{scope}"


def data_dir(scope: str) -> str:
    """Patroni's data directory, never the one of a Debian cluster: with
    scope main, /var/lib/postgresql/17/main is Debian's 17/main, whose
    configuration is in /etc/postgresql, and Patroni failed to start it
    (real test of 2026-12-07)"""
    return f"/var/lib/postgresql/{PG_VERSION}/patroni-{scope}"


def centres(patroni: dict) -> dict[str, list[str]]:
    """The names of the copies of each centre, in the spec's order"""
    found: dict[str, list[str]] = {}
    for one in patroni["copies"]:
        found.setdefault(str(one["centre"]), []).append(str(one["name"]))
    return found


def sync_count(patroni: dict) -> int:
    """2 with two centres (wait for the other centre), else 1 (0101)"""
    return 2 if len(centres(patroni)) == 2 else 1


def sync_mode(patroni: dict) -> dict:
    """Two centres: wait for every copy that is up, never stop writes
    (0101, point 3 as amended). Three centres: a strict quorum"""
    if len(centres(patroni)) == 2:
        return {"synchronous_mode": True, "synchronous_mode_strict": False}
    return {"synchronous_mode": "quorum", "synchronous_mode_strict": True}


def priority(patroni: dict, name: str) -> int:
    own = next(one for one in patroni["copies"] if str(one["name"]) == name)
    return (PRIMARY_PRIORITY
            if str(own["centre"]) == str(patroni["primary_centre"])
            else OTHER_PRIORITY)


def own_copy(patroni: dict) -> dict:
    return next(one for one in patroni["copies"]
                if str(one["name"]) == str(patroni["name"]))


def other_centre_names(patroni: dict) -> list[str]:
    """The copies outside the primary centre: the ones each commit
    waits for in two-centre mode"""
    return [str(one["name"]) for one in patroni["copies"]
            if str(one["centre"]) != str(patroni["primary_centre"])]


def nearest_gateways(patroni: dict) -> list[str]:
    """etcd.hosts, this copy's own gateway first, then the gateways of
    the other copies of its centre, then the rest in the spec's order.
    Patroni reads etcd's version from the first host only when it
    starts and exits when that host does not answer: with a2's gateway
    first, b1 did not start alone after the loss of centre A although b1
    and c held etcd's majority (real test of 2026-12-07)"""
    hosts = [str(one) for one in patroni["etcd"]["hosts"]]
    own = own_copy(patroni)
    centre = [str(one["address"]) for one in patroni["copies"]
              if str(one["centre"]) == str(own["centre"])]

    def rank(address: str) -> int:
        if address == str(own["address"]):
            return 0
        return 1 if address in centre else 2
    return sorted(hosts, key=rank)


def voter(patroni: dict) -> bool:
    """Whether this copy serves an etcd gateway: its address is one of
    etcd.hosts"""
    own = ipaddress.ip_address(str(own_copy(patroni)["address"]))
    return any(_same(one, own) for one in patroni["etcd"]["hosts"])


def _same(text, address) -> bool:
    try:
        return ipaddress.ip_address(str(text)) == address
    except ValueError:
        return False


def gateway_text(patroni: dict) -> str:
    """haproxy's file for the local gateway of a copy that is no voter
    (keel issue 410). The first of nearest_gateways serves; the others
    are backups, used one at a time in that order, so all of Patroni's
    streams go to one member (etcd's auth tokens are of one member).
    The values are those of the real test of 2026-12-08: a check each
    second with a time limit of 2 s, and two failed checks take a
    gateway out (6 s after a stop or a freeze of etcd, measured); and a
    1 h idle time, since with 60 s Patroni's watch broke each minute"""
    scope = str(patroni["scope"])
    lines = [
        "# Written by keel (decision 0101, keel issue 410)",
        "global",
        "    user haproxy",
        "    group haproxy",
        "crt-store patroni",
        f"    crt-base /{CLIENT_DIR}",
        f"    key-base /{CLIENT_DIR}",
        f"    load crt {scope}.crt key {scope}.key",
        "defaults",
        "    mode tcp",
        "    timeout connect 1s",
        "    timeout client 1h",
        "    timeout server 1h",
        "    timeout check 2s",
        "    retries 1",
        "    option redispatch",
        "listen etcd-gateway",
        f"    bind [::1]:{LOCAL_GATEWAY_PORT}",
        "    option httpchk GET /health",
        '    http-check expect rstring \\"health\\":\\"true\\"',
        ("    default-server inter 1s fastinter 1s downinter 1s fall 2"
         f" rise 2 check-ssl verify required ca-file {ETCD_CA}"
         f" crt @patroni/{scope}.crt on-marked-down shutdown-sessions"
         " on-marked-up shutdown-backup-sessions"),
    ]
    for index, one in enumerate(nearest_gateways(patroni)):
        backup = " backup" if index else ""
        lines.append(f"    server g{index} {_host(one, GATEWAY_PORT)}"
                     f" check{backup}")
    return "\n".join(lines) + "\n"


def allowlist(patroni: dict) -> list[str]:
    """Who may call the unsafe calls of Patroni's REST API: the copies
    and the loopback, each a /128"""
    found = [f"{ipaddress.ip_address(str(one['address']))}/128"
             for one in patroni["copies"]]
    return list(dict.fromkeys([*found, "::1/128"]))


def rest_refused(restapi: dict, address: str, members: list[str]) -> bool:
    """Whether Patroni 4.0.7 refuses an unsafe call from `address` with
    the rendered `restapi` section; `members` are the addresses of the
    members' REST APIs in etcd. The rule of RestApiServer.check_access
    (patroni/api.py): with an allowlist or allowlist_include_members,
    the source must be in one of the two"""
    networks = [ipaddress.ip_network(str(one), strict=False)
                for one in restapi.get("allowlist") or []]
    if restapi.get("allowlist_include_members"):
        networks += [ipaddress.ip_network(str(one), strict=False)
                     for one in members]
    if not networks:
        return False
    source = ipaddress.ip_address(str(address))
    return not any(source in net for net in networks)


def _host(address: str, port: int) -> str:
    return f"[{address}]:{port}"


def pg_hba(patroni: dict) -> list[str]:
    lines = ["local all postgres peer",
             "local replication postgres peer",
             f"host replication {REPLICATION_USER} ::1/128 scram-sha-256"]
    for one in patroni["copies"]:
        address = str(one["address"])
        lines.append(f"host replication {REPLICATION_USER} {address}/128"
                     " scram-sha-256")
        lines.append(f"host postgres {REWIND_USER} {address}/128"
                     " scram-sha-256")
    for origin in patroni.get("clients") or []:
        network = ipaddress.ip_network(str(origin), strict=False)
        lines.append(f"host all all {network} scram-sha-256")
    return lines


def etcd_hosts(patroni: dict, local_gateway: bool) -> list[str]:
    """Patroni's etcd3.hosts: the local gateway alone, or the gateways"""
    if local_gateway:
        return [_host("::1", LOCAL_GATEWAY_PORT)]
    return [_host(one, GATEWAY_PORT) for one in nearest_gateways(patroni)]


def render(patroni: dict, replication_password: str, etcd_password: str,
           container: bool, listen: list[str],
           local_gateway: bool = False) -> str:
    """The text of /etc/patroni/<scope>.yml for this node's copy"""
    scope, name = str(patroni["scope"]), str(patroni["name"])
    address = str(own_copy(patroni)["address"])
    # the VIP too, bound before it is carried (net.ipv6.ip_nonlocal_bind,
    # keel.system.dbpatroni): without it the leader refused every
    # connection to the VIP in the real test
    vip = [str(patroni["vip"])] if patroni.get("vip") else []
    addresses = list(dict.fromkeys([*(str(one) for one in listen), "::1",
                                    *vip]))
    doc = {
        "scope": scope,
        "namespace": NAMESPACE,
        "name": name,
        "restapi": {
            "listen": _host(address, REST_PORT),
            "connect_address": _host(address, REST_PORT),
            "allowlist": allowlist(patroni),
            "allowlist_include_members": True,
        },
        "etcd3": {
            "hosts": etcd_hosts(patroni, local_gateway),
            "protocol": "https",
            # the hosts are the gateway listeners, or the local gateway
            # that is a proxy of them: without this Patroni
            # asks etcd for its members and then uses their client URLs,
            # which speak gRPC only (BadStatusLine in the real test)
            "use_proxies": True,
            "cacert": ETCD_CA,
            "cert": client_cert(scope),
            "key": client_key(scope),
            "username": etcd_user(scope),
            "password": etcd_password,
        },
        "bootstrap": {
            "dcs": {
                "ttl": TTL,
                "loop_wait": LOOP_WAIT,
                "retry_timeout": RETRY_TIMEOUT,
                **sync_mode(patroni),
                "synchronous_node_count": sync_count(patroni),
                "check_timeline": True,
                "postgresql": {
                    "use_pg_rewind": True,
                    "use_slots": True,
                    "parameters": {
                        "wal_log_hints": "on",
                        "wal_keep_size": "1GB",
                        "wal_receiver_timeout": "15s",
                        "wal_sender_timeout": "15s",
                        "max_wal_senders": 10,
                        "max_replication_slots": 10,
                    },
                },
            },
            # each value a string: Patroni refuses `wal-segsize: 1`
            "initdb": ["data-checksums", {"encoding": "UTF8"},
                       {"wal-segsize": str(WAL_SEGSIZE_MB)}],
        },
        "postgresql": {
            "listen": f"{','.join(addresses)}:{PG_PORT}",
            "connect_address": _host(address, PG_PORT),
            "data_dir": data_dir(scope),
            "bin_dir": BIN_DIR,
            "use_unix_socket": True,
            "use_unix_socket_repl": False,
            "pgpass": f"/var/lib/postgresql/.pgpass_{scope}",
            "authentication": {
                "superuser": {"username": "postgres"},
                "replication": {"username": REPLICATION_USER,
                                "password": replication_password},
                "rewind": {"username": REWIND_USER,
                           "password": replication_password},
            },
            "pg_hba": pg_hba(patroni),
            "callbacks": {"on_role_change": CALLBACK},
        },
        "tags": {"failover_priority": priority(patroni, name)},
        "watchdog": ({"mode": "off"} if container else
                     {"mode": "automatic", "device": "/dev/watchdog",
                      "safety_margin": 5}),
    }
    return ("# Written by keel from the spec (handbook decision 0101);"
            " keel apply rewrites it.\n"
            + yaml.safe_dump(doc, default_flow_style=False, sort_keys=False))
