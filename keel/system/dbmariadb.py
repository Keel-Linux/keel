# Copyright (c) 2026 KeelLinux maintainers
"""What configuring a MariaDB server in a declared role comes to

One table for one engine, the way keel.inspect.dbengines holds one table
per engine for reading. Everything here is a pure function of the
description and of what the server answered: the file to write, the
statements to send, and the questions whose answers the planner needs.
Nothing here writes a file, runs a command or decides whether an action
is allowed; keel.system.database decides and keel.system.effects acts.

Three things about MariaDB that shape the rest:

- `server_id`, `bind-address` and `log_bin` are not settable while the
  server runs, so they go in a configuration file and the server is
  restarted once, and only when that file changed;
- a primary holds authorizations, which in MariaDB are the `Host` part of
  an account with `REPLICATION SLAVE`, and an IPv6 prefix has exactly one
  spelling there, the host pattern (keel.spec.origins);
- `skip_name_resolve` decides whether a grant whose host is a name can
  ever match, so it is only turned on when no declared origin is a name.
"""

import hashlib
import ipaddress
import os
from dataclasses import dataclass

from keel.spec.origins import host_pattern

DROPIN = "etc/mysql/mariadb.conf.d/99-keel-database.cnf"
# The role's file, beside it: `read_only = ON` on a replica, so a restart
# comes up read only before keel database follow runs; rewritten on each
# role change without a restart (SET GLOBAL did the live change).
ROLE_DROPIN = "etc/mysql/mariadb.conf.d/99-keel-role.cnf"
SYSCTL = "etc/sysctl.d/90-keel-database.conf"
NONLOCAL_BIND = "net.ipv6.ip_nonlocal_bind"
NONLOCAL_BIND_LIVE = "proc/sys/net/ipv6/ip_nonlocal_bind"
# keel's own statements go through the server's `mysql` account, by the
# unix socket as the system's mysql user (0049): on a replica root has
# lost READ_ONLY ADMIN, and this account alone keeps it. runuser keeps
# the environment, so the clients' own MYSQL_HOME names another options
# file in the tests, where a server per node has a socket of its own.
AS_MYSQL = ("runuser", "-u", "mysql", "--")
CLIENT = AS_MYSQL + ("mariadb", "--batch")
QUIET_CLIENT = AS_MYSQL + ("mariadb", "--batch", "--skip-column-names")
# Whether the server answers at all, asked before anything else
# (keel.system.dbready): as root, by the socket, which needs no privilege.
PING = ("mariadb", "--batch", "--skip-column-names", "--execute", "SELECT 1")
SERVICE_DEFAULT = "mariadb"
# the unit's name: mariadb, or what KEEL_MARIADB_SERVICE says (the tests
# run a server per node in one container, each its own unit)
SERVICE_ENV = "KEEL_MARIADB_SERVICE"
# Socket units that override bind-address (keel#110): when active, the
# socket listens on [::]:3306 and hands the fd to the service via
# LISTEN_FDS, so bind-address has no effect and database.server.listen
# stays in drift.  The image fix (keel-mariadb#29) masks them; apply
# converges older machines to the same state.
SOCKET_SUFFIXES = (".socket", "-extra.socket")
# The account both ends of a pair name. It is a constant and not a field
# of the description on purpose: the primary grants to it and the replica
# connects as it, so a field each operator could set differently on their
# own machine is a way to end up with two machines that cannot talk, and
# decision 0013 keeps every screen to the machine it runs on.
REPLICATION_USER = "repl"
# What mariadb-dump --single-transaction --gtid --master-data=2 --routines
# --events --triggers needs, measured against MariaDB 11.8 on Debian 13:
# no RELOAD and no LOCK TABLES, because the server hands the dump a
# consistent binary log position without FLUSH TABLES WITH READ LOCK.
SEED_GRANTS = ("SELECT", "SHOW VIEW", "TRIGGER", "EVENT")
GRANTED = ", ".join(("REPLICATION SLAVE",) + SEED_GRANTS)
# Relative, so the binary log lands in the data directory the package
# owns, rather than in a directory this code would have to create.
BINLOG = "mariadb-bin"
SCHEMAS_QUESTION = (
    "mariadb", "--batch", "--skip-column-names", "--execute",
    "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA",
)
# The schemas the server owns. Anything else is somebody's data, and
# becoming a replica replaces it with a copy of the primary.
SYSTEM_SCHEMAS = (
    "information_schema", "performance_schema", "mysql", "sys",
)
SERVER_ID_MODULUS = 2**31 - 1
# A replica takes no writes but its primary's (tracker#26). The
# replication thread and accounts holding READ_ONLY ADMIN, root among
# them, write through it; an application's account holds privileges on
# its own schema only and is refused with error 1290.
READ_ONLY_LINE = "read_only = ON\n"
# Listen entries that are not addresses and name no one machine.
WILDCARDS = ("*", "localhost")
HEADER = (
    "# Written by keel spec apply from database.server of the instance\n"
    "# description. Edited by hand, it is overwritten on the next run.\n"
    "[mysqld]\n"
)
# A pair (appliance.vip): the same file on both nodes whatever the role
# (0031, 0049). The binary log on both, since either may be promoted and
# the other must rejoin it; GTIDs kept as they came (log_slave_updates),
# which the rejoin's comparison reads; gtid_strict_mode (0049);
# semi-synchronous replication, both sides enabled on both nodes
# (AFTER_SYNC, 10 s; MariaDB waits for one replica's acknowledgement by
# design and has no wait_for_slave_count, which is MySQL's: measured, 11.8
# refuses to start with it), so a promotion flips nothing here. A node
# with no replica connected does not wait (wait_no_slave OFF): with it
# ON, the replica's own SQL thread, a master with no slave since both
# sides are on, waited the 10 s on the first transaction it applied
# (measured: "Waiting for semi-sync ACK from slave" for 9.9 s). A
# connected replica that does not answer still costs the 10 s;
# a replica that hears nothing from its primary for 10 s (heartbeats
# every 5) reconnects, instead of MariaDB's 60. The binary log and InnoDB
# are made durable together at each commit (sync_binlog 1 with
# innodb_flush_log_at_trx_commit 1, the crash-safe pair MariaDB
# documents): with sync_binlog 0 a primary that crashed kept in InnoDB
# commits whose binary log tail was lost, and its rejoin stopped on a
# duplicate key (keel#387).
DURABLE_LINES = (
    "sync_binlog = 1\n"
    "innodb_flush_log_at_trx_commit = 1\n"
)
DURABLE_NOW = (
    "SET GLOBAL sync_binlog = 1;\n"
    "SET GLOBAL innodb_flush_log_at_trx_commit = 1;\n"
)
# The binary log of a replica that replicates is synced by the kernel,
# not at each transaction it applies: with sync_binlog 1 there, the
# serial apply of log_slave_updates costs one fsync per transaction, and
# in the real test (keel#387, BR2 at a load of 9 on 4 CPUs) the replica
# applied about 1.8 uploads/s against 3/s written, its lag reached 401 s
# and the promotion after a zone power-off waited 97 s for the drain.
# What a replica applied is on its primary, and its position is in
# InnoDB (gtid_slave_pos, innodb_flush_log_at_trx_commit 1 on both), so
# a crash of the replica loses nothing it acknowledged: it goes on from
# that position. The holder sets sync_binlog 1 before it takes a write
# (keel.system.dbfollow), and the drop-in keeps 1 for the boot, where
# both nodes are read only.
HOLDER_DURABLE = DURABLE_NOW
# REPLICA_DURABLE, below the semi-synchronous values it carries
PAIR_LINES = (
    "log_bin = {binlog}\n"
    "binlog_format = ROW\n"
    + DURABLE_LINES +
    "log_slave_updates = ON\n"
    "gtid_strict_mode = ON\n"
    "rpl_semi_sync_master_enabled = ON\n"
    "rpl_semi_sync_slave_enabled = ON\n"
    "rpl_semi_sync_master_wait_point = AFTER_SYNC\n"
    "rpl_semi_sync_master_timeout = {timeout}\n"
    "rpl_semi_sync_master_wait_no_slave = OFF\n"
    "slave_net_timeout = 10\n"
)
# longer than the VIP's release (keel.mesh.vip.RELEASE_AFTER, 15 s) and
# the fence that follows it, with room: a write that waits for the ACK
# on a cut primary must not return OK before the fence ends it
# (keel#186); a lost replica still falls back to asynchronous commits
SEMI_SYNC_TIMEOUT_MS = 30000
# the doubt of a holder (keel#377): every commit waits for an ACK, also
# with no replica connected and for as long as the server allows, so
# that no commit is acknowledged alone while the fence kills the
# clients; a killed commit's client gets no OK. The values of PAIR_LINES
# come back before the node takes writes or replicates again: with
# wait_no_slave ON a replica's own SQL thread waits on its commits
SEMI_SYNC_HOLD = (
    "SET GLOBAL rpl_semi_sync_master_wait_no_slave = ON;\n"
    "SET GLOBAL rpl_semi_sync_master_timeout = 4294967295;\n"
)
SEMI_SYNC_BACK = (
    "SET GLOBAL rpl_semi_sync_master_wait_no_slave = OFF;\n"
    f"SET GLOBAL rpl_semi_sync_master_timeout = {SEMI_SYNC_TIMEOUT_MS};\n"
)
# keel#413, the watch's fallback: the values of the drop-in, then
# semi-synchronous replication turned off and on again. A commit that
# already waits keeps the timeout it began with (the longest), and the
# binary log's group commit orders every later commit behind it: in CI a
# write after the new values alone waited 60 s. Turning the master side
# off switches the waiting commits off and wakes them; turned on again it
# waits for nobody until a replica is caught up
SEMI_SYNC_FALLBACK = SEMI_SYNC_BACK + (
    "SET GLOBAL rpl_semi_sync_master_enabled = OFF;\n"
    "SET GLOBAL rpl_semi_sync_master_enabled = ON;\n"
)
# keel#413: a holder whose replica is connected and caught up runs with
# SEMI_SYNC_HOLD, and keel database watch falls back to SEMI_SYNC_BACK
# (keel.system.dbsemisync). A replica always has SEMI_SYNC_BACK: with
# wait_no_slave ON its own apply would wait on its commits
REPLICA_DURABLE = (
    "SET GLOBAL sync_binlog = 0;\n"
    "SET GLOBAL innodb_flush_log_at_trx_commit = 1;\n"
) + SEMI_SYNC_BACK
ROLE_HEADER = (
    "# Written by keel database follow (decision 0049). Both nodes of a\n"
    "# pair boot read only: an old primary that crashed must not take a\n"
    "# write before it learns the newer epoch. keel database follow turns\n"
    "# read_only off on the node that holds the VIP, at every boot.\n"
    "[mysqld]\n"
)
# the account and grant statements of a node are its own, never its
# replica's: on a pair both nodes write a binary log, and a grant logged
# under the replica's server id stops it at the primary's next event
# under gtid_strict_mode (ER 1950)
NO_BINLOG = "SET SESSION sql_log_bin = 0;\n"
# MariaDB's own escapes inside a single quoted literal.
ESCAPES = {
    "\\": "\\\\", "'": "\\'", "\n": "\\n", "\r": "\\r", "\x1a": "\\Z",
}
CONTROL = "a credential holding a control character or a NUL byte"


@dataclass(frozen=True)
class Statements:
    """SQL to send, and what it does, for one action of a plan"""

    text: str
    summary: str


def server_id(
    machine_id: str, listen: list | None = None, overlay: list | tuple = (),
) -> int | None:
    """A server id of this machine's own, or None when it has nothing to
    derive one from

    Every node of a pair needs a different one and no description may
    choose it: two appliances deployed from one description would collide,
    and two nodes with the same server id stop replicating. So it is
    derived from what is this machine's own, and from two things and not
    one, because the first turned out not to be enough.

    `/etc/machine-id` is what systemd gives a machine at its first boot,
    and it is the right source. Measured on the bench: the published
    `core` layer ships a populated one, so every appliance assembled from
    it, and both live appliances on the build host, hold the same value
    and would take the same server id. That is a defect of the layer
    (docs/traps.md), and a feature that breaks silently when it is
    present is a feature that breaks. The addresses the server answers on
    are mixed in for that reason: a pair on one /64 differs there by
    construction, whatever the layer shipped.

    So two machines collide only when they hold the same machine-id and
    answer on the same addresses, which is to say when they are the same
    machine.

    Except that `listen` is `::` on every node that answers everywhere,
    and then it tells nobody apart. So on a node with a WireGuard overlay
    the seed is the machine-id, the overlay address(es) (`overlay`, one
    per family, unique to each node and stable, decision 0020) and the
    listen entries that name this machine: wildcards and loopback are
    left out. A node without an overlay keeps the seed, and the server
    id, it had: changing it restarts the server under a new identity.
    """
    text = (machine_id or "").strip()
    parts = [str(one).strip() for one in (listen or [])]
    if overlay:
        parts = [one for one in parts if not _anywhere_or_here(one)]
        parts += [str(one).strip() for one in overlay]
    if not text and not any(parts):
        return None
    seed = "\n".join([text] + sorted(parts))
    digest = hashlib.sha256(seed.encode()).digest()
    return int.from_bytes(digest[:8], "big") % SERVER_ID_MODULUS + 1


def _anywhere_or_here(entry: str) -> bool:
    """A listen entry every node shares: a wildcard or this machine only"""
    if entry.lower() in WILDCARDS:
        return True
    try:
        address = ipaddress.ip_address(entry)
    except ValueError:
        return False
    return address.is_unspecified or address.is_loopback


def overlay_addresses(doc: dict) -> list[str]:
    """This node's WireGuard overlay addresses, without their prefix

    network.overlay.wireguard.address and ipv4_address. The prefix length
    is left out: it is the network's, and changing it must not give the
    server a new identity. A value that is not an address counts as none;
    keel spec validate refuses it before apply gets here.
    """
    overlay = ((doc.get("network") or {}).get("overlay") or {})
    wireguard = overlay.get("wireguard") or {}
    found = []
    for key in ("address", "ipv4_address"):
        value = wireguard.get(key)
        if not value:
            continue
        try:
            found.append(str(ipaddress.ip_interface(str(value)).ip))
        except ValueError:
            continue
    return found


def dropin_text(
    identity: int, listen: list | None, role: str, resolve_names: bool,
) -> str:
    """The configuration file the declared role needs, as it is written"""
    lines = [HEADER, f"server_id = {identity}\n"]
    if listen:
        lines.append("bind-address = " + ",".join(str(one) for one in listen))
        lines.append("\n")
    if not resolve_names:
        lines.append("skip_name_resolve = ON\n")
    if role == "primary":
        lines.append(f"log_bin = {BINLOG}\nbinlog_format = ROW\n")
    if role == "replica":
        lines.append(READ_ONLY_LINE)
    return "".join(lines)


def service() -> str:
    """The server's unit"""
    return os.environ.get(SERVICE_ENV) or SERVICE_DEFAULT


def socket_units() -> tuple[str, ...]:
    """The socket units that override bind-address (keel#110)

    Derived from `service()` so the tests, which run one server per node
    under a unit of its own, get their own socket names and never mask the
    container's real ones.
    """
    base = service().removesuffix(".service")
    return tuple(f"{base}{suffix}" for suffix in SOCKET_SUFFIXES)


def pair_dropin_text(
    identity: int, bind: list[str], resolve_names: bool, tls: str,
) -> str:
    """The one file both nodes of a pair carry (keel.system.dbpair)"""
    lines = [HEADER, f"server_id = {identity}\n",
             "bind-address = " + ",".join(bind) + "\n"]
    if not resolve_names:
        lines.append("skip_name_resolve = ON\n")
    lines.append(PAIR_LINES.format(binlog=BINLOG,
                                   timeout=SEMI_SYNC_TIMEOUT_MS))
    lines.append(tls)
    return "".join(lines)


def without_durability(text: str) -> str:
    """A pair's drop-in without the lines of keel#387: what an older
    keel wrote"""
    durable = set(DURABLE_LINES.splitlines(keepends=True))
    return "".join(line for line in text.splitlines(keepends=True)
                   if line not in durable)


def role_dropin_text() -> str:
    """The role's drop-in of a paired node: read only at boot, on both"""
    return ROLE_HEADER + READ_ONLY_LINE


def sysctl_text() -> str:
    return ("# Written by keel spec apply for a database pair (decision"
            " 0049):\n# both nodes bind the pair's VIP, and the primary"
            " answers on it the\n# moment it carries the address, with no"
            " restart.\n"
            f"{NONLOCAL_BIND} = 1\n")


def writable(text: str) -> str:
    """The configuration file without its read_only line, for a promotion"""
    return "".join(
        line for line in text.splitlines(keepends=True)
        if line != READ_ONLY_LINE
    )


def set_read_only(on: bool) -> Statements:
    """Turn read_only on or off now, without waiting for a restart

    SET GLOBAL waits for the running write transactions to finish, and
    it needs no restart: the file carries the same value into the next.
    """
    value = "ON" if on else "OFF"
    return Statements(
        f"SET GLOBAL read_only = {value};\n",
        f"set read_only {value}: "
        + ("a replica takes no writes of its own" if on
           else "this role takes the application's writes"),
    )


def user_schemas(lines: list[str]) -> list[str]:
    """The schemas that are somebody's data and not the server's own"""
    return [
        name for name in (one.strip() for one in lines)
        if name and name.lower() not in SYSTEM_SCHEMAS
    ]


def as_host(origin: str) -> str | None:
    """The origin as a grant holds it, or None when it has no spelling"""
    return host_pattern(str(origin))


def grants(hosts: list[str], password: str, x509: bool = False,
           subject: str | None = None,
           issuer: str | None = None) -> Statements | None:
    """Authorize replication from each origin, and the copy that seeds it

    `REPLICATION SLAVE` streams the binary log. The rest (`SEED_GRANTS`)
    is what mariadb-dump needs to copy the data the primary held before a
    replica existed (keel.system.dbseed), and SELECT on *.* is also what
    reads the primary's accounts so the replica can hold them. Nothing is
    written with them, but they let `repl` read every table, the password
    hashes of mysql.global_priv included, root's among them: docs/apply.md
    says why this is the grant and not one per schema. Idempotent: a
    re-run of apply alters the account it already
    created rather than failing, and GRANT only adds, so a primary set up
    by an older keel gains them at its next apply.
    """
    text = NO_BINLOG
    # a client certificate the mesh's root signed, over TLS, and only the
    # other member's database certificate: its subject and the root's
    # name, so an etcd member's leaf of the same root opens nothing here
    # (REQUIRE SSL and more: the maintainer, 2026-10-03; keel.system.dbtls)
    require = ""
    if subject and issuer:
        require = (f" REQUIRE SUBJECT {literal(subject)}"
                   f" AND ISSUER {literal(issuer)}")
    elif x509:
        require = " REQUIRE X509"
    for host in hosts:
        quoted = literal(host)
        text += (
            f"CREATE USER IF NOT EXISTS '{REPLICATION_USER}'@{quoted}"
            f" IDENTIFIED BY {literal(password)};\n"
            f"ALTER USER '{REPLICATION_USER}'@{quoted}"
            f" IDENTIFIED BY {literal(password)}{require};\n"
            f"GRANT {GRANTED} ON *.* TO"
            f" '{REPLICATION_USER}'@{quoted};\n"
        )
    if not text:
        return None
    if text == NO_BINLOG:
        return None
    return Statements(
        text + "FLUSH PRIVILEGES;\n",
        "authorize replication from " + ", ".join(hosts)
        + (f" with the certificate {subject} of the mesh's root"
           if subject and issuer else
           " with a certificate of the mesh's root" if x509 else "")
        + ", outside the binary log",
    )


def revoke(hosts: list[str]) -> Statements | None:
    """Drop the replication accounts the description no longer declares

    Convergence, not tidiness: `inspect` reads the authorizations off the
    server, so an account left behind is a field that never stops
    drifting. Dropping a replication grant loses no data.
    """
    if not hosts:
        return None
    text = NO_BINLOG + "".join(
        f"DROP USER IF EXISTS '{REPLICATION_USER}'@{literal(host)};\n"
        for host in hosts
    )
    return Statements(
        text + "FLUSH PRIVILEGES;\n",
        "withdraw the authorization of " + ", ".join(hosts)
        + ", outside the binary log",
    )


def replicate_from(
    host: str, port: int, password: str, position: str = "",
    tls: str = "",
) -> Statements:
    """Make this node a replica of that endpoint, with GTID

    `position` is the GTID position of the copy this node was just seeded
    with (keel.system.dbseed), so replication resumes exactly after the
    last transaction the copy holds. Empty means from the start of the
    primary's binary log, which is only right when the primary has never
    logged anything yet. `tls` is the connection's TLS, as
    keel.system.dbtls.master_options writes it, on a pair.
    """
    return Statements(
        "STOP SLAVE;\n"
        "RESET SLAVE ALL;\n"
        f"SET GLOBAL gtid_slave_pos = {literal(position)};\n"
        f"CHANGE MASTER TO MASTER_HOST={literal(host)}, MASTER_PORT={port},"
        f" MASTER_USER='{REPLICATION_USER}',"
        f" MASTER_PASSWORD={literal(password)},"
        f" MASTER_USE_GTID=slave_pos, MASTER_CONNECT_RETRY=2{tls};\n"
        "START SLAVE;\n",
        f"replicate from [{host}]:{port} as '{REPLICATION_USER}'"
        + (" over TLS, the primary's certificate verified" if tls else ""),
    )


def keep_history(state: str) -> Statements:
    """Give a seeded replica the binary log state of its copy

    `state` is keel.system.dbgtid.carried. `RESET MASTER` first: the
    state can be set only on an empty binary log, and what the node
    logged before the copy replaced its data is not history of the copy
    (keel#202).
    """
    return Statements(
        "RESET MASTER;\n"
        + (f"SET GLOBAL gtid_binlog_state = {literal(state)};\n"
           if state else ""),
        "start the binary log at the history of the copy",
    )


def stop_replicating() -> Statements:
    """Stop replicating and forget where from, which is half of promoting

    `RESET SLAVE ALL` and not `STOP SLAVE` alone: a node that still holds
    the coordinates of its old primary would start following it again at
    the next restart, which is the split brain promotion exists to avoid.
    """
    return Statements(
        "STOP SLAVE;\nRESET SLAVE ALL;\n",
        "stop replicating and forget the primary",
    )


def promote() -> Statements:
    """Stop replicating, forget the primary, then take writes

    In that order: read_only goes off only once nothing arrives from the
    old primary any more.
    """
    stop = stop_replicating()
    return Statements(
        stop.text + set_read_only(False).text,
        stop.summary + ", then turn read_only off",
    )


def destroy(schemas: list[str]) -> Statements:
    """Drop every schema that is not the server's own

    The one step of this feature that loses data. It is only ever built
    into a plan behind an explicit confirmation (keel.system.database).
    """
    text = "".join(
        f"DROP DATABASE IF EXISTS {name(one)};\n" for one in schemas
    )
    return Statements(
        text,
        "destroy the local database: drop " + ", ".join(schemas),
    )


def literal(value: str) -> str:
    """A single quoted SQL literal, escaped the way MariaDB reads one

    A credential comes from a file whose content nobody here chose, so it
    is escaped rather than trusted or pattern matched. A NUL byte or a
    control character other than the three MariaDB spells is refused by
    the caller before it gets here (`unquotable`).
    """
    escaped = "".join(ESCAPES.get(char, char) for char in str(value))
    return f"'{escaped}'"


def unquotable(value: str) -> str:
    """Why a value cannot go into a statement at all, or an empty string"""
    for char in str(value):
        if char in ESCAPES:
            continue
        if ord(char) < 0x20 or ord(char) == 0x7F:
            return CONTROL
    return ""


def name(identifier: str) -> str:
    """A back quoted identifier, as the server spelled it back to us"""
    return "`" + str(identifier).replace("`", "``") + "`"
