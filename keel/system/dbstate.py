# Copyright (c) 2026 KeelLinux maintainers
"""What the database planner looks at, read once from the machine

The same shape as keel.system.state: every read and every command run for
the database phase happens here, so keel.system.database is a pure
function of a DatabaseState and can be tested against fixtures with no
server anywhere.

The server is asked what it is with the questions keel.inspect.dbengines
already puts to it, rather than with a second set of its own. A phase that
decides whether to reconfigure a machine must not disagree with the phase
that reports what the machine is, and the way to be sure of that is to ask
the same questions.
"""

from dataclasses import dataclass, field
import os

from keel.inspect import constants as paths
from keel.inspect.collect import run_command
from keel.inspect.dbengines import (
    ENGINES,
    PRIMARY_HOST_KEYS,
    PRIMARY_PORT_KEYS,
    Engine,
)
from keel.inspect.dbreading import Reading, field_lines
from keel.inspect.tree import File, Tree
from keel.inspect.units import UnitState, read_units
from keel.spec.constants import DEFAULT_PORTS
from keel.spec.validate_patroni import PATRONI, manager
from keel.spec.errors import SpecError
from keel.spec.origins import canonical
from keel.spec.secretstore import resolve_secret
from keel.system import dbpair, dbpgseed, dbpostgres, dbready, dbsecret, \
    dbseed, dbtls
from keel.system.actions import READ_ONLY_RECORD
from keel.system.dbmariadb import (
    DROPIN,
    NONLOCAL_BIND_LIVE,
    PING,
    ROLE_DROPIN,
    SCHEMAS_QUESTION,
    service,
    socket_units,
    unquotable,
)
from keel.system.dbpair import PairState

MACHINE_ID = "etc/machine-id"
NO_SECRET = (
    "database.server.replication.secret is not declared, and a replication"
    " account without a credential authenticates nothing"
)
GENERATED = (
    "a replication credential cannot be generated on the machine: both ends"
    " of a pair must hold the same value, so declare it as a file the"
    " operator puts on each node"
)
SPEC_DEFAULT = "etc/keel/instance.yaml"


@dataclass(frozen=True)
class Credential:
    """The replication password, or why it could not be had"""

    value: str = ""
    problem: str = ""

    @property
    def known(self) -> bool:
        return not self.problem


@dataclass(frozen=True)
class DatabaseState:
    """One machine's database, as the planner needs to see it"""

    engine: str
    live: bool
    binary: str = ""
    reading: Reading = field(default_factory=Reading)
    schemas: File = field(default_factory=lambda: File(""))
    machine_id: File = field(default_factory=lambda: File(MACHINE_ID))
    dropin: File = field(default_factory=lambda: File(""))
    # PostgreSQL's whole authorization surface (0054), written beside the
    # drop-in and pointed at by its hba_file line; empty for other engines
    hba: File = field(default_factory=lambda: File(""))
    # PostgreSQL's pair drop-in and the user name map it points at
    # (0054): the synchronous commit policy, and the map of the hba
    # lines' cert method; empty for other engines
    pair_dropin: File = field(default_factory=lambda: File(""))
    ident: File = field(default_factory=lambda: File(""))
    credential: Credential = field(default_factory=Credential)
    # SHOW REPLICA STATUS as the server printed it, for the one thing the
    # reading does not keep: whether the SQL thread still runs.
    status: File = field(default_factory=lambda: File(""))
    # Why the declared primary cannot be copied from, asked only when a
    # copy would be made (needs_copy); empty when it can, or was not asked.
    reach: str = ""
    # The accounts a replica took READ_ONLY ADMIN from, recorded by
    # keel.system.dbreadonly; present means some are owed it back.
    revoked: File = field(default_factory=lambda: File(""))
    # The primary's accounts this server holds too, which keep this
    # server's authentication when it is seeded (keel.system.dbaccounts).
    shared: tuple[str, ...] = ()
    # Why the server did not answer within the bound, started or waited
    # for (keel.system.dbready); empty when it answered or was not asked.
    down: str = ""
    # What systemctl is-enabled says of the server's unit, read once it
    # answers; empty when it was not read.
    enabled: str = ""
    # The pair this node is in (appliance.vip), or None (keel.system.dbpair)
    pair: PairState | None = None
    # The role's drop-in, the sysctl's live value, and whether the
    # database leaf is in place (keel.system.dbtls), on a paired node
    role_dropin: File = field(default_factory=lambda: File(""))
    nonlocal_bind: File = field(default_factory=lambda: File(""))
    tls_ready: bool = False
    # the mesh root's name, for the authorization's REQUIRE ... ISSUER
    tls_issuer: str = ""
    # mariadb.socket and mariadb-extra.socket (keel#110): when one of them
    # is enabled or active, bind-address has no effect and the server
    # answers on [::]:3306.  apply masks them.
    socket_units: tuple[UnitState, ...] = ()

    @property
    def installed(self) -> bool:
        return bool(self.binary)


def endpoint(server: dict) -> tuple[str, int]:
    """The declared primary of a replica, as a host and a port"""
    primary = (server.get("replication") or {}).get("primary") or {}
    host = str(primary.get("host") or "")
    name = str(server.get("engine") or "mariadb")
    return host, int(primary.get("port")
                     or DEFAULT_PORTS.get(name, DEFAULT_PORTS["mariadb"]))


def sql_stopped(status: File) -> str | None:
    """The reason the SQL thread stopped, or None while it runs

    None too when the status does not say: only an explicit `No` counts,
    because a replica is never rebuilt on a guess.
    """
    values = field_lines(status)
    if values.get("Slave_SQL_Running", "").lower() != "no":
        return None
    return values.get("Last_SQL_Error") or "no error was recorded"


# keel#417: the I/O thread's error for a position the primary's binary
# log does not hold (ER_MASTER_FATAL_ERROR_READING_BINLOG): a restart of
# the I/O thread asks for the same position and fails the same way
POSITION_LOST = "1236"


def position_lost(status: File) -> str | None:
    """The I/O thread's error when it stopped because the primary's
    binary log does not hold this replica's position, else None. Only an
    explicit `No` with error 1236 counts"""
    values = field_lines(status)
    if values.get("Slave_IO_Running", "").lower() != "no":
        return None
    if values.get("Last_IO_Errno", "").strip() != POSITION_LOST:
        return None
    return values.get("Last_IO_Error") or f"error {POSITION_LOST}"


def replicates_from(status: File, host: str, port: int) -> bool:
    """Whether the status names this endpoint as the primary"""
    values = field_lines(status)
    was_host = next((values[k] for k in PRIMARY_HOST_KEYS if k in values), "")
    was_port = next((values[k] for k in PRIMARY_PORT_KEYS if k in values), "")
    return canonical(was_host) == canonical(host) and was_port == str(port)


def needs_copy(server: dict, status: File) -> bool:
    """Whether apply would seed this node from its primary

    A declared replica that replicates from nowhere, from another
    endpoint, or with its SQL thread stopped. A healthy replica of the
    declared primary is never dialled, let alone copied again.
    """
    if str(server.get("role") or "") != "replica":
        return False
    host, port = endpoint(server)
    if not host:
        return False
    if not replicates_from(status, host, port):
        return True
    return sql_stopped(status) is not None or \
        position_lost(status) is not None


def needs_pg_copy(server: dict, reading: Reading) -> bool:
    """Whether apply would seed this node from its primary (PostgreSQL)

    The twin of needs_copy: a declared replica that streams from nowhere
    or from another endpoint. There is no stopped thread to catch the
    way MariaDB's SQL thread stops: a walreceiver that fails retries
    forever, and a standby that diverged is the pair flow's concern
    (keel.system.dbfollow), not a reason to reseed.
    """
    if str(server.get("role") or "") != "replica":
        return False
    host, port = endpoint(server)
    if not host:
        return False
    primary = reading.primary.value
    if not isinstance(primary, dict):
        return True
    was_host = str(primary.get("host") or "")
    was_port = int(primary.get("port") or 0)
    return not (canonical(was_host) == canonical(host) and was_port == port)


def declared_server(doc: dict) -> dict:
    """The database.server mapping of a description, or an empty one"""
    return ((doc.get("database") or {}).get("server")) or {}


def observe_database(
    root: str, doc: dict, start: bool = False, spec: str | None = None,
) -> DatabaseState | None:
    """Read everything the database plan for `doc` depends on

    None when the description declares no server: there is nothing to
    converge and nothing is asked of the machine, so a description without
    the section costs no command at all.

    On the live system a MariaDB server is made to answer first
    (keel.system.dbready): `start` is whether this run may start it, which
    a dry run may not. One that does not answer within the bound is asked
    nothing else, and `down` says why.

    `spec` is the spec's path, which a paired node needs to speak on the
    members' channel (the credential asked of the other member).
    """
    server = declared_server(doc)
    if not server or manager(server) == PATRONI:
        # Patroni elects and configures this server (0101): keel's own
        # converge, follow and watch of PostgreSQL stay off it
        # (keel.system.dbpatroni)
        return None
    tree = Tree(root)
    name = str(server.get("engine") or "")
    engine = _engine(name)
    live = tree.root == paths.ROOT_DEFAULT
    pair = dbpair.observe_pair(root, doc) \
        if name in ("mariadb", "postgresql") else None
    if engine is None:
        return DatabaseState(engine=name, live=live, pair=pair)

    binary = engine.installed(tree.glob)
    enabled = ""
    dropin, hba, pair_dropin, ident = _database_files(name, tree)
    probe = _probe(name, root)
    if live and binary is not None and probe is not None:
        down = _ready(name, root, probe, start)
        if down:
            return DatabaseState(
                engine=name,
                live=live,
                binary=tree.path(binary),
                machine_id=tree.read(MACHINE_ID),
                dropin=dropin,
                hba=hba,
                pair_dropin=pair_dropin,
                ident=ident,
                down=down,
                pair=pair,
            )
        enabled = dbready.enabled(
            dbpostgres.boot_unit() if name == "postgresql" else probe[0])
    observed_sockets = _observe_sockets(name, tree, live) if binary else ()
    answers = {} if binary is None else {
        key: run_command(tree, argv)
        for key, argv in engine.questions.items()
    }
    sockets = File("") if binary is None else run_command(
        tree, paths.LISTENING_COMMAND
    )
    status = answers.get("status", File(""))
    reading = Reading() if binary is None else engine.read(answers, sockets)
    secret = credential(server, root, pair, live and start,
                        spec or tree.path(SPEC_DEFAULT))
    found = _reach(
        tree, server, status, reading, secret,
        live and bool(binary) and name in ("mariadb", "postgresql"), pair,
    )
    return DatabaseState(
        engine=name,
        live=live,
        binary="" if binary is None else tree.path(binary),
        reading=reading,
        schemas=File("") if binary is None else run_command(
            tree, _schemas_question(name)
        ),
        machine_id=tree.read(MACHINE_ID),
        dropin=dropin,
        hba=hba,
        pair_dropin=pair_dropin,
        ident=ident,
        revoked=tree.read(READ_ONLY_RECORD),
        credential=secret,
        status=status,
        reach=found.problem,
        shared=found.shared,
        enabled=enabled,
        pair=pair,
        role_dropin=tree.read(ROLE_DROPIN),
        nonlocal_bind=tree.read(NONLOCAL_BIND_LIVE),
        tls_ready=dbtls.present(root, name)
        if pair is not None else False,
        tls_issuer=dbtls.issuer_name(root, name) if pair is not None else "",
        socket_units=observed_sockets,
    )


def _database_files(name: str, tree: Tree) -> tuple[File, File, File, File]:
    """The engine's drop-in, and PostgreSQL's pair files, off the tree

    PostgreSQL's paths carry the installed version, so they are resolved
    from the cluster directories (keel.system.dbpostgres); they are
    carried relative to the root, the way plans carry paths, because the
    planner writes these files and has no root of its own: the drop-in,
    the hba file of its hba_file line, the pair drop-in, and the user
    name map that one points at. A root with no cluster installed reads
    as empty files with the reason, never an exception into the observer.
    """
    if name != "postgresql":
        empty = File("")
        return tree.read(DROPIN), empty, empty, empty
    try:
        _, conf, dropdir, _ = dbpostgres.cluster_paths(tree.root)
    except FileNotFoundError as e:
        return (File("", problem=str(e)), File("", problem=str(e)),
                File("", problem=str(e)), File("", problem=str(e)))
    dropin = dbpostgres.rel(
        os.path.join(dropdir, dbpostgres.DROPIN_NAME), tree.root)
    pair_dropin = dbpostgres.rel(
        os.path.join(dropdir, dbpostgres.PAIR_DROPIN_NAME), tree.root)
    hba = dbpostgres.rel(
        os.path.join(conf, dbpostgres.HBA_NAME), tree.root)
    ident = dbpostgres.rel(
        os.path.join(conf, dbpostgres.IDENT_NAME), tree.root)
    return (_read_as(tree, dropin),
            _read_as(tree, hba),
            _read_as(tree, pair_dropin), _read_as(tree, ident))


def _read_as(tree: Tree, relative: str) -> File:
    """The file read, with its path as plans carry it, not as it was read"""
    found = tree.read(relative)
    return File(relative, found.text, found.problem)


def _probe(name: str, root: str = "/") -> tuple[str, tuple[str, ...]] | None:
    """The readiness probe of an engine keel configures, or None

    Only an engine the planner converges is made to answer before it is
    asked anything (keel.system.dbready); another engine's server is
    left alone, the way a Redis is today. PostgreSQL's unit is the
    cluster's own (keel.system.dbpostgres.service): the umbrella is
    active while the cluster is down.
    """
    if name == "mariadb":
        return service(), PING
    if name == "postgresql":
        return dbpostgres.service(root), dbpostgres.PING
    return None


def _ready(name: str, root: str, probe: tuple, start: bool) -> str:
    """keel.system.dbready.ready; a PostgreSQL start under the lock of
    the replication

    A start that takes no lock started the old server again while the
    watch's follow reseeded the node (keel#153). The seed and the follow
    hold this lock, so a start waits for them. The lock is reentrant in
    one thread: the follow observes, and may start, while it holds it.
    """
    if not (start and name == "postgresql"):
        return dbready.ready(probe[0], probe[1], start, dbready.READY_TIMEOUT)
    from keel.system import dbreadonly
    try:
        with dbreadonly.replication_locked(root):
            return dbready.ready(probe[0], probe[1], start,
                                 dbready.READY_TIMEOUT)
    except TimeoutError as e:
        return str(e)


def _schemas_question(name: str) -> tuple[str, ...]:
    """The question whose answer lists the databases the server holds"""
    if name == "postgresql":
        return dbpostgres.schemas_question()
    return SCHEMAS_QUESTION


def _reach(
    tree: Tree, server: dict, status: File, reading: Reading,
    secret: Credential, asks: bool,
    pair: PairState | None = None,
) -> dbseed.Reach:
    """Ask the declared primary whether it can be copied from, if it would be

    Only on the live system with a server installed, with a credential,
    and only when a copy would follow: dialling another machine at every
    boot of a healthy replica would be a question nobody needs answered.
    On a paired node the role is the VIP's and the primary the holder's
    address (keel.system.dbpair); a paired node that would rejoin rather
    than seed (keel.system.dbfollow) is not asked here.
    """
    if str(server.get("engine") or "") == "postgresql":
        if not (asks and secret.known and needs_pg_copy(server, reading)):
            return dbseed.Reach()
        host, port = endpoint(server)
        return dbpgseed.reach(tree.root, host, port, secret.value)
    if pair is not None:
        role = dbpair.role_of(pair, str(server.get("role") or ""))
        host = dbpair.primary_host(pair, server)
        if not (asks and secret.known and role == "replica" and host
                and not pair.claimed and needs_copy(
                    {**server, "role": role,
                     "replication": {"primary": {"host": host}}}, status)):
            return dbseed.Reach()
        return dbseed.reach(tree.root, host, endpoint(server)[1],
                            secret.value, tls=dbtls.options_lines(tree.root)
                            if dbtls.present(tree.root) else "")
    if not (asks and secret.known and needs_copy(server, status)):
        return dbseed.Reach()
    host, port = endpoint(server)
    return dbseed.reach(tree.root, host, port, secret.value)


def _shared(server: dict, root: str, pair: PairState, ask: bool,
            spec: str) -> Credential:
    """The pair's credential (keel.system.dbsecret), or why not yet"""
    found = dbsecret.read(root)
    if found is not None:
        return Credential(value=found)
    if not ask:
        return Credential(problem=(
            "the pair's replication credential is not held here yet; a run"
            " that may change the machine makes or asks for it"))
    from keel.mesh.node import Node
    from keel.mesh.vipnode import Here, VipError
    from datetime import datetime, timezone
    import sys
    role = dbpair.role_of(pair, str(server.get("role") or ""))
    here = Here(Node(root, spec), lambda: datetime.now(timezone.utc),
                lambda line: print(line, file=sys.stderr))
    try:
        return Credential(value=dbsecret.shared(
            here, pair.vip, role == "primary", pair.peer_address))
    except (VipError, OSError) as e:
        return Credential(problem=str(e))


def _engine(name: str) -> Engine | None:
    for engine in ENGINES:
        if engine.name == name:
            return engine
    return None


def credential(server: dict, root: str = "", pair: PairState | None = None,
               ask: bool = False, spec: str = "") -> Credential:
    """Read the replication password, or say why there is none

    The one secret the database phase resolves. `apply --system-only`
    resolves none of the others on purpose, so that a password the first
    boot hooks already set is never regenerated behind them; this one is
    read here, and only here, because a grant and a CHANGE MASTER cannot
    be written without it.

    On a paired node with no `replication.secret` declared, the pair's
    (keel.system.dbsecret): held, made here on the primary, or asked of
    the other member over the members' channel when `ask` (a live run
    that may change the machine).
    """
    reference = (server.get("replication") or {}).get("secret")
    if pair is not None and not isinstance(reference, dict):
        return _shared(server, root, pair, ask, spec)
    if not isinstance(reference, dict):
        return Credential(problem=NO_SECRET)
    if reference.get("generate"):
        return Credential(problem=GENERATED)
    try:
        value = resolve_secret(reference)
    except (SpecError, OSError, KeyError) as e:
        return Credential(problem=str(e))
    problem = unquotable(value)
    if problem:
        return Credential(problem=f"{reference.get('file')}: {problem}")
    return Credential(value=value)


def _observe_sockets(
    name: str, tree: Tree, live: bool,
) -> tuple[UnitState, ...]:
    """The socket units that override bind-address (keel#110)

    Read with keel.inspect.units.read_units, the same question the
    appliance plan asks of an overlay's units.  Only MariaDB: PostgreSQL
    does not use socket activation for its TCP port.
    """
    if name != "mariadb":
        return ()
    units = read_units(tree, socket_units(), live)
    return tuple(units.values())
