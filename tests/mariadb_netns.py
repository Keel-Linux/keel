# Copyright (c) 2026 KeelLinux maintainers
"""A MariaDB pair on the mesh, three nodes in three namespaces

Run as root in a network namespace of its own by
tests/test_mariadb_netns.py (tests/wgtools.py says how); never run by
hand on a machine. The nodes, the links of decision 0050's design case
(250 ms ±25 ms with 2 % loss, measured first), etcd, the members'
channel, the VIP's units and the agents are tests/vip_netns.py's: this
module drives them with a MariaDB server per node, each as a systemd
unit of its own in the node's namespace (`mariadb-keel-<node>`), reading
the node's scratch root's `etc/mysql/mariadb.conf.d/` as the real one
reads /etc/mysql/mariadb.conf.d/, so the drop-in keel writes under that
root is the server's. keel runs in each node's agent with
KEEL_LIVE_ROOT naming the node's root (the live system of that node),
MYSQL_HOME naming the options file with that node's socket, and
KEEL_MARIADB_SERVICE naming its unit: the three seams the PR body names.
Each agent also stands for keel-database-follow.path (keel database
follow when the VIP's state changes) and keel-database-watch.timer
(keel database watch every 10 s here, 30 on a machine).

A and B are the pair (A primary, B replica, by their specs); C is the
application, writing to the VIP. This module runs case (a) of
docs/replication.md: A and B applied, B seeded over TLS
(`Master_SSL_Allowed: Yes`, the replication account `REQUIRE X509`), a
row written at the VIP read on B, the replication lag measured from the
write's acknowledgement to the row's appearance on B, and `keel diff`
clean on both. Cases (b) to (e), the fallback, the planned promote, the
failover and rejoin, the diverged old primary and the replica's refusals,
are the follow-up pull request's, with the rest of this harness.

The result is one JSON line, `RESULT {...}`.
"""

import json
import os
import subprocess
import sys
import threading
import time

import netns_budget

ROOT_PREFIX = "keel-vip-"
WEBHOOK_PORT = 8099
# the time between two watch runs in an agent (30 s on a machine)
WATCH_EVERY = 10.0
APP_USER, APP_PASSWORD, APP_DB = "app", "app-pw-1", "shop"


# --- the agent's side: a node's keel, with its seams -------------------

def node_name(root: str) -> str:
    """A, B or C, from the scratch root's name"""
    base = os.path.basename(root.rstrip("/"))
    return base[len(ROOT_PREFIX):].split("-")[0]


def socket_of(root: str) -> str:
    return os.path.join(root, "run/mysqld/mysqld.sock")


def service_of(root: str) -> str:
    return f"mariadb-keel-{node_name(root)}"


def client_home(root: str) -> str:
    """MYSQL_HOME: an options file with this node's socket, which the
    clients read after /etc/mysql/my.cnf and before the command line"""
    home = os.path.join(root, "etc/mysql-client")
    os.makedirs(home, exist_ok=True)
    os.chmod(home, 0o755)
    path = os.path.join(home, "my.cnf")
    with open(path, "w") as fob:
        fob.write(f"[client]\nsocket={socket_of(root)}\n")
    os.chmod(path, 0o644)
    return home


def seams(root: str) -> None:
    os.environ["KEEL_LIVE_ROOT"] = root
    os.environ["MYSQL_HOME"] = client_home(root)
    os.environ["KEEL_MARIADB_SERVICE"] = service_of(root)


VIP_COMMAND = None


def agent_main(root: str, path: str) -> None:
    global VIP_COMMAND
    seams(root)
    import vip_netns
    VIP_COMMAND = vip_netns.command
    vip_netns.command = database_command
    FOLLOWER.start(root, path)
    threading.Thread(target=publish_position, args=(root, path),
                     daemon=True).start()
    vip_netns.agent(root, path)


def publish_position(root: str, path: str) -> None:
    """What keel-database-position.service and its timer do on a machine"""
    from keel.system import dbfollow, dbposition, dbpositionunit
    stop = threading.Event()
    while True:
        here = dbfollow._here(root, path)
        dbposition.serve(here,
                         lambda: dbpositionunit.pair_of(root, path, here),
                         stop, lambda line: print(line, file=sys.stderr,
                                                  flush=True))
        time.sleep(5)


class Follower:
    """What keel-database-follow.path and keel-database-watch.timer do
    on a machine: follow when the VIP's state changes, watch regularly"""

    def __init__(self):
        self.thread = None
        self.stop = threading.Event()
        self.log: list[str] = []
        self.runs = 0

    def start(self, root: str, path: str) -> None:
        self.root, self.path = root, path
        timed_steps()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()
        # the watch in a thread of its own: on a machine
        # keel-database-watch.timer and keel-database-follow.path start
        # two units, and only follow's own lock (replication_locked, per
        # thread and file descriptor) orders the two. On one thread a
        # follow waited for a whole watch run (7 to 16 s seen in CI)
        threading.Thread(target=self.watching, daemon=True).start()
        # keel-database-fallback.service (keel#409), every FALLBACK_POLL_S
        threading.Thread(target=self.falling_back, daemon=True).start()

    def stamp(self) -> float:
        found = 0.0
        directory = os.path.join(self.root, "var/lib/keel/vip")
        try:
            for name in os.listdir(directory):
                found = max(found, os.stat(os.path.join(directory,
                                                        name)).st_mtime)
        except OSError:
            pass
        return found

    def run(self) -> None:
        last = self.stamp()
        # keel-database-follow.path is inotify on a machine: a poll this
        # short stands for it (0.5 s added up to half a second)
        while not self.stop.wait(0.1):
            now = self.stamp()
            if now != last and now:
                last = now
                self.follow("the VIP's state changed", time.time())

    def watching(self) -> None:
        while not self.stop.wait(WATCH_EVERY):
            self.watch()

    def falling_back(self) -> None:
        from keel.system import dbsemisync, dbwatch
        while not self.stop.wait(dbsemisync.FALLBACK_POLL_S):
            said: list[str] = []
            try:
                dbwatch.fallback(self.root, self.path, said.append,
                                 said.append)
            except Exception as e:  # the case says it, the thread goes on
                said.append(f"fallback: {e!r}")
            if any("fall back" in one or "failed" in one for one in said):
                self.log.append(f"{time.time():.3f} fallback: {said}")
                print(self.log[-1], file=sys.stderr, flush=True)

    def follow(self, why: str, seen: float | None = None) -> dict:
        """`seen` is when the VIP's state change was seen: the log says
        how long the follow waited for the lock, how long it ran, and
        how long each of its steps took"""
        from keel.system import dbfollow
        seen = seen or time.time()
        with LOCK:
            began = time.time()
            STEPS.done = []
            found = dbfollow.Followed()
            dbfollow.follow(self.root, self.path, False, found)
            steps = ", ".join(STEPS.done)
            STEPS.done = None
            self.runs += 1
            self.log.append(f"{time.time():.3f} follow ({why}; waited"
                            f" {began - seen:.2f} s, ran"
                            f" {time.time() - began:.2f} s: {steps}):"
                            f" {found.problem or 'ok'}: {found.lines}")
            print(self.log[-1], file=sys.stderr, flush=True)
            return {"problem": found.problem, "lines": found.lines}

    def watch(self) -> None:
        import argparse
        from keel.system import dbwatch
        said: list[str] = []
        # not under LOCK: the watch's own follow takes follow's lock
        began = time.time()
        code = dbwatch.watch(self.root, self.path, said.append, said.append)
        self.log.append(f"{time.time():.3f} watch (ran"
                        f" {time.time() - began:.2f} s): {code}: {said}")
        print(self.log[-1], file=sys.stderr, flush=True)


FOLLOWER = Follower()
LOCK = threading.RLock()
# the steps of a follow that FOLLOWER runs, timed, in its own thread only
STEPS = threading.local()


def timed_steps() -> None:
    """Wrap the steps of keel database follow that exist in this keel so
    that each follow FOLLOWER runs logs how long each took"""
    import functools
    from keel.system import dbfollow, dbreadonly

    def wrap(module, name, label):
        inner = getattr(module, name, None)
        if inner is None:
            return

        @functools.wraps(inner)
        def timed(*args, **kwargs):
            began = time.time()
            try:
                return inner(*args, **kwargs)
            finally:
                done = getattr(STEPS, "done", None)
                if done is not None:
                    done.append(f"{label} {time.time() - began:.2f}")
        setattr(module, name, timed)
    for module, name, label in (
            (dbfollow, "_learn", "learn"),
            (dbfollow, "_early_proof", "early_proof"),
            (dbfollow, "observe_database", "observe"),
            (dbfollow, "_proven", "proven"),
            (dbfollow, "_lags", "lags"),
            (dbreadonly, "promote", "promote"),
            (dbreadonly, "_stop_shown", "stop_shown"),
            (dbreadonly, "_drain", "drain"),
            (dbreadonly, "_promote_in_order", "in_order"),
            (dbfollow, "_replica_back", "replica_back"),
            (dbfollow, "_filesync_flip", "flip"),
            (dbfollow, "_warn_undeclared", "undeclared")):
        wrap(module, name, label)


def sql(statement: str, user: str | None = None,
        host: str | None = None, password: str | None = None,
        database: str | None = None, timeout: float = 60) -> dict:
    """One statement through the client: as root by the socket, or as
    `user` at `host`; what it answered and how long it took"""
    argv = ["mariadb", "--batch", "--skip-column-names",
            f"--connect-timeout={int(timeout)}"]
    if host:
        argv += ["-h", host, "-u", user or "root", "--skip-ssl-verify-server-cert"]
    if password:
        argv.append(f"--password={password}")
    if database:
        argv.append(database)
    argv += ["--execute", statement]
    started = time.monotonic()
    try:
        done = subprocess.run(argv, capture_output=True, text=True,
                              check=False, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"code": -1, "out": "", "err": "timed out",
                "took_s": round(time.monotonic() - started, 3)}
    return {"code": done.returncode, "out": done.stdout.strip(),
            "err": done.stderr.strip()[-300:],
            "took_s": round(time.monotonic() - started, 3)}


def database_command(here, words: list[str]) -> dict | None:
    """The driver's commands to a node's agent, the database ones first,
    the VIP's after (tests/vip_netns.py)"""
    import vip_netns
    from keel import system
    from keel.system.actions import Plan
    from keel.system.database import plan_database
    root, path = here.root, here.node.path
    if words[:1] == ["apply"]:
        confirmed = "destroy" in words
        with LOCK:
            doc = here.node.document()
            state = system.observe(root, doc, start=True, spec=path)
            plan = Plan(tuple(plan_database(doc, state.database, confirmed,
                                            path)))
            outcome = system.execute(plan, system.Effects(root), False,
                                     "apply --system-only")
        return {"lines": outcome.lines, "failed": outcome.failed,
                "changed": outcome.changed}
    if words[:1] == ["follow"]:
        return FOLLOWER.follow("asked")
    if words[:1] == ["watch"]:
        FOLLOWER.watch()
        return {"log": FOLLOWER.log[-1:]}
    if words[:1] == ["sql"]:
        return sql(" ".join(words[1:]))
    if words[:1] == ["sql-short"]:
        # a client that gives up after 5 s: a held commit (keel#413)
        # gets no OK in that time
        return sql(" ".join(words[1:]), timeout=5)
    if words[:1] == ["doubt"]:
        # the mark of keel#195 set or cleared by hand (keel#420): the
        # controller marks it only after DOUBT s with no renewal
        from keel.mesh import vip as vipstate
        from vip_netns import VIP
        return {"changed": vipstate.mark_unconfirmed(
            root, VIP, words[1:] == ["on"])}
    if words[:1] == ["semisync"]:
        from keel.system import dbsemisync
        found = dbsemisync.read()
        # what else the server says: a restart boots read only with the
        # drop-in's values (wait_no_slave OFF), which the hold is not
        extra = sql("SELECT @@read_only, @@rpl_semi_sync_master_timeout,"
                    " @@rpl_semi_sync_master_enabled, (SELECT"
                    " VARIABLE_VALUE FROM information_schema.GLOBAL_STATUS"
                    " WHERE VARIABLE_NAME = 'UPTIME')")
        return {"semi": None if found is None else vars(found),
                "server": extra.get("out"), "log": FOLLOWER.log[-3:]}
    if words[:1] == ["sql-as-root-tcp"]:
        return sql(" ".join(words[1:]), "root", "::1")
    if words[:1] == ["repl-probe"]:
        # a connection to the other member as the replication account
        # with the certificate and key given: the database leaf is
        # taken, an etcd member's leaf of the same root refused
        from keel.system import dbsecret, dbtls
        cert, key, host = words[1], words[2], words[3]
        done = subprocess.run(
            ["mariadb", "--batch", "--skip-column-names",
             "--connect-timeout=30", "-h", host, "-u", "repl",
             f"--password={dbsecret.read(root)}",
             f"--ssl-ca={os.path.join(root, dbtls.CA)}",
             f"--ssl-cert={os.path.join(root, cert)}",
             f"--ssl-key={os.path.join(root, key)}",
             "--ssl-verify-server-cert", "--execute",
             "SELECT CURRENT_USER()"], capture_output=True, text=True,
            check=False, timeout=60)
        return {"code": done.returncode, "out": done.stdout.strip(),
                "err": done.stderr.strip()[-200:]}
    if words[:1] == ["restart"]:
        # the server restarted, and read_only read at once
        started = time.monotonic()
        subprocess.run(["systemctl", "restart", service_of(root)],
                       capture_output=True, check=False, timeout=120)
        first = sql("SELECT @@read_only")
        return {"restart_s": round(time.monotonic() - started, 2),
                "read_only": first.get("out"), "err": first.get("err")}
    if words[:1] == ["rstatus"]:
        # with its column names: --skip-column-names would leave the
        # vertical output's values nameless
        done = subprocess.run(["mariadb", "--batch", "--execute",
                               "SHOW REPLICA STATUS\\G"], capture_output=True,
                              text=True, check=False, timeout=60)
        values = {}
        for line in done.stdout.splitlines():
            key, sep, value = line.partition(":")
            if sep and not key.startswith("*"):
                values[key.strip()] = value.strip()
        return {"code": done.returncode, "status": values,
                "err": done.stderr.strip()[-200:]}
    if words[:1] == ["dbstatus"]:
        from keel.system import dbstatus
        return {"lines": dbstatus.lines(root, path)}
    if words[:1] == ["diff"]:
        import contextlib
        import io
        from keel import cli
        out = io.StringIO()
        with LOCK, contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(out):
            code = cli.main(["diff", "--spec", path, "--root", root])
        return {"code": code, "out": out.getvalue().splitlines()}
    if words[:1] == ["dbpromote"]:
        import contextlib
        import io
        from keel import cli
        out = io.StringIO()
        started = time.monotonic()
        # not under LOCK: on a machine keel-database-follow.path runs
        # follow while the promote goes on (when the claim is written),
        # and follow's own lock orders the two runs (keel#118)
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(out):
            code = cli.main(["database", "promote", "--spec", path, "--root",
                             root] + (["--old-primary-gone"]
                                      if "gone" in words else [])
                            + (["--accept-lost-writes"]
                               if "accept" in words else []))
        return {"code": code, "out": out.getvalue().splitlines(),
                "took_s": round(time.monotonic() - started, 2)}
    if words[:1] == ["followlog"]:
        return {"log": FOLLOWER.log[-20:], "runs": FOLLOWER.runs}
    if words[:1] == ["role-file"]:
        try:
            with open(os.path.join(root, "var/lib/keel/role")) as fob:
                return {"text": fob.read()}
        except OSError as e:
            return {"text": "", "error": str(e)}
    return VIP_COMMAND(here, words)


def follow_when_etcd_answers(ask, upto_s: float = 120) -> dict:
    """A's boot follow, asked again while its etcd is too new to answer.

    A's etcd is seconds old at boot and the link is the poor one: a
    single run can fail with "etcd did not answer" (keel#94). The
    failure is at the observation, before anything was changed, so the
    run is safe to repeat; bounded"""
    deadline = time.monotonic() + upto_s
    tries = 0
    while True:
        tries += 1
        found = ask("A", "follow", 180)
        found["tries"] = tries
        if found["problem"] is None or "did not answer" not in \
                found["problem"] or time.monotonic() >= deadline:
            return found
        time.sleep(3)


# --- the driver's side: the servers, the writer, the scenario ---------

def driver_main() -> None:
    import vip_netns
    vip_netns.spec_of = spec_of
    vip_netns.__file__ = os.path.abspath(__file__)
    vip_netns.main(play=scenario)


def spec_of(root: str, index: int, pairs) -> str:
    """vip_netns.spec_of, with the database section on the pair"""
    import yaml
    import vip_netns
    peers = [{"public_key": pairs[other][1],
              "endpoint": f"[{vip_netns.UPLINK.format(n=other + 1)}::2]:51820",
              "allowed_ips": [f"{vip_netns.OVERLAY.format(n=other + 1)}/128"],
              "persistent_keepalive": 25}
             for other in range(len(vip_netns.NAMES)) if other != index]
    own = vip_netns.OVERLAY.format(n=index + 1)
    doc = {"version": 1,
           "appliance": {"name": "core"},
           "installation": {"mode": "cloud_advanced"},
           "overlays": {"etcd": "enabled"},
           "network": {"overlay": {"wireguard": {
               "address": f"{own}/64",
               "listen_port": 51820,
               "private_key": {"file": "/etc/wireguard/wg0.key"},
               "peers": peers}}}}
    if index < 2:
        doc["appliance"]["vip"] = vip_netns.VIP
        doc["database"] = {"server": {
            "engine": "mariadb", "role": "primary" if index == 0
            else "replica", "listen": [own, "::1"]}}
    path = os.path.join(root, "instance.yaml")
    with open(path, "w") as fob:
        yaml.safe_dump(doc, fob, sort_keys=False)
    return path


def sh(*argv: str, pid: int | None = None, check: bool = True,
       env: dict | None = None) -> str:
    prefix = ["nsenter", "-t", str(pid), "-n"] if pid else []
    done = subprocess.run(prefix + list(argv), capture_output=True,
                          text=True, check=False, env=env)
    if check and done.returncode:
        raise RuntimeError(f"{' '.join(argv)}: {done.stderr.strip()[-500:]}")
    return done.stdout


def server(index: int, pid: int, root: str) -> str:
    """A MariaDB server for the node: its data directory made, its unit
    in the node's namespace started; the unit's name"""
    import vip_netns
    name = vip_netns.NAMES[index]
    unit = f"mariadb-keel-{name}"
    # the mysql user traverses the scratch root
    os.chmod(root, 0o755)
    for relative in ("var/lib/mysql", "run/mysqld", "var/tmp",
                     "etc/mysql/mariadb.conf.d", "var/lib/keel",
                     "var/backups", "etc/keel"):
        os.makedirs(os.path.join(root, relative), exist_ok=True)
    for relative in ("var/lib/mysql", "run/mysqld"):
        sh("chown", "mysql:mysql", os.path.join(root, relative))
    # the manifests of the format under the root: keel diff and keel
    # database promote read the spec as on a machine, where
    # appliance.name names an installed appliance (tests/manifest_helpers)
    import manifest_helpers
    for kind in manifest_helpers.KINDS:
        for entry in sorted(os.listdir(os.path.join(manifest_helpers.FIXTURES,
                                                    kind))):
            name = entry[:-len(".yaml")]
            manifest_helpers.put(root, kind, name,
                                 manifest_helpers.fixture(kind, name))
    # and the units and hooks the manifests name, as the fixture root has
    for name in manifest_helpers.UNITS:
        manifest_helpers.unit(root, name)
    for name in manifest_helpers.HOOKS:
        manifest_helpers.hook(root, name)
    # sshd's file, as every machine has it: the firewall keel writes in
    # every mode (decision 0097) refuses where its ports cannot be read
    os.makedirs(os.path.join(root, "etc/ssh"), exist_ok=True)
    with open(os.path.join(root, "etc/ssh/sshd_config"), "w") as fob:
        fob.write("Port 22\n")
    # the spec where inspect reads the emitted one on a machine
    os.makedirs(os.path.join(root, "etc/keel"), exist_ok=True)
    emitted = os.path.join(root, "etc/keel/instance.yaml")
    if not os.path.exists(emitted):
        os.symlink(os.path.join(root, "instance.yaml"), emitted)
    # the server binary under the node's root, where keel looks for it
    os.makedirs(os.path.join(root, "usr/sbin"), exist_ok=True)
    binary = os.path.join(root, "usr/sbin/mariadbd")
    if not os.path.exists(binary):
        os.symlink("/usr/sbin/mariadbd", binary)
    sh("chmod", "1777", os.path.join(root, "var/tmp"))
    my = os.path.join(root, "etc/mysql/my.cnf")
    with open(my, "w") as fob:
        fob.write(f"""[client]
socket={socket_of(root)}
[mysqld]
user=mysql
datadir={root}/var/lib/mysql
socket={socket_of(root)}
pid-file={root}/run/mysqld/mysqld.pid
port=3306
bind-address=::1
log_error={root}/mariadb.log
tmpdir={root}/var/tmp
!includedir {root}/etc/mysql/mariadb.conf.d/
""")
    os.chmod(my, 0o644)
    sh("mariadb-install-db", f"--datadir={root}/var/lib/mysql",
       "--user=mysql", "--auth-root-authentication-method=socket",
       "--skip-test-db", env={**os.environ,
                              "TMPDIR": os.path.join(root, "var/tmp")})
    with open(f"/run/systemd/system/{unit}.service", "w") as fob:
        fob.write(f"""[Unit]
Description=MariaDB of the test node {name}
[Service]
Type=notify
User=mysql
Group=mysql
ExecStart=/usr/sbin/mariadbd --defaults-file={my}
NetworkNamespacePath=/proc/{pid}/ns/net
KillSignal=SIGTERM
TimeoutStopSec=60
""")
    sh("systemctl", "daemon-reload")
    sh("systemctl", "start", unit)
    UNITS.append(unit)
    return unit


UNITS: list[str] = []
HOOKS: dict = {"alerts": []}


def webhook_server() -> threading.Thread:
    """This namespace, the internet, takes the pair's alerts"""
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import socketserver

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length)
            try:
                HOOKS["alerts"].append({"t": time.time(),
                                        **json.loads(body.decode())})
            except ValueError:
                HOOKS["alerts"].append({"t": time.time(), "raw": body[:200]
                                        .decode(errors="replace")})
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    class Server(socketserver.ThreadingMixIn, HTTPServer):
        address_family = __import__("socket").AF_INET6
        allow_reuse_address = True

    found = Server(("::", WEBHOOK_PORT), Handler)
    thread = threading.Thread(target=found.serve_forever, daemon=True)
    thread.start()
    return thread


def monitor_settings(root: str, name: str, gateway: str) -> None:
    """/etc/keel/monitor.json of the node: a webhook at this namespace"""
    from keel.monitor import channelfile
    path = os.path.join(root, channelfile.PATH.lstrip("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600),
              "w") as fob:
        json.dump({"written_by": channelfile.WRITTEN_BY, "host": name,
                   "address": "", "details": False,
                   "webhook": {"url": f"http://[{gateway}]:{WEBHOOK_PORT}"
                               "/alert"}}, fob)


def count_rows(pid_root: str, agent, name: str) -> int | None:
    found = agent(name, f"sql SELECT COUNT(*) FROM {APP_DB}.t")
    try:
        return int(found["out"])
    except (KeyError, ValueError):
        return None


def status_value(agent, name: str, variable: str) -> str:
    found = agent(name, f"sql SHOW GLOBAL STATUS LIKE '{variable}'")
    return (found.get("out") or "").split("\t")[-1]


def apply_with_cert_ask_retry(name: str, upto_s: float = 300) -> dict:
    """`keel apply` on a paired database node, retrying while the only
    failure is the certificate ask over the members' channel (keel#131):
    that ask is one message, which can die on the lossy link ("did not
    sign the database certificate"), and a failed apply changed nothing
    past the certificate step, so running it again is safe"""
    from vip_netns import agent_send
    deadline = time.monotonic() + upto_s
    tries = 0
    while True:
        tries += 1
        said = agent_send(name, "apply", 900)
        if not said.get("failed") or time.monotonic() >= deadline or not \
                any("did not sign the database certificate" in line
                    for line in said.get("lines") or []):
            said["tries"] = tries
            return said
        time.sleep(3)


def replica_status(agent, name: str) -> dict:
    return agent(name, "rstatus").get("status") or {}


def scenario(report: dict, pids: list[int], pairs, roots: list[str],
             samples: list[dict]) -> None:
    """The scenario, its traceback kept in the report when it fails"""
    try:
        play(report, pids, pairs, roots, samples)
    except Exception:  # noqa: BLE001 - the report says where it ended
        import traceback
        report["trace"] = traceback.format_exc()[-3000:]
        raise


def play(report: dict, pids: list[int], pairs, roots: list[str],
         samples: list[dict]) -> None:
    import vip_netns
    from vip_netns import OVERLAY, UPLINK, VIP, agent_send, wait_until
    a_pid, b_pid, c_pid = pids
    webhook_server()
    for index in (0, 1):
        monitor_settings(roots[index], vip_netns.NAMES[index],
                         f"{UPLINK.format(n=index + 1)}::1")
    for index in range(len(vip_netns.NAMES) - 1):
        server(index, pids[index], roots[index])
    # the VIP on A first (what the installer does): a paired node with
    # no claim is read only (keel#104), so A takes the application's
    # data only once it holds the VIP and follow made it writable
    report["a_promote"] = agent_send("A", "promote")
    report["a_follow_after_promote"] = agent_send("A", "follow", 180)
    # the application's data on A: what a first boot leaves
    for statement in (
            f"CREATE DATABASE {APP_DB}",
            f"CREATE TABLE {APP_DB}.t (id INT AUTO_INCREMENT PRIMARY KEY,"
            " v VARCHAR(64), at DOUBLE)",
            f"CREATE USER '{APP_USER}'@'%' IDENTIFIED BY '{APP_PASSWORD}'",
            f"GRANT ALL ON {APP_DB}.* TO '{APP_USER}'@'%'",
            f"INSERT INTO {APP_DB}.t (v, at) VALUES ('seed', {time.time():.3f})"):
        found = agent_send("A", f"sql {statement}")
        if found.get("code"):
            report["setup_error"] = found
            return
    # then apply on each, as its first boot would
    report["a_apply"] = apply_with_cert_ask_retry("A", 600)
    report["b_apply"] = apply_with_cert_ask_retry("B", 900)
    report["b_follow_log"] = agent_send("B", "followlog")

    # (a) replication over TLS, a write at the VIP read on B. The I/O
    # thread's first connection to A is a TLS handshake and a
    # registration over 250 ms: waited for until it streams, up to a
    # minute (Slave_IO_Running says Yes while it still connects)
    report["b_connected_s"] = wait_until(
        lambda: replica_status(agent_send, "B").get("Slave_IO_State", "")
        .startswith("Waiting for master to send event"), 60, 1)
    report["b_status_a"] = replica_status(agent_send, "B")
    report["a_rows_a"] = count_rows(None, agent_send, "A")
    report["b_rows_a"] = count_rows(None, agent_send, "B")
    before = report["b_rows_a"] or 0
    lags = []
    trace = []
    report["a_before_first_write"] = {
        "b": {k: v for k, v in replica_status(agent_send, "B").items()
              if k in ("Slave_IO_State", "Read_Master_Log_Pos",
                       "Exec_Master_Log_Pos", "Seconds_Behind_Master",
                       "Gtid_IO_Pos", "Slave_SQL_Running_State")},
        "a_semisync": agent_send("A", "sql SHOW GLOBAL STATUS LIKE"
                                 " 'Rpl_semi_sync_master%'").get("out")}
    for n in range(3):
        started = time.time()
        one = subprocess.run(
            ["nsenter", "-t", str(c_pid), "-n", "mariadb", "--batch",
             "--connect-timeout=30", "-h", VIP, "-u", APP_USER,
             f"--password={APP_PASSWORD}", "--skip-ssl-verify-server-cert",
             APP_DB, "--execute",
             f"INSERT INTO t (v, at) VALUES ('probe{n}', {started:.3f})"],
            capture_output=True, text=True, check=False, timeout=60)
        acked = time.time()
        if n == 0:
            # the first replicated event, traced: where B's threads are
            # and what A's semi-synchronous counters say, every 0.5 s
            seen = None
            for _ in range(40):
                if count_rows(None, agent_send, "B") == before + 1:
                    seen = True
                    break
                b = replica_status(agent_send, "B")
                trace.append({"t": round(time.time() - acked, 2),
                              "io": b.get("Slave_IO_State"),
                              "read": b.get("Read_Master_Log_Pos"),
                              "exec": b.get("Exec_Master_Log_Pos"),
                              "sql": b.get("Slave_SQL_Running_State"),
                              "behind": b.get("Seconds_Behind_Master"),
                              "a": agent_send("A", "sql SHOW GLOBAL STATUS"
                                              " LIKE 'Rpl_semi_sync_master_"
                                              "%tx'").get("out")})
                time.sleep(0.3)
        else:
            seen = wait_until(lambda: count_rows(None, agent_send, "B") ==
                              before + n + 1, 60, 0.05)
        lags.append({"write_ok": one.returncode == 0,
                     "write_s": round(acked - started, 3),
                     "lag_s": None if seen is None else round(
                         time.time() - acked, 3),
                     "err": one.stderr.strip()[-200:]})
    report["a_writes"] = lags
    report["a_first_write_trace"] = trace
    report["a_write"] = {"code": 0 if all(one["write_ok"] for one in lags)
                         else 1}
    report["a_lag_s"] = max((one["lag_s"] for one in lags
                             if one["lag_s"] is not None), default=None)
    report["a_grants"] = agent_send(
        "A", "sql SELECT Host, ssl_type, x509_subject, x509_issuer FROM"
        " mysql.user WHERE User='repl'")
    report["a_semisync"] = status_value(agent_send, "A",
                                        "Rpl_semi_sync_master_status")
    report["a_commit_costs_s"] = [
        agent_send("A", f"sql INSERT INTO {APP_DB}.t (v, at) VALUES"
                   f" ('cost', {time.time():.3f})").get("took_s")
        for _ in range(3)]
    report["a_dbstatus"] = agent_send("A", "dbstatus")
    report["a_diff"] = agent_send("A", "diff")
    report["b_diff"] = agent_send("B", "diff")
    report["b_role_file"] = agent_send("B", "role-file")
    report["b_read_only"] = agent_send("B", "sql SELECT @@read_only")
    # the replica applied again (every boot does), then written to:
    # its own grants went nowhere near its binary log, so the primary's
    # next event is applied (gtid_strict_mode, ER 1950 otherwise)
    report["b_apply_again"] = apply_with_cert_ask_retry("B", 600)
    before = count_rows(None, agent_send, "B") or 0
    one = subprocess.run(
        ["nsenter", "-t", str(c_pid), "-n", "mariadb", "--batch",
         "--connect-timeout=30", "-h", VIP, "-u", APP_USER,
         f"--password={APP_PASSWORD}", "--skip-ssl-verify-server-cert",
         APP_DB, "--execute",
         f"INSERT INTO t (v, at) VALUES ('after-apply', {time.time():.3f})"],
        capture_output=True, text=True, check=False, timeout=60)
    streaming = wait_until(
        lambda: replica_status(agent_send, "B").get("Slave_IO_State", "")
        .startswith("Waiting for master to send event"), 60, 1)
    report["b_after_apply"] = {
        "write_ok": one.returncode == 0, "streaming_s": streaming,
        "seen_s": wait_until(lambda: count_rows(None, agent_send, "B") ==
                             before + 1, 30, 0.05),
        "status": {k: v for k, v in replica_status(agent_send, "B").items()
                   if k in ("Slave_IO_Running", "Slave_SQL_Running",
                            "Last_SQL_Errno", "Last_SQL_Error")}}
    # the replication account takes the other member's database leaf
    # alone: B's etcd member certificate, of the same root, is refused
    report["a_repl_database_leaf"] = agent_send(
        "B", "repl-probe etc/mysql/keel-tls/server.pem"
        " etc/mysql/keel-tls/server.key " + OVERLAY.format(n=1))
    report["a_repl_etcd_leaf"] = agent_send(
        "B", "repl-probe var/lib/keel/etcd/member.crt"
        " var/lib/keel/etcd/member.key " + OVERLAY.format(n=1))
    # the primary restarted boots read only, and follow lifts it: a
    # crashed old primary takes no write before it learns the newer epoch
    report["a_restart"] = agent_send("A", "restart", 180)
    report["a_follow_after_restart"] = agent_send("A", "follow", 180)
    report["a_read_only_after_follow"] = agent_send(
        "A", "sql SELECT @@read_only")
    report["b_bypass"] = agent_send(
        "B", "sql SELECT GRANTEE FROM information_schema.USER_PRIVILEGES"
        " WHERE PRIVILEGE_TYPE = 'READ_ONLY ADMIN'")
    planned(report, pids, pairs, roots, "B", "k138_to_b")
    planned(report, pids, pairs, roots, "A", "k138_to_a")
    held_in_doubt(report)
    replica_away(report, pids)
    crashed(report, pids, roots)
    lost_while_alone(report, pids, roots)
    report["alerts"] = [one.get("text", "")[:160] for one in HOOKS["alerts"]]
    for process in vip_netns.AGENTS.values():
        try:
            process.stdin.write("quit\n")
            process.stdin.close()
        except OSError:
            pass


def read_only_of(root: str) -> str:
    """@@read_only of a node's server, asked by its socket from the
    driver, so the agent stays free for the command in flight"""
    try:
        done = subprocess.run(
            ["mariadb", f"--socket={socket_of(root)}", "--batch",
             "--skip-column-names", "--connect-timeout=2", "--execute",
             "SELECT @@read_only"], capture_output=True, text=True,
            check=False, timeout=10)
    except subprocess.TimeoutExpired:
        return "timed out"
    return done.stdout.strip() if done.returncode == 0 else "down"


class Writer:
    """C writes one row at the VIP every 0.1 s, a new connection each
    time with a 2 s connect timeout, as the real-node test's writer"""

    def __init__(self, pid: int, name: str = "crash"):
        self.pid = pid
        self.name = name
        self.done: list[dict] = []
        self.halt = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.halt.set()
        self.thread.join()

    def run(self) -> None:
        import vip_netns
        n = 0
        while not self.halt.is_set():
            n += 1
            started = time.time()
            try:
                one = subprocess.run(
                    ["nsenter", "-t", str(self.pid), "-n", "mariadb",
                     "--batch", "--connect-timeout=2", "-h", vip_netns.VIP,
                     "-u", APP_USER, f"--password={APP_PASSWORD}",
                     "--skip-ssl-verify-server-cert", APP_DB, "--execute",
                     f"INSERT INTO t (v, at) VALUES ('{self.name}-{n}',"
                     f" {started:.3f})"], capture_output=True, text=True,
                    check=False, timeout=30)
                said = one.stderr.strip()
                ok, err = one.returncode == 0, said[:12]
            except subprocess.TimeoutExpired:
                # a hung attempt must not end the writer: the writes that
                # come back after the promote are the measured thing
                # (keel#94); on the lossy link one connection can outlive
                # the 30 s cap, to the dead primary or a promoting one
                ok, err = False, "hung past 30s"
                said = err
            self.done.append({"n": n, "t": round(started, 3),
                              "end": round(time.time(), 3),
                              "ok": ok, "err": err, "said": said[-100:]})
            self.halt.wait(0.1)


class NewPrimary:
    """When the node that is promoted carries the VIP, when its server
    turns writable, and when C's table routes the VIP to another peer,
    sampled every 0.2 s from the driver"""

    def __init__(self, pid: int, root: str, c_pid: int | None = None):
        self.pid, self.root, self.c_pid = pid, root, c_pid
        self.carried_at = self.writable_at = self.rerouted_at = None
        self.route_before = None
        # keel#352: [on, off] of each doubt of the VIP's lease on this
        # node (keel#195), which keeps the server read only for a time
        # that etcd and the link decide
        self.doubts: list[list] = []
        self.halt = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.halt.set()
        self.thread.join()

    def run(self) -> None:
        import vip_netns
        if self.c_pid is not None:
            self.route_before = vip_netns.routed_to(self.c_pid)
        while not self.halt.is_set():
            now = time.time()
            if self.carried_at is None and vip_netns.holds(self.pid):
                self.carried_at = now
            if self.c_pid is not None and self.rerouted_at is None and \
                    vip_netns.routed_to(self.c_pid) not in (
                        None, self.route_before):
                self.rerouted_at = now
            if self.writable_at is None and read_only_of(self.root) == "0":
                self.writable_at = now
            netns_budget.sample_doubt(self.doubts, self.root, now)
            self.halt.wait(0.2)


def downtime(writer: Writer, watched: NewPrimary, killed_at: float,
             promote_at: float, promoted_at: float) -> dict:
    """The unplanned write downtime and where it went"""
    ok = [one for one in writer.done if one["ok"]]
    before = [one["end"] for one in ok if one["end"] <= killed_at]
    after = [one["end"] for one in ok if one["t"] > killed_at]
    errors: dict[str, int] = {}
    for one in writer.done:
        if not one["ok"] and one["t"] > killed_at:
            errors[one["err"]] = errors.get(one["err"], 0) + 1

    def since(at):
        return None if at is None else round(at - killed_at, 2)
    first_after = min(after) if after else None
    return {"last_ok_before_s": since(max(before)) if before else None,
            "first_ok_after_s": since(first_after),
            "downtime_s": None if not before or first_after is None
            else round(first_after - max(before), 2),
            "promote_started_s": since(promote_at),
            "promote_took_s": round(promoted_at - promote_at, 2),
            "carried_s": since(watched.carried_at),
            "writable_s": since(watched.writable_at),
            "writable_after_carried_s": None if watched.carried_at is None
            or watched.writable_at is None
            else round(watched.writable_at - watched.carried_at, 2),
            # keel#352: the doubt of the lease inside that interval, and
            # inside the one to the first acknowledged write
            "doubt_s": [[since(on), since(off)] for on, off in
                        watched.doubts],
            "doubt_after_carried_s": None if watched.carried_at is None
            else round(netns_budget.overlap(
                watched.doubts, watched.carried_at, watched.writable_at), 2),
            "doubt_to_first_ok_s": None if watched.carried_at is None
            else round(netns_budget.overlap(
                watched.doubts, watched.carried_at, first_after), 2),
            "c_rerouted_s": since(watched.rerouted_at),
            # the wall time of the kill, to place the follow's log lines
            "killed_at": round(killed_at, 3),
            "errors_after_kill": errors, "writes": len(writer.done),
            "acked": len(ok),
            # each write after the kill: its start, how long it took, and
            # its error, so the gap after the VIP landed can be split
            # into the server's part and the client's (CI 2026-11-09)
            "attempts": [[since(one["t"]), round(one["end"] - one["t"], 2),
                          one.get("said") or one["err"] or "ok"]
                         for one in writer.done
                         if one["t"] > killed_at - 2.5]}


def acked_missing(writer: Writer, agent_send,
                  node: str = "B") -> list[str]:
    """The rows C had acknowledged that the new primary lacks"""
    acked = {f"{writer.name}-{one['n']}" for one in writer.done
             if one["ok"]}
    found = agent_send(node, f"sql SELECT v FROM {APP_DB}.t WHERE v LIKE"
                       f" '{writer.name}-%'")
    held = set((found.get("out") or "").split())
    return sorted(acked - held)[:20]


def planned(report: dict, pids: list[int], pairs, roots: list[str],
            to: str, key: str) -> None:
    """keel#138: a planned promote while C writes at the VIP: the
    longest gap between two acknowledged writes, the writes that waited,
    and the acknowledged rows the new primary lacks"""
    import vip_netns
    from vip_netns import NAMES, agent_send, wait_until
    writer = Writer(pids[2], key)
    writer.start()
    report[f"{key}_first_ack_s"] = wait_until(
        lambda: any(one["ok"] for one in writer.done), 60, 0.2)
    time.sleep(3)
    old = "A" if to == "B" else "B"
    marks: dict[str, float] = {}
    halt = threading.Event()

    def watch() -> None:
        """When each step of the handover is seen, every 0.05 s"""
        checks = {
            "old_read_only": lambda: read_only_of(
                roots[NAMES.index(old)]) == "1",
            "old_dropped": lambda: not vip_netns.holds(
                pids[NAMES.index(old)]),
            "new_carries": lambda: vip_netns.holds(pids[NAMES.index(to)]),
            "c_routes_new": lambda: vip_netns.routed_to(pids[2]) ==
            pairs[NAMES.index(to)][1],
            "new_writable": lambda: read_only_of(
                roots[NAMES.index(to)]) == "0"}
        while not halt.is_set():
            for name, check in checks.items():
                if name not in marks and check():
                    marks[name] = time.time()
            halt.wait(0.05)
    watcher = threading.Thread(target=watch, daemon=True)
    promote_at = time.time()
    watcher.start()
    report[key] = agent_send(to, "dbpromote", 300)
    promoted_at = time.time()
    root = roots[NAMES.index(to)]
    report[f"{key}_writable_s"] = wait_until(
        lambda: read_only_of(root) == "0", 60, 0.2)
    time.sleep(5)
    halt.set()
    watcher.join()
    writer.stop()
    report[f"{key}_marks"] = {name: round(at - promote_at, 2)
                              for name, at in sorted(marks.items(),
                                                     key=lambda one: one[1])}
    before = [one["end"] for one in writer.done
              if one["ok"] and one["end"] < promote_at + 1]
    after = [one["end"] for one in writer.done
             if one["ok"] and one["t"] > promote_at]
    report[f"{key}_marks"]["last_ok"] = round(max(before) - promote_at, 2) \
        if before else None
    report[f"{key}_marks"]["first_ok_after"] = round(
        min(after) - promote_at, 2) if after else None
    ok = sorted(one["end"] for one in writer.done if one["ok"])
    window = [t for t in ok if t >= promote_at - 2]
    gaps = [b - a for a, b in zip(window, window[1:])]
    report[f"{key}_gap"] = {
        "promote_took_s": round(promoted_at - promote_at, 2),
        "longest_gap_s": round(max(gaps), 2) if gaps else None,
        "longest_write_s": round(max(one["end"] - one["t"] for one in
                                     writer.done), 2),
        "failed": sum(1 for one in writer.done if not one["ok"]),
        "acked": len(ok)}
    report[f"{key}_missing"] = acked_missing(writer, agent_send, to)


def promote_gone(agent_send) -> dict:
    """keel database promote --old-primary-gone on B, as an operator runs
    it: run again when etcd had no leader to answer (A, cut off, may
    have been etcd's leader: the election takes up to 5 s), at most
    three times; the attempts are kept"""
    attempts = []
    for _ in range(3):
        found = agent_send("B", "dbpromote gone", 300)
        attempts.append({"code": found.get("code"),
                         "took_s": found.get("took_s")})
        said = " ".join(found.get("out") or [])
        if found.get("code") != 16 or "etcd did not answer" not in said:
            break
    return {**found, "attempts": attempts}


def held_in_doubt(report: dict) -> None:
    """keel#420: the holder A in doubt is read only with its commits
    held, and once the doubt ends it takes writes with the hold still
    on. Before, the same follow put the replica's values back"""
    from vip_netns import agent_send, wait_until

    def clients() -> str:
        return status_value(agent_send, "A", "Rpl_semi_sync_master_clients")
    wait_until(lambda: clients() == "1", 120, 1)
    agent_send("A", "watch")
    report["k420_before"] = agent_send("A", "semisync")
    report["k420_mark"] = agent_send("A", "doubt on")
    report["k420_follow_in_doubt"] = agent_send("A", "follow", 120)
    report["k420_in_doubt"] = agent_send("A", "semisync")
    report["k420_sync_binlog"] = agent_send("A", "sql SELECT @@sync_binlog")
    agent_send("A", "doubt off")
    report["k420_follow_after"] = agent_send("A", "follow", 120)
    report["k420_writable_s"] = wait_until(
        lambda: agent_send("A", "sql SELECT @@read_only").get("out") == "0",
        60, 1)
    report["k420_after"] = agent_send("A", "semisync")


def replica_away(report: dict, pids: list[int]) -> None:
    """keel#270: the replica B cut, the primary A takes writes with no
    copy. The status variable does not show it, so what counts is that
    an alert reaches the channel and status says it"""
    import vip_netns
    from keel.system import dbsemisync
    from vip_netns import agent_send, wait_until

    def clients() -> str:
        return status_value(agent_send, "A", "Rpl_semi_sync_master_clients")
    wait_until(lambda: clients() == "1", 120, 1)
    agent_send("A", "watch")
    seen = len(HOOKS["alerts"])
    cut_at = time.time()
    vip_netns.leg("to2", "100%")
    sh("tc", "qdisc", "replace", "dev", "uplink", "root", "netem", "loss",
       "100%", pid=pids[1])
    insert = f"sql INSERT INTO {APP_DB}.t (v, at) VALUES ('away', 0)"
    report["k270_semi_before"] = agent_send("A", "semisync")
    report["k270_no_clients_s"] = wait_until(lambda: clients() == "0", 60, 1)
    report["k270_status_variable"] = status_value(
        agent_send, "A", "Rpl_semi_sync_master_status")
    # keel#413: the commits are held, so a write with no replica gets no
    # OK; the watch lets the holder commit alone after FALLBACK_S
    held_at = time.time()
    report["k270_held_write"] = agent_send(
        "A", f"sql-short INSERT INTO {APP_DB}.t (v, at) VALUES"
        " ('held', 0)", 60)
    report["k270_semi_held"] = agent_send("A", "semisync")
    # keel#409: with the fallback's service, a write after the cut gets
    # its OK about FALLBACK_S after the oldest held commit began. That
    # commit is the held write: the time from the cut also holds the
    # wait for the server to drop the replica's connection (24 s seen in
    # CI), which is not the fallback's
    resumed = agent_send("A", insert, 60)
    report["k409_resume"] = {"code": resumed.get("code"),
                             "err": str(resumed.get("err"))[:200],
                             "after_held_s": round(time.time() - held_at, 2),
                             "after_cut_s": round(time.time() - cut_at, 2)}
    agent_send("A", "watch")
    time.sleep(dbsemisync.FALLBACK_S + 2)
    report["k270_fallback_watch"] = agent_send("A", "watch")
    report["k270_semi_after"] = agent_send("A", "semisync")
    # a cut of etcd's leader can fence the holder for a moment (keel#195):
    # that write gets an error, and the holder waits for its replica
    # (keel#242) before it takes writes again
    report["k270_writes"] = [agent_send("A", insert, 120)]
    report["k270_writable_s"] = wait_until(
        lambda: agent_send("A", "sql SELECT @@read_only").get("out") == "0",
        120, 1)
    report["k270_next_write"] = agent_send("A", insert, 120)
    agent_send("A", "watch")
    report["k270_status"] = agent_send("A", "dbstatus")

    def alerts() -> list[str]:
        return [json.dumps(one) for one in HOOKS["alerts"][seen:]]
    report["k270_alert_s"] = wait_until(
        lambda: any("fell back" in one for one in alerts()), 60, 1)
    vip_netns.heal(pids, 1)
    wait_until(lambda: clients() == "1" and status_value(
        agent_send, "A", "Rpl_semi_sync_master_status") == "ON", 120, 1)
    agent_send("A", insert, 120)
    agent_send("A", "watch")
    report["k270_back_s"] = wait_until(
        lambda: any("is back" in one for one in alerts()), 30, 1)
    report["k270_alerts"] = [one[:400] for one in alerts()]


def lost_while_alone(report: dict, pids: list[int], roots: list[str]) -> None:
    """keel#271, the case F2 of the evidence: the replica A cut, the
    holder B acknowledges with no copy, B lost and A healed. A claims the
    VIP and stays read only until the operator's act"""
    import vip_netns
    from keel.system import dbsemisync
    from vip_netns import agent_send, wait_until
    b_root = roots[1]

    def clients() -> str:
        return status_value(agent_send, "B", "Rpl_semi_sync_master_clients")
    wait_until(lambda: clients() == "1", 120, 1)
    # A must catch up and be unfenced from crashed(): the fence stays
    # until _unfence sees A's GTID at or past B's (keel#104)
    wait_until(lambda: replica_status(agent_send, "A").get(
        "Seconds_Behind_Master") == "0", 120, 1)

    def unfenced() -> bool:
        """A follow, then whether A's VIP state is unfenced: a fenced
        node never claims by itself (0049), so the case needs it. One
        follow did not always clear it, and the case went on with A
        fenced: it never claimed, and nothing was refused (runs 698, 700
        and 830 of CI)"""
        agent_send("A", "follow", 180)
        lines = agent_send("A", "dbstatus").get("lines") or [""]
        return "fenced" not in lines[0]
    report["k271_unfenced_s"] = wait_until(unfenced, 120, 5)
    if report["k271_unfenced_s"] is None:
        # why _unfence did not clear it: the holder's GTIDs and A's
        report["k271_fence_b"] = agent_send(
            "B", "sql SELECT @@gtid_binlog_state")
        report["k271_fence_a"] = agent_send(
            "A", "sql SELECT @@gtid_binlog_state, @@gtid_slave_pos")
        report["k271_fence_log"] = agent_send("A", "followlog")
        return
    seen = len(HOOKS["alerts"])
    vip_netns.leg("to1", "100%")
    sh("tc", "qdisc", "replace", "dev", "uplink", "root", "netem", "loss",
       "100%", pid=pids[0])
    insert = f"sql INSERT INTO {APP_DB}.t (v, at) VALUES ('alone', 0)"
    report["k271_no_clients_s"] = wait_until(lambda: clients() == "0", 60, 1)
    # keel#413: B holds its commits; it commits alone only once its watch
    # falls back, FALLBACK_S after the wait began
    agent_send("B", "watch")
    time.sleep(dbsemisync.FALLBACK_S + 2)
    agent_send("B", "watch")
    report["k271_semi"] = agent_send("B", "semisync")
    report["k271_writes"] = [agent_send("B", insert, 120).get("code")
                             for _ in range(5)]
    agent_send("B", insert, 120)
    # the holder's record said so, then the holder is lost
    time.sleep(6)
    report["k271_b_gtid"] = agent_send("B", "sql SELECT @@gtid_binlog_pos")
    sh("systemctl", "kill", "--signal=SIGKILL", service_of(b_root),
       check=False)
    sh("systemctl", "stop", f"keel-vip-test-{vip_netns.NAMES[1]}",
       check=False)
    vip_netns.leg("to2", "100%")
    sh("tc", "qdisc", "replace", "dev", "uplink", "root", "netem", "loss",
       "100%", pid=pids[1])
    vip_netns.heal(pids, 0)

    def refused() -> bool:
        return any("PROMOTION REFUSED" in line for line in
                   agent_send("A", "dbstatus").get("lines") or [])
    report["k271_refused_s"] = wait_until(refused, 180, 2)
    report["k271_status"] = agent_send("A", "dbstatus")
    report["k271_read_only"] = agent_send("A", "sql SELECT @@read_only")
    report["k271_a_gtid"] = agent_send("A", "sql SELECT @@gtid_binlog_pos")
    # another watch's follow: the same answer
    agent_send("A", "follow", 180)
    report["k271_read_only_again"] = agent_send("A",
                                                "sql SELECT @@read_only")
    report["k271_alerts"] = [json.dumps(one)[:400]
                             for one in HOOKS["alerts"][seen:]]
    report["k271_accept"] = agent_send("A", "dbpromote accept", 300)
    report["k271_read_only_after"] = agent_send("A",
                                                "sql SELECT @@read_only")
    report["k271_log"] = agent_send("A", "followlog")


def vip_lines(root: str, since: float, most: int = 40) -> list[str]:
    """The agent's timed lines about the VIP from `since` on (the agent
    writes `<time> <line>` to agent.log), at most `most`"""
    found = []
    try:
        with open(os.path.join(root, "agent.log"), errors="replace") as fob:
            for line in fob:
                stamp, _, text = line.partition(" ")
                try:
                    at = float(stamp)
                except ValueError:
                    continue
                if at >= since and text.startswith("vip "):
                    found.append(f"{at - since:.2f} {text.strip()[:200]}")
    except OSError as e:
        return [f"agent.log: {e.strerror}"]
    return found[:most]


def crashed(report: dict, pids: list[int], roots: list[str]) -> None:
    """keel#104: the primary A crashes (its server killed, its VIP
    helper gone, cut off), B is promoted at a newer epoch with A gone,
    and A boots with its last claim still in its file. It is read only
    from its first second, stays so while it holds no proof, and
    replicates from B once its controller learns the newer epoch"""
    import vip_netns
    from vip_netns import OVERLAY, agent_send, wait_until
    a_pid = pids[0]
    a_root = roots[0]
    # the application writes at the VIP from C all along (keel#108,
    # keel#118): the unplanned write downtime and the rows acknowledged
    # B connected and acknowledging first: A's restart of case (a)
    # disconnected it, and a commit with no semi-synchronous replica
    # connected is acknowledged without it (wait_no_slave OFF), which
    # is the documented fallback, not this case
    report["k108_semisync_s"] = wait_until(
        lambda: status_value(agent_send, "A", "Rpl_semi_sync_master_clients")
        == "1" and status_value(agent_send, "A",
                                "Rpl_semi_sync_master_status") == "ON",
        120, 1)
    writer = Writer(pids[2])
    watched = NewPrimary(pids[1], roots[1], pids[2])
    writer.start()
    watched.start()
    # writes acknowledged before the kill, so the downtime has a start:
    # a connection at the VIP over 250 ms takes 1.3 to 1.9 s
    report["k108_first_ack_s"] = wait_until(
        lambda: any(one["ok"] for one in writer.done), 60, 0.2)
    time.sleep(3)
    killed_at = time.time()
    sh("systemctl", "kill", "--signal=SIGKILL", service_of(a_root),
       check=False)
    sh("systemctl", "stop", f"keel-vip-test-{vip_netns.NAMES[0]}",
       check=False)
    vip_netns.leg("to1", "100%")
    sh("tc", "qdisc", "replace", "dev", "uplink", "root", "netem", "loss",
       "100%", pid=a_pid)
    promote_at = time.time()
    report["k104_promote"] = promote_gone(agent_send)
    promoted_at = time.time()
    wait_until(lambda: watched.writable_at is not None, 60, 0.2)
    time.sleep(5)
    writer.stop()
    watched.stop()
    report["k108_downtime"] = downtime(writer, watched, killed_at,
                                       promote_at, promoted_at)
    report["k108_acked_missing"] = acked_missing(writer, agent_send)
    # keel#409: what B's VIP controller said from the kill on (its
    # claim, each doubt and each confirmed renewal), with times
    report["k104_b_vip_lines"] = vip_lines(roots[1], killed_at - 2)
    report["k104_killed_at"] = round(killed_at, 3)
    report["k104_b_read_only"] = agent_send("B", "sql SELECT @@read_only")
    # what made B read only, if it is: its follows after the promote
    if (report["k104_b_read_only"].get("out") or "").strip() != "0":
        report["k104_b_follow_log"] = agent_send("B", "followlog")
    # A boots: the link back, its server started from its drop-in, and
    # what keel-database-follow.service does at boot, before anything
    # told A of the newer epoch
    vip_netns.heal(pids, 0)
    sh("systemctl", "reset-failed", service_of(a_root), check=False)
    sh("systemctl", "start", service_of(a_root))
    samples: list[str] = []
    stop = threading.Event()

    def sample() -> None:
        while not stop.is_set():
            samples.append(read_only_of(a_root))
            stop.wait(0.5)
    sampler = threading.Thread(target=sample, daemon=True)
    sampler.start()
    try:
        report["k104_boot_read_only"] = read_only_of(a_root)
        report["k104_follow_at_boot"] = follow_when_etcd_answers(agent_send)
        report["k104_after_follow"] = read_only_of(a_root)
        # A's VIP helper starts again: its lease is gone, so it is fenced
        # and takes B's claim; A's follow makes it B's replica
        vip_netns.tended(0, a_pid, a_root,
                         os.path.join(a_root, "instance.yaml"))
        report["k104_replica_s"] = wait_until(
            lambda: replica_status(agent_send, "A").get("Master_Host") ==
            OVERLAY.format(n=2) and replica_status(agent_send, "A").get(
                "Slave_SQL_Running") == "Yes", 180, 1)
        # the I/O thread's first connection is a TLS handshake and a
        # registration over 250 ms: waited for until it streams, as in (a)
        report["k104_streaming_s"] = wait_until(
            lambda: replica_status(agent_send, "A").get("Slave_IO_State", "")
            .startswith("Waiting for master to send event"), 60, 1)
    finally:
        stop.set()
        sampler.join()
    report["k104_read_only_samples"] = samples
    report["k104_a_status"] = {
        k: v for k, v in replica_status(agent_send, "A").items()
        if k in ("Master_Host", "Slave_IO_Running", "Slave_SQL_Running",
                 "Using_Gtid", "Master_SSL_Allowed")}
    report["k104_a_follow_log"] = agent_send("A", "followlog")


def main() -> None:
    try:
        driver_main()
    finally:
        for unit in UNITS:
            subprocess.run(["systemctl", "stop", unit], capture_output=True,
                           check=False)
            try:
                os.remove(f"/run/systemd/system/{unit}.service")
            except OSError:
                pass


if __name__ == "__main__":
    if sys.argv[1:2] == ["agent"]:
        agent_main(sys.argv[2], sys.argv[3])
    elif sys.argv[1:2] == ["lead"]:
        import vip_netns
        vip_netns.move_leader(sys.argv[2])
    else:
        main()
