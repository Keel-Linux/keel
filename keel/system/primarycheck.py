# Copyright (c) 2026 KeelLinux maintainers
"""The check address of a pair: keel vip serve-check (decision 0045)

Each node of a pair serves https://<name>/.well-known/keel/primary
(section 10 A). The DNS servers check it with `ifurlup`, and give the
address of a node only while it answers 200 with the body
`keel-primary <token>`. It answers 200 only when all of these are true
at the time of the request:

1. /var/lib/keel/role says `role=primary` for the VIP of the pair;
2. the VIP is on wg0;
3. the mark of the holder's doubt (/var/lib/keel/vip/<vip>.unconfirmed,
   keel#195) is not there;
4. the newest claim this node knows is its own, not fenced and not
   released;
5. the database accepts writes: MariaDB `read_only` off, or PostgreSQL
   not in recovery (a pair of files only has no database to ask);

and the node holds the token of the pair (keel.system.pairtoken).
Otherwise it answers 503. It never redirects.

nginx of keel-web passes the request, before Anubis, to the unix socket
of keel-primary-check.socket. This responder examines the conditions
once each EVERY seconds, each command with STEP_TIMEOUT, and keeps the
last result. A request gets 200 only while the last result passed and
is less than FRESH seconds old. Thus each failure of keel gives a
refusal, never two nodes that answer 200: a stopped or failed
responder gives nginx no answer (keel-web then answers 503), a hung
examination leaves a result that becomes too old, and an examination
that raises is a failure. A marker file that keel writes is not used:
it stays when keel stops.
"""

import os
import socket
import socketserver
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler

from keel.mesh import vip as vipstate
from keel.mesh import vipnet
from keel.network import live, wireguard
from keel.system import dbpair, dbpostgres, pairtoken

PATH = "/.well-known/keel/primary"
SOCKET = "/run/keel/primary-check.sock"
EVERY = 1.0
FRESH = 3.0
STEP_TIMEOUT = 1
# a client that sends nothing more is let go; the DNS checker's own
# limit is 2 s
REQUEST_TIMEOUT = 2
BODY = "keel-primary {token}\n"
REFUSED = "not the writable primary of its pair\n"
SD_FIRST_FD = 3
POSTGRES_USER = "postgres"
# as root on the socket, as keel.system.dbmariadb.PING asks
MARIADB_CLIENT = ("mariadb", "--batch", "--skip-column-names")


@dataclass(frozen=True)
class Verdict:
    """Whether the node is the writable primary now, and if not, why"""

    ok: bool
    why: str = ""
    token: str | None = None


def _role_says_primary(root: str, vip: str) -> tuple[bool, str]:
    try:
        with open(os.path.join(root, dbpair.ROLE_FILE)) as fob:
            text = fob.read()
    except OSError:
        return False, ""
    lines = text.splitlines()
    replicates = next((line.partition("=")[2] for line in lines
                       if line.startswith("replicates=")), "")
    return "role=primary" in lines and f"vip={vip}" in lines, replicates


def writable(engine: str, runner: Callable = subprocess.run) -> str:
    """Why the database does not accept writes now, or ''. Asked each
    second, so never through runuser: its PAM session writes two lines to
    the journal at each call. MariaDB answers root on its socket;
    psql runs as the postgres user, set by the child process itself."""
    if engine == "postgresql":
        argv = dbpostgres.QUIET_CLIENT[len(dbpostgres.AS_POSTGRES):] + (
            "--command", "SELECT pg_is_in_recovery()")
        expected, user = "f", {"user": POSTGRES_USER, "cwd": "/"}
    else:
        argv = MARIADB_CLIENT + ("--execute", "SELECT @@global.read_only")
        expected, user = "0", {}
    try:
        done = runner(list(argv), capture_output=True, text=True,
                      check=False, timeout=STEP_TIMEOUT, **user)
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"the database did not answer: {e}"
    if done.returncode != 0:
        return "the database did not answer"
    if (done.stdout or "").strip() != expected:
        return "the database is read only"
    return ""


def examine(root: str, spec: str, output: Callable = live.output,
            runner: Callable = subprocess.run) -> Verdict:
    """The five conditions of decision 0045 section 10 A, the cheap ones
    first, the database last"""
    from keel.mesh.node import Node, NodeError
    try:
        doc = Node(root, spec).document()
    except (NodeError, OSError) as e:
        return Verdict(False, f"the spec could not be read: {e}")
    from keel.system.dbpatroni import patroni_spec
    if patroni_spec(doc) is not None:
        # Patroni elects here (decision 0101; keel issue 391)
        from keel.system import patroniswitch
        from keel.system.patronirole import fetch
        return patroniswitch.examine(root, doc, fetch, output,
                                     lambda engine: writable(engine, runner))
    pair = dbpair.observe_pair(root, doc)
    if pair is None:
        return Verdict(False, "this node is in no pair")
    primary, replicates = _role_says_primary(root, pair.vip)
    if not primary:
        return Verdict(False, "the role file does not say primary for"
                       " the VIP")
    overlay = ((doc.get("network") or {}).get("overlay") or {}).get(
        "wireguard") or {}
    if vipnet.carried(wireguard.interface(overlay), pair.vip,
                      output) is not True:
        return Verdict(False, "the VIP is not on wg0")
    if vipstate.unconfirmed(root, pair.vip):
        return Verdict(False, "the holder's doubt is marked")
    if pair.fenced or pair.released or pair.role != dbpair.PRIMARY:
        return Verdict(False, "this node is fenced, released the VIP, or"
                       " does not hold the newest claim")
    if "database" in replicates.split(","):
        engine = str(((doc.get("database") or {}).get("server") or {})
                     .get("engine") or "mariadb")
        why = writable(engine, runner)
        if why:
            return Verdict(False, why)
    token = pairtoken.read(root)
    if token is None:
        return Verdict(False, "this node holds no token of the pair")
    return Verdict(True, "", token)


class Watch:
    """The last result of the examination, and when it was had"""

    def __init__(self, examination: Callable[[], Verdict],
                 clock: Callable[[], float] = time.monotonic):
        self.examination = examination
        self.clock = clock
        self.lock = threading.Lock()
        self.latest: tuple[Verdict, float] | None = None

    def once(self) -> None:
        try:
            found = self.examination()
        except Exception as e:  # noqa: BLE001 - any fault is a refusal
            found = Verdict(False, f"the examination failed: {e}")
        with self.lock:
            self.latest = (found, self.clock())

    def loop(self, stop: threading.Event, every: float = EVERY) -> None:
        while not stop.is_set():
            self.once()
            stop.wait(every)

    def answer(self, method: str, target: str) -> tuple[int, str]:
        if target.partition("?")[0] != PATH:
            return 404, "not found\n"
        if method not in ("GET", "HEAD"):
            return 405, "only GET and HEAD\n"
        with self.lock:
            latest = self.latest
        if latest is None:
            return 503, REFUSED
        found, at = latest
        if not found.ok or not found.token or self.clock() - at > FRESH:
            return 503, REFUSED
        return 200, BODY.format(token=found.token)


def handler_for(watch: Watch):
    class Handler(BaseHTTPRequestHandler):
        timeout = REQUEST_TIMEOUT
        server_version = "keel"
        sys_version = ""

        def _reply(self, body: bool) -> None:
            status, text = watch.answer(self.command, self.path)
            data = text.encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if body:
                self.wfile.write(data)

        def do_GET(self) -> None:
            self._reply(True)

        def do_HEAD(self) -> None:
            self._reply(False)

        def do_POST(self) -> None:
            self._reply(True)

        def address_string(self) -> str:
            return "local"

        def log_message(self, format: str, *args) -> None:
            return

    return Handler


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def server(listener: socket.socket, watch: Watch) -> _Server:
    """An HTTP server on a socket that listens already"""
    made = _Server(SOCKET, handler_for(watch), bind_and_activate=False)
    made.socket.close()
    made.socket = listener
    return made


def inherited() -> socket.socket | None:
    """The socket of keel-primary-check.socket, or None"""
    if os.environ.get("LISTEN_FDS") != "1" or \
            os.environ.get("LISTEN_PID") != str(os.getpid()):
        return None
    return socket.socket(fileno=SD_FIRST_FD)


def serve(root: str, spec: str) -> int:
    """keel vip serve-check: answer until systemd stops the unit"""
    listener = inherited()
    if listener is None:
        print("Error: keel vip serve-check runs from"
              " keel-primary-check.socket only")
        return 2
    watch = Watch(lambda: examine(root, spec))
    stop = threading.Event()
    threading.Thread(target=watch.loop, args=(stop,), daemon=True).start()
    try:
        server(listener, watch).serve_forever()
    finally:
        stop.set()
    return 0
