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
once each EVERY seconds from the start of the last round, asks the
database through one open client (keel.system.dbsession), and keeps the
last result. A request gets 200 only while the last result passed, is less than FRESH seconds old, and
the files of conditions 1 to 3 still say so (still(), read at each
request with no fork). Thus each failure of keel gives a refusal, never
two nodes that answer 200: a stopped or failed responder gives nginx no
answer (keel-web then answers 503), a hung examination leaves a result
that becomes too old, and an examination that raises is a failure. A
marker file that keel writes is not used: it stays when keel stops.

keel#378: a database client that gives no answer within its limit is
no refusal (Verdict.unknown): the last pass stays with its own time, so
it still ends at FRESH. A round starts no process: the database client
stays open, the spec and the own key are read again only when their file
changed (Cache), and the VIP comes from /proc/net/if_inet6.
"""

import ipaddress
import os
import socket
import socketserver
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler

from keel.mesh import vip as vipstate
from keel.mesh.node import Node
from keel.network import wireguard
from keel.system import dbpair, dbsession, pairtoken
from keel.system.dbsession import SLOW

PATH = "/.well-known/keel/primary"
SOCKET = "/run/keel/primary-check.sock"
EVERY = 1.0
FRESH = 3.0
# the first request after a start waits for the first result, less than
# the 2 s of the DNS checker (keel#378)
FIRST_WAIT = 1.5
# a client that sends nothing more is let go; the DNS checker's own
# limit is 2 s
REQUEST_TIMEOUT = 2
BODY = "keel-primary {token}\n"
REFUSED = "not the writable primary of its pair\n"
IF_INET6 = "/proc/net/if_inet6"
SD_FIRST_FD = 3


@dataclass(frozen=True)
class Verdict:
    """Whether the node is the writable primary now, and if not, why.
    `unknown`: a step did not answer within its limit, which says nothing
    of the node (keel#378); not a pass, and not a refusal either"""

    ok: bool
    why: str = ""
    token: str | None = None
    unknown: bool = False
    # on a pass: the VIP and the interface, which each request checks
    # again (still)
    vip: str | None = None
    iface: str | None = None


class Cache:
    """What the examination reads again only when its file changed: the
    spec's document and the node's own WireGuard key. Asked each second,
    each of these was a YAML parse and a fork of `wg pubkey`, which under
    load made one examination longer than FRESH (keel#378). A file is
    known by its inode, size and time of change; one that cannot be read
    is never kept"""

    def __init__(self):
        self.kept: dict[tuple[str, str], tuple[tuple, object]] = {}

    def get(self, kind: str, path: str, load: Callable[[], object],
            keep: Callable[[object], bool] = lambda found: True):
        try:
            found = os.stat(path)
            seen = (found.st_ino, found.st_size, found.st_mtime_ns)
        except OSError:
            return load()
        held = self.kept.get((kind, path))
        if held is not None and held[0] == seen:
            return held[1]
        value = load()
        if keep(value):
            self.kept[(kind, path)] = (seen, value)
        return value

    def document(self, root: str, spec: str) -> dict:
        return self.get("spec", spec, lambda: Node(root, spec).document())

    def public(self, path: str, public: Callable | None = None):
        from keel.network import wgkeys
        ask = public or wgkeys.public
        return self.get("key", path, lambda: ask(path),
                        lambda found: found[0] is not None)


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


def asked_once(engine: str) -> str:
    """The database asked by a client of its own, closed after"""
    session = dbsession.Session(engine)
    try:
        return session.ask()
    finally:
        session.close()


def read_inet6() -> str | None:
    """/proc/net/if_inet6: the IPv6 addresses of each interface, read
    with no fork (`ip` each second was one more process under load)"""
    try:
        with open(IF_INET6) as fob:
            return fob.read()
    except OSError:
        return None


def carried(text: str | None, iface: str, vip: str) -> bool | None:
    """Whether `iface` holds `vip`, from /proc/net/if_inet6; None when
    the file could not be read"""
    if text is None:
        return None
    wanted = ipaddress.IPv6Address(vip).exploded.replace(":", "")
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 6 and fields[0] == wanted and fields[5] == iface:
            return True
    return False


def examine(root: str, spec: str, inet6: Callable[[], str | None] =
            read_inet6, database: Callable[[str], str] = asked_once,
            cache: Cache | None = None) -> Verdict:
    """The five conditions of decision 0045 section 10 A, the cheap ones
    first, the database last"""
    from keel.mesh.node import NodeError
    cache = cache or Cache()
    try:
        doc = cache.document(root, spec)
    except (NodeError, OSError) as e:
        return Verdict(False, f"the spec could not be read: {e}")
    from keel.system.dbpatroni import patroni_spec
    if patroni_spec(doc) is not None:
        # Patroni elects here (decision 0101; keel issue 391)
        from keel.system import patroniswitch
        from keel.system.patronirole import fetch
        return patroniswitch.examine(root, doc, fetch, output,
                                     lambda engine: writable(engine, runner))
    pair = dbpair.observe_pair(root, doc, cache.public)
    if pair is None:
        return Verdict(False, "this node is in no pair")
    primary, replicates = _role_says_primary(root, pair.vip)
    if not primary:
        return Verdict(False, "the role file does not say primary for"
                       " the VIP")
    overlay = ((doc.get("network") or {}).get("overlay") or {}).get(
        "wireguard") or {}
    if carried(inet6(), wireguard.interface(overlay), pair.vip) is not True:
        return Verdict(False, "the VIP is not on wg0")
    if vipstate.unconfirmed(root, pair.vip):
        return Verdict(False, "the holder's doubt is marked")
    if pair.fenced or pair.released or pair.role != dbpair.PRIMARY:
        return Verdict(False, "this node is fenced, released the VIP, or"
                       " does not hold the newest claim")
    if "database" in replicates.split(","):
        engine = str(((doc.get("database") or {}).get("server") or {})
                     .get("engine") or "mariadb")
        why = database(engine)
        if why:
            return Verdict(False, why.removeprefix(SLOW),
                           unknown=why.startswith(SLOW))
    token = pairtoken.read(root)
    if token is None:
        return Verdict(False, "this node holds no token of the pair")
    return Verdict(True, "", token, vip=pair.vip,
                   iface=wireguard.interface(overlay))


def still(root: str, found: Verdict,
          inet6: Callable[[], str | None] = read_inet6) -> str:
    """Why a pass no longer holds, from files only, or '': at each
    request, so a kept pass never outlives a drop of the VIP, a role
    file that changed, or the holder's doubt (keel#378)"""
    if not found.vip or not found.iface:
        return "the pass names no VIP"
    if not _role_says_primary(root, found.vip)[0]:
        return "the role file does not say primary for the VIP"
    if carried(inet6(), found.iface, found.vip) is not True:
        return "the VIP is not on wg0"
    if vipstate.unconfirmed(root, found.vip):
        return "the holder's doubt is marked"
    return ""


class Watch:
    """The last result of the examination, and when it was had"""

    def __init__(self, examination: Callable[[], Verdict],
                 clock: Callable[[], float] = time.monotonic,
                 recheck: Callable[[Verdict], str] | None = None,
                 log: Callable[[str], None] | None = None):
        self.examination = examination
        self.clock = clock
        self.recheck = recheck
        self.log = log or (lambda line: None)
        self.lock = threading.Lock()
        self.latest: tuple[Verdict, float] | None = None
        self.first = threading.Event()
        self.said: tuple[bool, str] | None = None

    def once(self) -> None:
        began = self.clock()
        try:
            found = self.examination()
        except Exception as e:  # noqa: BLE001 - any fault is a refusal
            found = Verdict(False, f"the examination failed: {e}")
        self.tell(found, self.clock() - began)
        with self.lock:
            if found.unknown and self.latest is not None and \
                    self.latest[0].ok:
                # no answer in time is no refusal: the last pass stays,
                # with its own time, so it ends at FRESH (keel#378)
                return
            self.latest = (found, self.clock())
        self.first.set()

    def tell(self, found: Verdict, took: float) -> None:
        """One journal line when the verdict changes, with its reason and
        the time of the round: each 503 then has a cause"""
        now = (found.ok, found.why)
        if now == self.said:
            return
        self.said = now
        state = "passes" if found.ok else (
            "unknown" if found.unknown else "refuses")
        self.log(f"check address: {state}"
                 f"{': ' + found.why if found.why else ''}"
                 f" (round {took:.2f} s)")

    def loop(self, stop: threading.Event, every: float = EVERY) -> None:
        """A round each `every` seconds from the start of the last; a
        round longer than that is followed at once (keel#378)"""
        while not stop.is_set():
            began = self.clock()
            self.once()
            stop.wait(max(0.0, every - (self.clock() - began)))

    def answer(self, method: str, target: str) -> tuple[int, str]:
        if target.partition("?")[0] != PATH:
            return 404, "not found\n"
        if method not in ("GET", "HEAD"):
            return 405, "only GET and HEAD\n"
        if not self.first.is_set():
            self.first.wait(FIRST_WAIT)
        with self.lock:
            latest = self.latest
        if latest is None:
            return 503, REFUSED
        found, at = latest
        if not found.ok or not found.token or self.clock() - at > FRESH:
            return 503, REFUSED
        if self.recheck is not None:
            try:
                if self.recheck(found):
                    return 503, REFUSED
            except Exception:  # noqa: BLE001 - any fault is a refusal
                return 503, REFUSED
        return 200, BODY.format(token=found.token)


def _journal(line: str) -> None:
    print(line, file=sys.stderr, flush=True)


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
    cache = Cache()
    sessions = dbsession.Sessions()
    watch = Watch(lambda: examine(root, spec, database=sessions,
                                  cache=cache), time.monotonic,
                  lambda found: still(root, found), _journal)
    stop = threading.Event()
    threading.Thread(target=watch.loop, args=(stop,), daemon=True).start()
    try:
        server(listener, watch).serve_forever()
    finally:
        stop.set()
    return 0
