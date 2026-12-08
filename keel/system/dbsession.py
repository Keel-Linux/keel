# Copyright (c) 2026 KeelLinux maintainers
"""One open database client for the check address (keel#378)

`keel vip serve-check` asks the database each second whether it accepts
writes. A new `psql` or `mariadb` process for each question took a median
of 1.2 s on a loaded host (stress-ng on the BR1 test VM, keel 0.23.133),
longer than the round, so a healthy primary answered 503. This module
keeps one client open for the life of the responder and sends it one
query per round, followed by a marker of that round:

    SELECT pg_is_in_recovery();       (MariaDB: SELECT @@global.read_only;)
    SELECT 'keel-round-<n>';

The answer is the line before the marker of this round, never a line of
an earlier round: after a round with no marker in time, the client is
killed, and the next round starts a new one, so a late answer from
before a demotion is never read as the answer of now.

Outcomes of one question:

- the database says it accepts writes: '';
- it says it is read only (`t`, `1`): a refusal, at once;
- no marker within the limit: unknown (the reason starts with SLOW), and
  the client is killed;
- the client ended (the server stopped, the connection was cut): one new
  client in the same round; when that one also ends or cannot start, a
  refusal. A refused connection is a refusal.

PostgreSQL: an open client still answers while the postmaster is stopped
or hung, which the application, connecting again, would see. So each
round that passed also asks the socket for a new connection (pg_accepts):
a refusal when it is refused, unknown when it gives no answer in time.
MariaDB is one process: a hung server hangs the open client too.

A new client has START_TIMEOUT, since it starts a process; a question on
an open client has QUERY_TIMEOUT, so two rounds fit in FRESH. Never
through runuser: its PAM session writes two lines to the journal at each
call. MariaDB answers root on its socket; psql runs as the postgres
user, set by the child process itself.
"""

import os
import select
import socket
import struct
import subprocess
import time
from collections.abc import Callable

from keel.system import dbpostgres

SLOW = "slow: "
START_TIMEOUT = 2.5
# a question on an open client takes milliseconds; one round with no
# answer and the next round still land within FRESH (3 s)
QUERY_TIMEOUT = 0.8
POSTGRES_USER = "postgres"
MARKER = "keel-round-{n}"
MAX_READ = 4096
QUERIES = {
    # with the server's own socket, which psql found through the cluster
    # (pg_wrapper): its port can be another than 5432
    "postgresql": "SELECT pg_is_in_recovery(), current_setting('port'),"
                  " split_part(current_setting('unix_socket_directories'),"
                  " ',', 1);",
    "mariadb": "SELECT @@global.read_only;",
}
WRITABLE = {"postgresql": "f", "mariadb": "0"}
# the server's socket until the first answer names it
PG_SOCKET = "/var/run/postgresql/.s.PGSQL.5432"
PG_SOCKET_AT = "{directory}/.s.PGSQL.{port}"
# PostgreSQL's SSLRequest: a backend answers it with one byte, S or N
SSL_REQUEST = struct.pack("!II", 8, 80877103)


def pg_accepts(path: str, timeout: float) -> str:
    """Why the PostgreSQL server takes no new connection now, or ''. An
    open client still answers when the postmaster is stopped or hung, and
    the application, which connects again, does not: so each round also
    sends an SSLRequest to the socket and waits for its one byte, which a
    backend the postmaster started gives. Nothing is logged by the server
    for it. A timeout starts with SLOW."""
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn.settimeout(timeout)
    try:
        conn.connect(path)
        conn.sendall(SSL_REQUEST)
        reply = conn.recv(1)
    except TimeoutError:
        return f"{SLOW}the database took no new connection within {timeout} s"
    except OSError as e:
        return f"the database takes no new connection: {e.strerror or e}"
    finally:
        conn.close()
    if reply not in (b"S", b"N"):
        return "the database takes no new connection"
    return ""


def argv_of(engine: str) -> tuple[tuple[str, ...], dict]:
    """The client's command and the options of its process"""
    if engine == "postgresql":
        return (dbpostgres.QUIET_CLIENT[len(dbpostgres.AS_POSTGRES):],
                {"user": POSTGRES_USER, "cwd": "/"})
    # --unbuffered: each result is written at once, not when the pipe's
    # buffer fills
    return (("mariadb", "--batch", "--skip-column-names", "--unbuffered"),
            {})


class Session:
    """One open client of `engine`; ask() gives why it does not accept
    writes now, or ''"""

    def __init__(self, engine: str, popen: Callable = subprocess.Popen,
                 clock: Callable[[], float] = time.monotonic,
                 start_timeout: float = START_TIMEOUT,
                 query_timeout: float = QUERY_TIMEOUT,
                 accepts: Callable[[float], str] | None = None):
        self.engine = engine if engine in QUERIES else "mariadb"
        self.popen = popen
        self.clock = clock
        self.start_timeout = start_timeout
        self.query_timeout = query_timeout
        self.process = None
        self.buffer = b""
        self.round = 0
        if accepts is None and self.engine == "postgresql":
            accepts = lambda limit: pg_accepts(self.socket, limit)  # noqa
        self.socket = PG_SOCKET
        self.accepts = accepts

    def ask(self) -> str:
        found = self._asked()
        if found or self.accepts is None:
            return found
        return self.accepts(self.query_timeout)

    def _asked(self) -> str:
        fresh = self.process is None
        found = self._once()
        if found is not None:
            return found
        # the client ended: one new client in the same round, unless the
        # one that ended was new already
        self.close()
        if fresh:
            return "the database did not answer"
        found = self._once()
        if found is None:
            self.close()
            return "the database did not answer"
        return found

    def _once(self) -> str | None:
        """The answer of this round; None when the client ended"""
        limit = self.query_timeout
        if self.process is None:
            argv, options = argv_of(self.engine)
            try:
                self.process = self.popen(
                    list(argv), stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    **options)
            except OSError as e:
                self.process = None
                return f"the database client could not start: {e}"
            self.buffer = b""
            limit = self.start_timeout
        self.round += 1
        marker = MARKER.format(n=self.round)
        try:
            self.process.stdin.write(
                f"{QUERIES[self.engine]}\nSELECT '{marker}';\n".encode())
            self.process.stdin.flush()
        except (OSError, ValueError):
            return None
        lines = self._until(marker, self.clock() + limit)
        if lines is None:
            return None
        if lines is False:
            self.close()
            return (f"{SLOW}the database client gave no answer within"
                    f" {limit} s")
        fields = next((one for one in reversed(lines) if one), "").split("\t")
        answer = fields[0].strip()
        if len(fields) == 3 and fields[1].strip().isdigit() and \
                fields[2].strip().startswith("/"):
            self.socket = PG_SOCKET_AT.format(directory=fields[2].strip(),
                                              port=fields[1].strip())
        if answer != WRITABLE[self.engine]:
            return "the database is read only"
        return ""

    def _until(self, marker: str, deadline: float):
        """The lines before `marker`; None at the end of the client's
        output, False at the deadline"""
        found: list[str] = []
        stream = self.process.stdout
        while True:
            while b"\n" in self.buffer:
                line, self.buffer = self.buffer.split(b"\n", 1)
                text = line.decode(errors="replace").strip()
                if text == marker:
                    return found
                found.append(text)
            left = deadline - self.clock()
            if left <= 0:
                return False
            ready, _, _ = select.select([stream], [], [], left)
            if not ready:
                return False
            chunk = os.read(stream.fileno(), MAX_READ)
            if not chunk:
                return None
            self.buffer += chunk

    def close(self) -> None:
        if self.process is None:
            return
        try:
            self.process.kill()
            self.process.wait(timeout=1)
        except (OSError, subprocess.TimeoutExpired):
            pass
        for stream in (self.process.stdin, self.process.stdout):
            try:
                stream.close()
            except (OSError, AttributeError):
                pass
        self.process = None


class Sessions:
    """A Session per engine, made when first asked"""

    def __init__(self, make: Callable[[str], Session] = Session):
        self.make = make
        self.open: dict[str, Session] = {}

    def __call__(self, engine: str) -> str:
        if engine not in self.open:
            self.open[engine] = self.make(engine)
        return self.open[engine].ask()
