# Copyright (c) 2026 KeelLinux maintainers
"""A PostgreSQL database that Patroni elects: observe and plan (0101)

Selected per database by `database.server.replication.manager: patroni`
(keel.spec.validate_patroni). On such a node keel's own pair code does
nothing for PostgreSQL: keel.system.dbstate observes no server, so no
role converge, no follow, no watch of the synchronous line and no claim
runs for it. Patroni does them. What keel does, each apply:

- refuses while Debian's `patroni` or `python3-etcd` is missing: apt
  does not install `python3-etcd` with `patroni`, and without it Patroni
  has no etcd store (the real test of 0101);
- refuses while a secret of the spec cannot be read, or the client
  certificate of Patroni for etcd is missing;
- stops Debian's own cluster `17/main` and sets it to `disabled`, since
  Patroni's server takes the same port, but only while it holds no
  database beyond the three of initdb; else it refuses. Its data stays;
- with a VIP, sets net.ipv6.ip_nonlocal_bind, so each copy's server
  binds the VIP before it carries it (as on a keel pair);
- writes a drop-in for `patroni@.service`: Restart=always, after wg0.
  Debian's unit does not restart Patroni, and Patroni exits when no etcd
  member answers at its start;
- writes /etc/patroni/<scope>.yml (keel.system.patroniconf), 0600, owned
  by postgres, and starts `patroni@<scope>`, or reloads it when the file
  changed. Patroni takes a change of `bootstrap.dcs` only when it makes
  the cluster; later changes go through `patronictl edit-config`;
- on a VM, loads softdog and gives /dev/watchdog to postgres, so that
  Patroni can arm it; in a container, nothing (0101, "Form A");
- makes /run/keel/patroni for the callback of a role change
  (keel.system.patronirole) and /var/lib/keel/database, the condition of
  keel-database-watch.timer.

Nothing here runs a command: it reads files, and keel.system.effects acts.
"""

import os
import subprocess
from dataclasses import dataclass, field

from keel.spec.errors import SpecError
from keel.spec.secretstore import resolve_secret
from keel.spec.validate_patroni import PATRONI, manager
from keel.system import dbpostgres
from keel.system import patroniconf as conf
from keel.system.actions import (
    Attempt,
    EnsurePatroniCert,
    MakeDir,
    Note,
    Refuse,
    Run,
    Step,
    WriteFile,
)

FIELD = "database.server.replication.patroni"
PATRONI_BIN = "usr/bin/patroni"
ETCD_MODULE = "usr/lib/python3/dist-packages/etcd/__init__.py"
MAIN_START = f"etc/postgresql/{conf.PG_VERSION}/main/start.conf"
SOFTDOG_LOAD = "etc/modules-load.d/keel-softdog.conf"
WATCHDOG_RULE = "etc/udev/rules.d/61-keel-watchdog.rules"
TMPFILES = "etc/tmpfiles.d/keel-patroni.conf"
DROP_IN = "etc/systemd/system/patroni@.service.d/keel.conf"
# Debian's unit has Restart=no, and Patroni exits when no etcd member
# answers at its start: in the real test a copy that booted before its
# tunnel stayed down for good
DROP_IN_TEXT = ("# Written by keel (decision 0101)\n[Unit]\n"
                "After=wg-quick@wg0.service network-online.target\n"
                "Wants=network-online.target\n\n[Service]\n"
                "Restart=always\nRestartSec=5s\n")
STATE_DIR = "var/lib/keel/database"
SOFTDOG_LOADED = "sys/module/softdog"
MAIN_BASE = f"var/lib/postgresql/{conf.PG_VERSION}/main/base"
# template0, template1 and postgres: a cluster that initdb made and
# nobody used
EMPTY_CLUSTER = 3
SOFTDOG_TEXT = "# Written by keel (decision 0101): Patroni's watchdog\nsoftdog\n"
WATCHDOG_TEXT = ('# Written by keel (decision 0101): Patroni arms the'
                 ' watchdog as postgres\nKERNEL=="watchdog", OWNER="postgres",'
                 ' GROUP="postgres", MODE="0600"\n')
TMPFILES_TEXT = ("# Written by keel (decision 0101): the role of a Patroni"
                 f" copy, from its callback\nd /{conf.ROLE_DIR} 0750 postgres"
                 " postgres -\n")


@dataclass(frozen=True)
class PatroniState:
    """What the plan of a Patroni database depends on"""

    patroni: dict
    listen: tuple[str, ...]
    installed: bool
    container: bool
    current: str | None
    drop_in: str | None
    main_start: str | None
    enabled: bool
    cert_present: bool
    nonlocal_bind: str | None = None
    # the paths of PRESENT_PATHS that exist, and the text of WATCHED
    present: frozenset = frozenset()
    files: dict = field(default_factory=dict)
    # the databases in Debian's cluster 17/main, by their directories
    main_databases: int = 0
    replication_password: str | None = None
    etcd_password: str | None = None
    problem: str = ""
    # the certificate is due for renewal, or was asked with another
    # password (keel.system.patronicert)
    cert_due: bool = False


def patroni_spec(doc: dict) -> dict | None:
    """The patroni mapping of a description, or None when keel manages"""
    server = (doc.get("database") or {}).get("server") or {}
    if manager(server) != PATRONI:
        return None
    return dict((server.get("replication") or {}).get(PATRONI) or {})


def in_container() -> bool:
    """systemd-detect-virt --container: 0 in a container"""
    try:
        return subprocess.run(["systemd-detect-virt", "--container",
                               "--quiet"], timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return True  # unknown: never arm a watchdog that can reset a host


def _read(root: str, path: str) -> str | None:
    try:
        with open(os.path.join(root, path)) as fob:
            return fob.read()
    except OSError:
        return None


def _count(root: str, path: str) -> int:
    try:
        return len(os.listdir(os.path.join(root, path)))
    except OSError:
        return 0


def observe_patroni(root: str, doc: dict,
                    container: bool | None = None) -> PatroniState | None:
    patroni = patroni_spec(doc)
    if patroni is None:
        return None
    server = doc["database"]["server"]
    scope = str(patroni.get("scope"))
    exists = lambda path: os.path.exists(os.path.join(root, path))  # noqa
    found = {}
    problem = ""
    for name, ref in (("replication_password",
                       server["replication"].get("secret")),
                      ("etcd_password", (patroni.get("etcd") or {}
                                         ).get("secret"))):
        try:
            found[name] = resolve_secret(ref)
        except (SpecError, KeyError, TypeError, AttributeError) as e:
            problem = f"a secret cannot be read: {e}"
    cert_due = False
    if not problem and found.get("etcd_password"):
        from datetime import datetime, timezone
        from keel.system import patronicert
        try:
            cert_due = patronicert.due(root, patroni,
                                       str(found["etcd_password"]),
                                       datetime.now(timezone.utc))
        except (KeyError, TypeError, StopIteration):
            cert_due = True
    return PatroniState(
        patroni=patroni,
        listen=tuple(str(one) for one in server.get("listen") or ()),
        installed=exists(PATRONI_BIN) and exists(ETCD_MODULE),
        container=in_container() if container is None else container,
        current=_read(root, conf.config_path(scope)),
        drop_in=_read(root, DROP_IN),
        nonlocal_bind=_read(root, dbpostgres.NONLOCAL_BIND_LIVE),
        present=frozenset(path for path in (STATE_DIR, conf.ROLE_DIR,
                                            SOFTDOG_LOADED) if exists(path)),
        files={path: _read(root, path)
               for path in (TMPFILES, SOFTDOG_LOAD, WATCHDOG_RULE)},
        main_databases=_count(root, MAIN_BASE),
        main_start=_read(root, MAIN_START),
        enabled=exists("etc/systemd/system/multi-user.target.wants/"
                       f"patroni@{scope}.service"),
        cert_present=exists(conf.client_cert(scope).lstrip("/"))
        and exists(conf.client_key(scope).lstrip("/")),
        problem=problem, cert_due=cert_due, **found)


def plan_patroni(state: PatroniState | None,
                 spec: str | None = None) -> list[Step]:
    if state is None:
        return []
    refusal = _refusal(state)
    if refusal:
        return [Step(FIELD, (Refuse(refusal),))]
    scope = str(state.patroni["scope"])
    unit = f"patroni@{scope}.service"
    text = conf.render(state.patroni, str(state.replication_password),
                       str(state.etcd_password), state.container,
                       list(state.listen))
    have = state.present
    actions: list = []
    if STATE_DIR not in have:
        actions.append(MakeDir(STATE_DIR, 0o700, None, f"make /{STATE_DIR}"))
    if state.files.get(TMPFILES) != TMPFILES_TEXT:
        actions.append(WriteFile(TMPFILES, TMPFILES_TEXT, 0o644, None,
                                 f"write /{TMPFILES}"))
    if conf.ROLE_DIR not in have:
        actions.append(MakeDir(conf.ROLE_DIR, 0o750, "postgres",
                               f"make /{conf.ROLE_DIR} for Patroni's"
                               " callback"))
    if not state.cert_present or state.cert_due:
        # before the file that names it: Patroni starts with it
        actions.append(EnsurePatroniCert(scope, spec))
    actions += _main_cluster(state)
    if not state.container:
        actions += _watchdog(state)
    if state.patroni.get("vip") and \
            (state.nonlocal_bind or "").strip() != "1":
        actions += [
            WriteFile(dbpostgres.SYSCTL, dbpostgres.sysctl_text(), 0o644,
                      None, f"write /{dbpostgres.SYSCTL}: each copy binds"
                      " the VIP"),
            Run(("sysctl", "-q", "-w", f"{dbpostgres.NONLOCAL_BIND}=1"),
                "let the server bind the VIP before it carries it"),
        ]
    if state.drop_in != DROP_IN_TEXT:
        actions += [
            WriteFile(DROP_IN, DROP_IN_TEXT, 0o644, None,
                      f"write /{DROP_IN}: Patroni restarts after a failure"),
            Run(("systemctl", "daemon-reload"), "reload systemd's units"),
        ]
    changed = state.current != text
    if changed:
        actions.append(WriteFile(conf.config_path(scope), text, 0o600,
                                 "postgres",
                                 f"write /{conf.config_path(scope)}"))
    if not state.enabled:
        actions.append(Run(("systemctl", "enable", "--now", unit),
                           f"start {unit}"))
    elif changed:
        actions.append(Run(("systemctl", "reload", unit),
                           f"reload {unit}: its file changed"))
    else:
        actions.append(Note(f"unchanged ({unit} runs with keel's file)"))
    return [Step(FIELD, tuple(actions))]


def _watchdog(state: PatroniState) -> list:
    """softdog and /dev/watchdog for postgres, on a VM; only what differs"""
    actions: list = []
    for path, text in ((SOFTDOG_LOAD, SOFTDOG_TEXT),
                       (WATCHDOG_RULE, WATCHDOG_TEXT)):
        if state.files.get(path) != text:
            actions.append(WriteFile(path, text, 0o644, None,
                                     f"write /{path}"))
    if SOFTDOG_LOADED not in state.present:
        actions += [
            Run(("modprobe", "softdog"), "load softdog for Patroni"),
            Run(("udevadm", "trigger", "--subsystem-match=watchdog"),
                "give /dev/watchdog to postgres"),
        ]
    return actions


def _refusal(state: PatroniState) -> str:
    if not state.installed:
        return ("Patroni is not installed: apt-get install patroni"
                " python3-etcd (apt does not install python3-etcd with"
                " patroni, and Patroni then has no etcd store)")
    if state.problem:
        return state.problem
    if (state.main_start or "").strip() not in ("", "disabled") and \
            state.main_databases > EMPTY_CLUSTER:
        return (f"Debian's cluster {conf.PG_VERSION}/main holds databases:"
                " keel does not stop it for Patroni. Move its data first"
                " (decision 0101, work item 5), or set its start.conf to"
                " disabled and stop pg_receivewal@17-main yourself")
    return ""


def _main_cluster(state: PatroniState) -> list:
    """Debian's cluster 17/main off for good, its data kept"""
    if state.main_start is None or state.main_start.strip() == "disabled":
        return []
    return [
        Attempt(("pg_ctlcluster", conf.PG_VERSION, "main", "stop"),
                "stop Debian's cluster 17/main: Patroni's server takes its"
                " port", "it was not running"),
        # the image's WAL archive of 17/main goes on after its cluster
        # stops, and then streams from Patroni's server on the same port
        Attempt(("systemctl", "stop", f"pg_receivewal@{conf.PG_VERSION}"
                 "-main.service"),
                "stop the WAL archive of Debian's cluster 17/main",
                "it was not running"),
        WriteFile(MAIN_START, "disabled\n", 0o644, "postgres",
                  f"write /{MAIN_START}: the cluster stays off, its data"
                  " stays"),
    ]
