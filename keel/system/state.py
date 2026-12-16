# Copyright (c) 2026 KeelLinux maintainers
"""What the planners look at, read once from the root

The only reads of apply --system happen here, through keel.inspect.tree,
so the planners are pure functions of a SystemState. Commands are looked
up and `locale -a` is run only when the root is the live system: a
scratch tree has no locale archive of its own to ask.
"""

import base64
import os
import shutil
import socket
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone

from keel.inspect import constants as paths
from keel.inspect.accounts import home_of, passwd_entries
from keel.inspect.tree import File, Tree
from keel.system.appstate import ApplianceState, observe_appliance
from keel.system.dbpatroni import PatroniState, observe_patroni
from keel.system.dbstate import DatabaseState, observe_database
from keel.system.mail import MailState, observe_mail
from keel.system.monstate import MonitorState, observe_monitor
from keel.system.netstate import NetworkState, observe_network
from keel.system.objectstore import StoreState, observe_store
from keel.system.accstate import AccessState, observe_access
from keel.system.ovstate import OverlayState, observe_overlay
from keel.system.observerrole import ObserverState, observe_observer
from keel.system.trusted import TrustedState, observe_trusted

LOCALE_GEN = "etc/locale.gen"
MAILNAME = "etc/mailname"
POSTFIX_MAIN = "etc/postfix/main.cf"
ACME_WRAPPER = "usr/lib/confconsole/plugins.d/Lets_Encrypt/dehydrated-wrapper"
# inithooks' init fence: ports 80 and 443 answer its page for traffic from
# outside until keel-init is finished (keel#320)
FENCE_UNIT = "turnkey-init-fence.service"
FENCE_PROBE_TIMEOUT = 10
# dehydrated 0.7.2's names for its CAs, and the one it uses when none is set
ACME_CAS = {
    "letsencrypt": "https://acme-v02.api.letsencrypt.org/directory",
    "letsencrypt-test":
        "https://acme-staging-v02.api.letsencrypt.org/directory",
    "zerossl": "https://acme.zerossl.com/v2/DV90",
    "buypass": "https://api.buypass.com/acme/directory",
    "buypass-test": "https://api.test4.buypass.no/acme/directory",
    "google": "https://dv.acme-v02.api.pki.goog/directory",
    "google-test": "https://dv.acme-v02.test-api.pki.goog/directory",
}
ACME_DEFAULT_CA = "letsencrypt"
# the account dehydrated moves to the v02 directory for Let's Encrypt
ACME_OLD_CAS = {
    ACME_CAS["letsencrypt"]: "https://acme-v01.api.letsencrypt.org/directory",
}
ACME_BASEDIR = "/var/lib/dehydrated"
# the units tls.acme restarts when it gives a certificate back, where present
SERVICE_UNIT_DIRS = ("etc/systemd/system", "usr/lib/systemd/system",
                     "lib/systemd/system")
TLS_SERVICES = ("nginx.service", "apache2.service", "lighttpd.service",
                "tomcat10.service", "tomcat11.service", "webmin.service")
KEYS_UNDER_HOME = ".ssh/authorized_keys"
LOCALE_LIST = ("locale", "-a")
COMMANDS = (
    "useradd", "usermod", "timedatectl", "locale-gen", "localedef", "newaliases",
    "hostnamectl", "hostname", "systemctl", "ifup", "ifdown", "ip",
    "systemd-run", "monit", "wg", "wg-quick", "cscli", "nft", "nginx",
    "postmap",
)


@dataclass(frozen=True)
class SystemState:
    root: str
    live: bool
    passwd: File
    group: File
    hosts: File
    key_files: dict[str, File]
    timezone: File
    localtime_target: str | None
    default_locale: File
    locale_gen: File
    generated: tuple[str, ...] | None
    available: frozenset[str]
    database: DatabaseState | None = None
    patroni: PatroniState | None = None
    aliases: File | None = None
    cron_apt_config: File | None = None
    hostname: File | None = None
    mailname: File | None = None
    postfix_main: File | None = None
    kernel_hostname: str | None = None
    tls_cert: File | None = None
    acme_domains: File | None = None
    acme_account: bool = False
    acme_wrapper: bool = False
    # confconsole's renewal job: None when it is not there, else whether
    # it is executable (its auto-renew toggle; keel#356)
    acme_renewal_job: bool | None = None
    # the VIP's role here, from the newest claim (keel.system.dbpair); a
    # replica gets its certificate from the primary (0045, section 12)
    pair_role: str | None = None
    init_fence: bool = False
    now: datetime | None = None
    service_units: frozenset[str] = frozenset()
    network: NetworkState | None = None
    monitor: MonitorState | None = None
    overlay: OverlayState | None = None
    access: AccessState | None = None
    appliance: ApplianceState | None = None
    trusted: TrustedState | None = None
    store: StoreState | None = None
    observer: ObserverState | None = None
    mail: MailState | None = None


def observe(root: str, doc: dict, start: bool = False,
            spec: str | None = None) -> SystemState:
    """Read everything the plan for `doc` depends on under `root`

    `start` lets the observation start the database server the plan
    converges, when it is stopped: a run that will change the machine
    passes it, a dry run does not (keel.system.dbready). `spec` is the
    spec's path, for a paired database node that speaks on the members'
    channel (keel.system.dbstate).
    """
    tree = Tree(root)
    live = tree.root == paths.ROOT_DEFAULT
    passwd = tree.read(paths.PASSWD)
    entries = passwd_entries(passwd)
    key_files = {
        str(name): tree.read(keys_path(str(name), entries))
        for name in (doc.get("users") or {})
    }
    return SystemState(
        root=tree.root,
        live=live,
        passwd=passwd,
        group=tree.read(paths.GROUP),
        hosts=tree.read(paths.HOSTS),
        key_files=key_files,
        timezone=tree.read(paths.TIMEZONE),
        localtime_target=tree.readlink(paths.LOCALTIME),
        default_locale=tree.read(paths.DEFAULT_LOCALE),
        locale_gen=tree.read(LOCALE_GEN),
        generated=generated_locales() if live else None,
        available=frozenset(
            name for name in COMMANDS if shutil.which(name)
        ) if live else frozenset(),
        database=observe_database(root, doc, start, spec),
        patroni=observe_patroni(root, doc, None if live else True),
        aliases=tree.read(paths.ALIASES),
        cron_apt_config=tree.read(paths.CRON_APT_CONFIG),
        hostname=tree.read(paths.HOSTNAME),
        mailname=tree.read(MAILNAME),
        postfix_main=tree.read(POSTFIX_MAIN),
        kernel_hostname=socket.gethostname() if live else None,
        tls_cert=tree.read(paths.TLS_CERT),
        acme_domains=tree.read(paths.DEHYDRATED_DOMAINS),
        acme_account=acme_account(tree),
        acme_wrapper=tree.exists(ACME_WRAPPER),
        acme_renewal_job=renewal_job(root),
        pair_role=pair_role(root, doc),
        init_fence=init_fence_up(live),
        now=datetime.now(timezone.utc),
        service_units=frozenset(
            unit for unit in TLS_SERVICES
            if any(tree.exists(f"{d}/{unit}") for d in SERVICE_UNIT_DIRS)
        ),
        network=observe_network(root, doc),
        monitor=observe_monitor(root, doc),
        overlay=observe_overlay(root, doc),
        access=observe_access(root, doc),
        appliance=observe_appliance(root, doc, start, spec),
        trusted=observe_trusted(root),
        store=observe_store(root, doc, live),
        observer=observe_observer(root),
        mail=observe_mail(root, doc),
    )


def keys_path(name: str, entries: dict) -> str:
    """The authorized_keys path of a user, relative to the root"""
    home = home_of(name, entries).strip("/")
    return f"{home}/{KEYS_UNDER_HOME}"


def generated_locales() -> tuple[str, ...] | None:
    """What `locale -a` lists, or None when it cannot be asked"""
    try:
        out = subprocess.run(
            list(LOCALE_LIST), capture_output=True, text=True, check=False,
        )
    except OSError:
        return None
    if out.returncode != 0:
        return None
    return tuple(out.stdout.split())


def account_hash(ca_url: str) -> str:
    """dehydrated's name for a CA's account: `echo "$CA" | urlbase64`"""
    encoded = base64.b64encode(f"{ca_url}\n".encode()).decode()
    return encoded.rstrip("=").replace("+", "-").replace("/", "_")


def renewal_job(root: str) -> bool | None:
    """Whether confconsole's renewal job is there and executable"""
    from keel.system.tls import CRON
    try:
        mode = os.stat(os.path.join(root, CRON)).st_mode
    except OSError:
        return None
    return bool(mode & 0o111)


def pair_role(root: str, doc: dict) -> str | None:
    """The VIP's role on this node, or None: no VIP, or no claim yet"""
    from keel.system import dbpair
    try:
        found = dbpair.observe_pair(root, doc)
    except (ValueError, OSError):
        return None
    return found.role if found is not None else None


def acme_account(tree: Tree) -> bool:
    """Whether an account is registered with the CA the config names

    An account for another CA (staging, or one the machine used before) is
    not consent for this one. The account key is never read, only whether
    dehydrated's registration record exists.
    """
    config = tree.read(paths.DEHYDRATED_CONFIG).assignments()
    ca = config.get("CA", ACME_DEFAULT_CA)
    url = ACME_CAS.get(ca, ca)
    basedir = config.get("BASEDIR", ACME_BASEDIR).strip("/")
    candidates = [url] + ([ACME_OLD_CAS[url]] if url in ACME_OLD_CAS else [])
    return any(
        tree.exists(f"{basedir}/accounts/{account_hash(one)}"
                    "/registration_info.json")
        for one in candidates
    )


def init_fence_up(live: bool) -> bool:
    """Whether the init fence is active; only the live system has one

    A machine without systemctl, or one that does not answer, has no
    fence that keel can see: the request then goes on, as before.
    """
    if not live:
        return False
    try:
        done = subprocess.run(
            ["systemctl", "--quiet", "is-active", FENCE_UNIT],
            check=False, timeout=FENCE_PROBE_TIMEOUT,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.returncode == 0
