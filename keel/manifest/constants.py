# Copyright (c) 2026 KeelLinux maintainers
"""The vocabulary of the appliance manifest, version 1

Every word a field may take is listed here once, in the order the
format (docs/manifest.md, and docs/manifest-v1.md in the handbook) lists
it, since the messages name the choices in that order.
"""

import re

from keel.constants import MANIFEST_KINDS

MANIFEST_VERSION = 1

OVERLAY, APPLIANCE = MANIFEST_KINDS
KINDS = MANIFEST_KINDS
DIRS = {OVERLAY: "overlays", APPLIANCE: "appliances"}
SHARE_DIR = "usr/share/keel"
SUFFIX = ".yaml"

CORE = "core"
NO_BASE = "none"

MODES = ("simple", "cloud_simple", "cloud_advanced")
MODE_TITLES = {
    "simple": "simple",
    "cloud_simple": "cloud simple",
    "cloud_advanced": "cloud advanced",
}
ENABLED = "enabled"
DISABLED = "disabled"
ASK = "ask"
STATES = (ENABLED, DISABLED, ASK)

ENGINES = ("mariadb", "postgresql", "redis", "opensearch", "elasticsearch",
           "s3")
# "dump (the engine's own dump ...)": the engines whose own tool writes
# one, mariadb-dump and pg_dump. The conservative reading: a new engine
# joins this list by a keel release, not by an overlay's say-so.
DUMP_ENGINES = ("mariadb", "postgresql")
REPLICATION = ("native", "none")
BACKUP = ("dump", "files", "none")

EXPOSE = ("access", "loopback", "mesh", "public")
LOOPBACK = "loopback"
PROTOCOLS = ("tcp", "udp")
LOOPBACK_LITERALS = ("::1", "127.0.0.1")

CHECK_TYPES = ("http", "tcp", "protocol", "command")
CHECK_ADDRESSES = ("loopback", "mesh")
MONIT_PROTOCOLS = ("mysql", "pgsql", "redis", "ssh", "smtp")
ON_FAILURE = ("restart", "alert")
RESTART = "restart"
NEVER = "never"
DEFAULT_RESTART = {"attempts": 3, "within_cycles": 5}
DEFAULT_EVERY = 1
MIN_STATUS = 100
MAX_STATUS = 599

GENERATE = ("allowed", "required", "never")
SHARED_GENERATE = ("allowed", "required")
OPTION_TYPES = ("string", "integer", "boolean", "enum")
PLACEMENTS = ("embedded", "discovered", "none")
EMBEDDED = "embedded"
PHP = "php"

HOOK_DIR = "/usr/lib/inithooks/firstboot.d/"
UNIT_DIRS = ("/usr/lib/systemd/system", "/lib/systemd/system",
             "/etc/systemd/system")
# systemd's sysv generator makes a unit of an init script at boot, which
# is all shellinabox, Core's web shell, ships in trixie
INIT_DIR = "/etc/init.d"
UNIT_SUFFIX = ".service"
NEVER_REPLICATED = ("/etc", "/usr", "/tmp", "/var/tmp", "/var/cache",
                    "/var/log", "/run")

# Every pattern ends in \Z, never $, and is applied with fullmatch: `$`
# also matches before a trailing newline, so "core\n" would pass as core.
MAX_NAME = 32
NAME_RE = re.compile(r"[a-z][a-z0-9-]*\Z")
NAME_TEXT = "[a-z][a-z0-9-]*"
ITEM_RE = re.compile(r"[a-z][a-z0-9_-]*\Z")
ITEM_TEXT = "[a-z][a-z0-9_-]*"
VAR_RE = re.compile(r"[a-z][a-z0-9_]*\Z")
VAR_TEXT = "[a-z][a-z0-9_]*"
# systemd.unit(5): ASCII letters, digits, ":", "-", "_", "." and "\", at
# most one "@" before the suffix of a template or an instance, and at
# most 255 characters in all; never "/", so a unit name is one file name
# inside systemd's directories and cannot climb out of them
UNIT_RE = re.compile(r"[A-Za-z0-9:_.\\-]+(@[A-Za-z0-9:_.\\-]*)?\.service\Z")
MAX_UNIT = 255
# Debian's relations, then a version as dpkg --compare-versions reads it
CONSTRAINT_RE = re.compile(
    r"(<<|<=|=|>=|>>) ?([0-9]+:)?[0-9][A-Za-z0-9.+~-]*\Z")
TIMESPAN_RE = re.compile(r"[1-9][0-9]*(s|min|h|d|w)\Z")
SIZE_RE = re.compile(r"[1-9][0-9]*[kKmMgG]?\Z")

COMMON_KEYS = ("manifest_version", "kind", "name", "title", "summary")
OVERLAY_KEYS = ("requires", "provides", "processes", "checks", "data",
                "secrets", "hooks", "screen")
APP_SECTIONS = ("services", "state", "workers", "web")
# `modes` and `witness` (decision 0076): the installation modes the
# appliance may be installed in, all three when it says nothing, and
# whether it may be the cloud advanced witness, which only Core may be
# `refuses` (keel-opencloud#12): the overlays a base carries that the
# appliance does not work with; they are disabled in every mode
APPLIANCE_KEYS = ("base", "overlays", "processes", "checks", "secrets",
                  "options", "hooks") + APP_SECTIONS + ("modes", "witness",
                                                        "refuses")
WITNESS_MODE = "cloud_advanced"
KIND_KEYS = {OVERLAY: OVERLAY_KEYS, APPLIANCE: APPLIANCE_KEYS}
HOOK_KEYS = {OVERLAY: ("first_boot", "state"),
             APPLIANCE: ("first_boot", "migrate")}
# hooks.state of an overlay (keel#62): the hook apply runs with enabled or
# disabled, always at this path, and how long it may take
STATE_HOOK = "/usr/lib/keel/overlays/{name}/state"
STATE_HOOK_KEYS = ("path", "timeout")
STATE_TIMEOUT_DEFAULT = 120
STATE_TIMEOUT_MAX = 600
MIGRATE = "migrate"
