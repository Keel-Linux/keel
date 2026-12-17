# Copyright (c) 2026 KeelLinux maintainers
"""What Postfix holds for the mail section; pure

Handbook decision 0092 and its amendment of 2026-12-16. `wanted()` gives
the main.cf values and `files()` the lookup tables for a relay, or for
`skip`; `with_values()` edits main.cf by key, never by a pattern, and
keeps every other line and comment as it is. apply (keel.system.mail),
`keel mail adopt` and inspect (keel.inspect.mail) use the same names, so
apply, adopt and diff cannot disagree about what a relay looks like.
"""

import re

from keel.spec.validate_mail import SMTPS_PORT, port_of, tls_of

MAIN_CF = "etc/postfix/main.cf"
PASSWD_MAP = "etc/postfix/keel_relay_passwd"
SENDER_MAP = "etc/postfix/keel_sender_canonical"
FROM_CHECKS = "etc/postfix/keel_from_header"
# what confconsole's mail_relay.sh wrote before 0092 was built
OLD_PASSWD_MAP = "etc/postfix/sasl_passwd"
CA_FILE = "/etc/ssl/certs/ca-certificates.crt"
# the Postfix level for each tls value: `secure` checks the name against
# the certificate and trusts no name from DNS, `verify` would (0092)
POSTFIX_LEVELS = {"verify": "secure", "encrypt": "encrypt", "may": "may"}
SPEC_LEVELS = {"secure": "verify", "verify": "verify", "encrypt": "encrypt",
               "may": "may"}
# a copy of each bounce to postmaster, an alias of root (amendment 5.4);
# with a relay, no copy of the bounces (keel#463): root goes on to
# security.alerts through the relay, and a relay that refuses that address
# makes a new bounce of each copy
NOTIFY_CLASSES = "bounce, resource, software"
RELAY_NOTIFY_CLASSES = "resource, software"
# the senders of Postfix itself (keel#463): a failed notice from
# double-bounce is discarded, and that stops a loop; rewritten, it is a
# normal message whose failure makes new bounces. A canonical table has no
# DUNNO, so each one maps to itself
OWN_SENDERS = ("double-bounce", "mailer-daemon")
RELAY_SETTINGS = (
    "relayhost", "smtp_sasl_auth_enable", "smtp_sasl_password_maps",
    "smtp_sasl_security_options", "smtp_sasl_tls_security_options",
    "smtp_tls_security_level", "smtp_tls_wrappermode", "smtp_tls_CAfile",
    "sender_canonical_maps", "sender_canonical_classes",
    "smtp_header_checks", "notify_classes", "myhostname", "myorigin",
    # a policy table could lower the TLS of the relay again
    "smtp_tls_policy_maps",
    # generic maps rewrite the recipients too: a catch-all sends each
    # message to the send_as mailbox (field report, 2026-12-16), so one set
    # by hand is removed; the sender rewrite is sender_canonical_maps
    "smtp_generic_maps",
)
DIRECT_LEVEL = "may"
MAP_MODE = 0o600
TABLE_MODE = 0o644
ERE_SPECIAL = set(".^$*+?()[]{}|\\")
HEADER = "# keel: written by keel spec apply from the mail section (0092)\n"


def origin(doc: dict) -> str | None:
    """The FQDN the mail of this node carries: instance.fqdn, else a
    dotted app.domain, else None (the host name stays as it is)"""
    fqdn = (doc.get("instance") or {}).get("fqdn")
    if fqdn:
        return str(fqdn).rstrip(".")
    domain = str((doc.get("app") or {}).get("domain") or "").rstrip(".")
    return domain if "." in domain else None


def wanted(relay, doc: dict) -> dict[str, str | None]:
    """Each setting keel owns, None for one that must be absent"""
    values: dict[str, str | None] = {key: None for key in RELAY_SETTINGS}
    values["notify_classes"] = NOTIFY_CLASSES
    name = origin(doc)
    if name:
        values["myhostname"] = name
        values["myorigin"] = "$myhostname"
    else:
        del values["myhostname"], values["myorigin"]
    if not isinstance(relay, dict):
        values["smtp_tls_security_level"] = DIRECT_LEVEL
        return values
    port, tls = port_of(relay), tls_of(relay)
    values["notify_classes"] = RELAY_NOTIFY_CLASSES
    values["relayhost"] = relayhost(relay)
    values["smtp_tls_security_level"] = POSTFIX_LEVELS[tls]
    if port == SMTPS_PORT:
        values["smtp_tls_wrappermode"] = "yes"
    if tls == "verify":
        values["smtp_tls_CAfile"] = CA_FILE
    if "user" in relay:
        values.update({
            "smtp_sasl_auth_enable": "yes",
            "smtp_sasl_password_maps": f"hash:/{PASSWD_MAP}",
            "smtp_sasl_security_options": "noanonymous",
            "smtp_sasl_tls_security_options": "noanonymous",
        })
    if relay.get("send_as"):
        values.update({
            "sender_canonical_maps": f"regexp:/{SENDER_MAP}",
            "sender_canonical_classes": "envelope_sender",
            "smtp_header_checks": f"regexp:/{FROM_CHECKS}",
        })
    return values


def relayhost(relay: dict) -> str:
    """[host]:port; an IPv6 address is [ipv6:ADDRESS] for Postfix"""
    host = str(relay["host"])
    if ":" in host:
        host = f"ipv6:{host}"
    return f"[{host}]:{port_of(relay)}"


def passwd_line(relay: dict, password: str) -> str:
    return f"{relayhost(relay)} {relay['user']}:{password}\n"


def sender_table(send_as: str) -> str:
    """Every envelope sender becomes send_as (sender_canonical_classes
    keeps the headers out), but the senders of Postfix itself, which map
    to themselves (keel#463). The null sender of a bounce is looked up
    too, in its quoted form `""` (cleanup -v on a real node): rewritten,
    each bounce gets a sender, and its failure makes a new bounce. Postfix
    reads a regexp table without regard to case"""
    own = "".join(f"/^({name}(@.*)?)$/ ${{1}}\n" for name in OWN_SENDERS)
    return f'{HEADER}/^("")$/ ${{1}}\n{own}/^.+$/ {send_as}\n'


def from_table(send_as: str) -> str:
    """The From: header becomes send_as, the old address kept in the
    display name; one already from send_as is left as it is

    Tested on BR1 (amendment section 3): a quoted name, a bare name, an
    RFC 2047 name, an address alone, and no From: (cleanup adds one from
    the envelope sender, which is already send_as).
    """
    me = posix_escape(send_as)
    addr = r'<([^<>"[:space:]]+)>[[:space:]]*$'
    own = "|".join(OWN_SENDERS)
    return HEADER + "".join(f"{line}\n" for line in (
        # a notice of Postfix itself keeps its From: (keel#463): only its
        # address counts, never a display name or a tag
        f"/^From:[^<]*<({own})@[^<>]*>[[:space:]]*$/ DUNNO",
        f"/^From:[[:space:]]*({own})@[^[:space:],<>]*"
        r"([[:space:]]*\([^()]*\))?[[:space:]]*$/ DUNNO",
        f"/^From:[^,]*<{me}>[[:space:]]*$/ DUNNO",
        f"/^From:[[:space:]]*{me}[[:space:]]*$/ DUNNO",
        rf'/^From:[[:space:]]*"([^"\\]*)"[[:space:]]*{addr}/'
        f' REPLACE From: "${{1}} (${{2}})" <{send_as}>',
        rf'/^From:[[:space:]]*(=\?[A-Za-z0-9_.-]+\?[BbQq]\?[A-Za-z0-9!*+\/=_-]*\?=)'
        rf'[[:space:]]*{addr}/'
        f' REPLACE From: ${{1}} "(${{2}})" <{send_as}>',
        r'/^From:[[:space:]]*([^"<>=\\(),@[:space:]]([^"<>=\\(),@]*'
        rf'[^"<>=\\(),@[:space:]])?)[[:space:]]*{addr}/'
        f' REPLACE From: "${{1}} (${{3}})" <{send_as}>',
        r'/^From:[[:space:]]*<?([^<>"()\\,[:space:]]+)>?[[:space:]]*$/'
        f' REPLACE From: "${{1}}" <{send_as}>',
        f"/^From:/ REPLACE From: <{send_as}>",
    ))


def posix_escape(text: str) -> str:
    """`text` as a literal in a POSIX extended regular expression"""
    return "".join(f"\\{char}" if char in ERE_SPECIAL else char
                   for char in text)


def entries(text: str) -> list[tuple[str | None, list[str]]]:
    """main.cf as logical entries: (key, lines), key None for a comment
    or a blank line; a line that starts with white space continues the
    entry before it"""
    found: list[tuple[str | None, list[str]]] = []
    for line in text.splitlines():
        if line[:1] in (" ", "\t") and line.strip() and found \
                and found[-1][0] is not None:
            found[-1][1].append(line)
            continue
        key = None
        if line.strip() and not line.lstrip().startswith("#") \
                and "=" in line:
            key = line.split("=", 1)[0].strip()
        found.append((key, [line]))
    return found


def values_of(text: str | None) -> dict[str, str]:
    """Each key's value, the last one Postfix reads, continuations joined"""
    values: dict[str, str] = {}
    for key, lines in entries(text or ""):
        if key is not None:
            first = lines[0].split("=", 1)[1]
            values[key] = " ".join(
                part.strip() for part in [first, *lines[1:]]).strip()
    return values


def changes(current: dict[str, str],
            wanted_values: dict[str, str | None]) -> dict[str, str | None]:
    """The settings to write; an empty value counts as absent"""
    return {key: value for key, value in wanted_values.items()
            if (current.get(key) or None) != value}


def with_values(text: str | None, new: dict[str, str | None]) -> str:
    """main.cf with each key in `new` set in place, or appended, or
    removed when its value is None; every other line kept"""
    out: list[str] = []
    done: set[str] = set()
    for key, lines in entries(text or ""):
        if key not in new:
            out += lines
            continue
        if key in done or new[key] is None:
            continue
        out.append(f"{key} = {new[key]}")
        done.add(key)
    out += [f"{key} = {value}" for key, value in new.items()
            if value is not None and key not in done]
    return "".join(f"{line}\n" for line in out)


def relay_of_values(values: dict[str, str]) -> tuple[str, int] | None:
    """`[host]:port` or `host:port` of relayhost, or None for no relay"""
    text = (values.get("relayhost") or "").strip()
    if not text:
        return None
    match = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?|([^:\[\]]+)(?::(\d+))?",
                         text)
    if not match:
        return None
    host = match.group(1) or match.group(3)
    if host.lower().startswith("ipv6:"):
        host = host[5:]
    port = match.group(2) or match.group(4) or "25"
    return host, int(port)


def login_of(table: str | None) -> tuple[str, str] | None:
    """(user, password) of the first entry of a SASL password table"""
    for line in (table or "").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2 and ":" in parts[1]:
            user, password = parts[1].split(":", 1)
            return user, password
    return None


def send_as_of(table: str | None) -> str | None:
    for line in (table or "").splitlines():
        if line.startswith("/^.+$/ "):
            return line.split(None, 1)[1].strip()
    return None
