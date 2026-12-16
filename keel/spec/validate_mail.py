# Copyright (c) 2026 KeelLinux maintainers
"""Validation of the mail section: the relay of the local Postfix

Handbook decision 0092 and its amendment of 2026-12-16. Every application
sends to 127.0.0.1:25; this section says where Postfix sends next:
`relay: skip` is direct delivery, a mapping is a smart-host. A password
is a secret reference and needs TLS that Postfix requires (`verify` or
`encrypt`), never `may`, so that a man in the middle who removes STARTTLS
gets no credential. Port 465 starts TLS before SMTP, so `may` is refused
there too.

The values end in /etc/postfix files, one entry a line, so a value that
holds white space, a quote or a `$` (which the regexp tables expand) is
refused before it can reach one.
"""

from typing import Any

from keel.spec.fields import (
    domain_error,
    email_error,
    is_ipv4,
    is_ipv6,
    mapping_error,
    port_error,
)
from keel.spec.validate_secret import validate_secret

SKIP = "skip"
TLS_LEVELS = ("verify", "encrypt", "may")
DEFAULT_TLS = "verify"
DEFAULT_PORT = 587
SMTPS_PORT = 465
RELAY_KEYS = ("host", "port", "user", "password", "tls", "send_as")
# characters a Postfix lookup table or main.cf cannot hold in a value
UNSAFE = set(" \t\r\n\"'$\\#,;/")


def is_skip(relay: Any) -> bool:
    return isinstance(relay, str) and relay.strip().lower() == SKIP


def relay_of(doc: dict) -> Any:
    """The declared relay, or None when the spec has no mail section"""
    mail = doc.get("mail")
    if not isinstance(mail, dict):
        return None
    return mail.get("relay")


def tls_of(relay: dict) -> str:
    return str(relay.get("tls", DEFAULT_TLS))


def port_of(relay: dict) -> int:
    return relay.get("port", DEFAULT_PORT)


def validate_mail(mail: Any, check_secret_files: bool = True) -> list[str]:
    error = mapping_error("mail", mail)
    if error or not mail:
        return [error] if error else []
    errors = [f"mail.{key}: unknown key" for key in mail if key != "relay"]
    if "relay" not in mail:
        return errors + ["mail.relay: required: skip, or the relay"]
    relay = mail["relay"]
    if is_skip(relay):
        return errors
    if not isinstance(relay, dict):
        return errors + ["mail.relay: must be skip or a mapping"]
    return errors + _relay_errors(relay, check_secret_files)


def _relay_errors(relay: dict, check_secret_files: bool) -> list[str]:
    errors = [f"mail.relay.{key}: unknown key"
              for key in relay if key not in RELAY_KEYS]
    tls = tls_of(relay)
    if tls not in TLS_LEVELS:
        errors.append(f"mail.relay.tls: must be one of {', '.join(TLS_LEVELS)}")
    errors += _host_errors(relay.get("host"), tls)
    port = port_of(relay)
    problem = port_error("mail.relay.port", port)
    if problem:
        errors.append(problem)
    errors += _credential_errors(relay, tls, check_secret_files)
    if tls == "may" and port == SMTPS_PORT:
        errors.append(
            "mail.relay.tls: may is refused with port 465, which starts TLS"
            " before SMTP; use verify or encrypt")
    if "send_as" in relay:
        errors += _address_errors("mail.relay.send_as", relay["send_as"])
    return errors


def _host_errors(host: Any, tls: str) -> list[str]:
    if host is None:
        return ["mail.relay.host: required"]
    text = str(host)
    if text != text.strip() or UNSAFE & set(text) or "%" in text:
        return ["mail.relay.host: must be a name or an IP address, with no"
                " white space, zone or special character"]
    address = is_ipv4(text) or is_ipv6(text)
    if not address:
        problem = domain_error("mail.relay.host", host)
        return [problem] if problem else []
    if tls == "verify":
        return ["mail.relay.host: tls verify needs a name, because a"
                " certificate does not name an IP address; use encrypt"]
    return []


def _credential_errors(relay: dict, tls: str,
                       check_secret_files: bool) -> list[str]:
    has_user, has_password = "user" in relay, "password" in relay
    if has_user != has_password:
        return ["mail.relay.user, mail.relay.password: give both or neither"]
    if not has_user:
        return []
    errors = []
    user = relay["user"]
    if not isinstance(user, str) or not user or UNSAFE & set(user):
        errors.append("mail.relay.user: must be a login with no white space,"
                      " quote, $, #, comma or semicolon")
    errors += validate_secret("mail.relay.password", relay["password"],
                              check_secret_files)
    if isinstance(relay["password"], dict) and "generate" in relay["password"]:
        errors.append("mail.relay.password: must be a file: the relay"
                      " gives the password")
    if tls == "may":
        errors.append(
            "mail.relay.tls: may is refused with a password, which a man in"
            " the middle who removes STARTTLS would read; use verify or"
            " encrypt")
    return errors


def _address_errors(key: str, value: Any) -> list[str]:
    problem = email_error(key, value)
    if problem:
        return [problem]
    if UNSAFE & set(str(value)) or "<" in str(value) or ">" in str(value):
        return [f"{key}: must be a plain email address"]
    return []
