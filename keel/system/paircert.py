# Copyright (c) 2026 KeelLinux maintainers
"""The certificate of a pair on its replica (decision 0045, section 12)

Keel gets a certificate by ACME http-01 only (keel.system.tls). The
challenge reaches only the node that DNS gives, the primary, so the
replica cannot get a certificate of its own before a move. Without one
it cannot serve the names of the pair after a move, and the service
check of 0045 section 11 refuses a move to it.

Thus the replica asks the other member of its pair for the certificate
and its key: a `secret` message `tls/certificate` on the members'
channel, as keel.system.anubiskey asks for the Anubis key. The channel
answers only the other member of the pair record, fresh, with TLS inside
WireGuard (keel.mesh.vipserve.shared). The answer is the chain (leaf
first) and the private key, as PEM text. A node gives only a
certificate that a certificate authority issued, that is not expired,
and whose key belongs to it.

keel database watch calls follow() on each node of a pair, each 30 s:

- **On the replica** (the runtime role, from the newest claim of the
  VIP: after a move the old primary is the one that asks), with
  `tls.acme` enabled: the replica asks only when its copy is missing,
  self-signed, lacks a declared name, or is inside the renewal window
  of the primary (keel.system.tls.RENEW_WITHIN). It asks at most once
  each ASK_EVERY, so the private key does not cross the channel at each
  run. It takes the answer only when the leaf covers each declared name
  and ends later than its copy. It writes the three files as
  confconsole's deploy hook does (the chain, the key, and the combined
  file with the local DH parameters), each through a temporary file,
  with the owner and mode of the file it replaces, then reloads the web
  servers. The renewal job of confconsole is turned off: a request on
  the replica fails, and each failure counts in the limit of the CA.
- **On the primary**, with `tls.acme` enabled: the renewal job is turned
  on, and copied from confconsole when it is not there (a replica that
  became the primary never ran a request, so it has none). When the
  certificate is inside the renewal window and the machine has no ACME
  account, the job cannot renew: that is alerted once.

A peer with a keel before this change refuses the name with 400. That
is no failure: the replica asks again later.
"""

import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from keel.inspect import constants as paths
from keel.inspect.certificate import (Certificate, covers, parse_block,
                                      pem_blocks, read_certificate)
from keel.inspect.tree import Tree
from keel.monitor import alerting
from keel.system import dbpair
from keel.system.tls import CRON, RENEW_WITHIN

NAME = "tls/certificate"
# where confconsole's deploy hook writes them (dehydrated-wrapper,
# TKL_CERTFILE, TKL_KEYFILE, TKL_COMBINED and TKL_DHPARAM)
CHAIN = "usr/local/share/ca-certificates/cert.crt"
KEYFILE = "etc/ssl/private/cert.key"
COMBINED = paths.TLS_CERT
DHPARAM = "etc/ssl/private/dhparams.pem"
CRON_SOURCE = "usr/share/confconsole/letsencrypt/dehydrated-confconsole.cron"
CHAIN_MODE, KEY_MODE, CRON_MODE = 0o644, 0o600, 0o755
STATE = "var/lib/keel/database/certificate"
ASK_EVERY = timedelta(hours=1)
# a chain of four certificates and an RSA 4096 key fit; the answer
# crosses the bridge of the members' channel in base64, inside
# bridge.MAX_MESSAGE (65536)
MAX_VALUE = 16384
TIMEOUT = 10
KEY_KINDS = ("PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY")
CHECK = "tls-certificate"
NO_ACCOUNT_TITLE = "the certificate of the pair cannot be renewed here"
OLDER_KEEL = "no shared secret is named"
NOT_YET = "holds no certificate"
# the 404 of a giver since keel#354: NOT_YET, then this, then the reason
WHY = " to give: "


class Later(Exception):
    """The other member cannot give a certificate now. Not a failure: a
    later run asks again."""


@dataclass(frozen=True)
class Bundle:
    """A certificate a CA issued, its chain and its key, checked"""

    chain: str
    key: str
    leaf: Certificate

    def value(self) -> str:
        return self.chain + self.key


def key_block(text: str) -> str | None:
    """The first private key block in `text`, or None"""
    for kind in KEY_KINDS:
        begin, end = f"-----BEGIN {kind}-----", f"-----END {kind}-----"
        start = text.find(begin)
        if start >= 0:
            stop = text.find(end, start)
            if stop >= 0:
                return text[start:stop + len(end)] + "\n"
    return None


def public_of(argv: tuple[str, ...], pem: str) -> str | None:
    """The public key that openssl prints for `pem`, given on standard
    input (never on the command line), or None"""
    try:
        done = subprocess.run(list(argv), input=pem, capture_output=True,
                              text=True, check=False, timeout=TIMEOUT)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout.strip() if done.returncode == 0 else None


def leaf_block(blocks: list[str], leaf: Certificate) -> str:
    """The PEM block of `leaf`: the first that is not a CA"""
    for block in blocks:
        cert, _ = parse_block(block)
        if cert is not None and cert == leaf:
            return block
    return blocks[0]


def checked(text: str, now: datetime) -> tuple[Bundle | None, str | None]:
    """The bundle in `text` (certificates, then a key), or None and why"""
    if not isinstance(text, str) or len(text) > MAX_VALUE:
        return None, f"the answer is larger than {MAX_VALUE} bytes"
    blocks = pem_blocks(text)
    if not blocks:
        return None, "no certificate in it"
    key = key_block(text)
    if key is None:
        return None, "no private key in it"
    leaf, why = read_certificate(text)
    if leaf is None:
        return None, why
    if leaf.self_signed:
        return None, "the certificate is self-signed, not issued by a CA"
    if leaf.not_after <= now:
        return None, ("the certificate expired on"
                      f" {leaf.not_after.date().isoformat()}")
    theirs = public_of(("openssl", "x509", "-noout", "-pubkey"),
                       leaf_block(blocks, leaf))
    ours = public_of(("openssl", "pkey", "-pubout"), key)
    if not theirs or theirs != ours:
        return None, "the key does not belong to the certificate"
    chain = "".join(blocks)
    return Bundle(chain, key, leaf), None


def _read(root: str, relative: str) -> str | None:
    try:
        with open(os.path.join(root, relative)) as fob:
            return fob.read(MAX_VALUE + 1)
    except (OSError, ValueError):
        # not there, not readable, or not text (UnicodeDecodeError)
        return None


def _offer(root: str, now: datetime) -> tuple[Bundle | None, str | None]:
    chain, key = _read(root, CHAIN), _read(root, KEYFILE)
    if not chain or not key:
        return None, (f"no certificate and key in /{CHAIN} and /{KEYFILE}")
    return checked(chain + key, now)


def give(root: str, now: datetime) -> str | None:
    """What this node gives the other member: its chain and key, when a
    CA issued the certificate and it is valid; None otherwise"""
    found, _ = _offer(root, now)
    return found.value() if found else None


def withheld(root: str, now: datetime) -> str | None:
    """Why give() gives nothing, or None when it gives the certificate
    (keel#354: the 404 and the giver's log say it)"""
    found, why = _offer(root, now)
    return None if found else why


def ask(here, vip: str, at: str) -> str:
    """The chain and key from the other member at `at`; raises Later when
    it cannot give them now, VipError when its answer is not one"""
    from keel.mesh import vipmsg
    from keel.mesh.memberlink import LinkError
    from keel.mesh.protocol import ProtocolError
    from keel.mesh.signing import SigningError
    from keel.mesh.vipnode import VipError
    try:
        answer = here.say(vipmsg.SECRET, at, {"vip": vip, "name": NAME})
        value = json.loads(answer.decode()).get("value")
    except LinkError as e:
        if NOT_YET in str(e):
            _, said, why = str(e).partition(NOT_YET + WHY)
            if said and why.strip():
                raise Later(f"the other node at {at} {NOT_YET} to give:"
                            f" {why.strip()}") from None
            raise Later("the other node holds no certificate that a CA"
                        " issued yet") from None
        if OLDER_KEEL in str(e):
            raise Later(f"the other node at {at} runs an older keel that"
                        " does not give its certificate") from None
        raise Later(f"the other node at {at} did not answer: {e}") \
            from None
    except (SigningError, ProtocolError, ValueError, AttributeError) as e:
        raise VipError(f"the other node at {at} answered no certificate:"
                       f" {e}") from None
    if not isinstance(value, str):
        raise VipError(f"the other node at {at} answered no certificate")
    return value


def here_of(root: str, spec: str):
    from keel.system import anubiskey
    return anubiskey.here_of(root, spec)


def domains_of(doc: dict) -> list[str]:
    """The declared names, when tls.acme is enabled; else []"""
    acme = ((doc.get("tls") or {}).get("acme")) or {}
    if acme.get("enabled") is not True:
        return []
    return [str(d) for d in acme.get("domains") or []]


def in_use(root: str) -> Certificate | None:
    text = _read(root, COMBINED)
    if not text:
        return None
    found, _ = read_certificate(text)
    return found


def due(own: Certificate | None, domains: list[str], now: datetime) -> bool:
    """Whether the copy here must be replaced"""
    if own is None or own.self_signed:
        return True
    if own.not_after - now <= RENEW_WITHIN:
        return True
    return not all(covers(own, d) for d in domains)


def refusal(bundle: Bundle, own: Certificate | None,
            domains: list[str]) -> str | None:
    """Why the offer is not taken, or None"""
    missing = [d for d in domains if not covers(bundle.leaf, d)]
    if missing:
        return f"it does not cover {', '.join(missing)}"
    if own is not None and not own.self_signed and \
            all(covers(own, d) for d in domains) and \
            bundle.leaf.not_after <= own.not_after:
        return ("it is not newer than the copy here (valid until"
                f" {own.not_after.date().isoformat()})")
    return None


def write_like(root: str, relative: str, text: str, mode: int) -> None:
    """Write through a temporary file, with the owner and mode of the
    file it replaces, else `mode`"""
    target = os.path.join(root, relative)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    try:
        found = os.stat(target)
        mode, owner = found.st_mode & 0o7777, (found.st_uid, found.st_gid)
    except FileNotFoundError:
        owner = None
    temporary = target + ".keel-new"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w") as fob:
            fob.write(text)
            fob.flush()
            os.fsync(fob.fileno())
        if owner is not None and (owner[0] != os.getuid() or
                                  owner[1] != os.getgid()):
            os.chown(temporary, *owner)
        os.chmod(temporary, mode)
        os.replace(temporary, target)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def install(root: str, bundle: Bundle) -> None:
    """The three files of confconsole's deploy hook, key first"""
    dhparam = _read(root, DHPARAM) or ""
    write_like(root, KEYFILE, bundle.key, KEY_MODE)
    write_like(root, CHAIN, bundle.chain, CHAIN_MODE)
    write_like(root, COMBINED, bundle.chain + bundle.key + dhparam,
               KEY_MODE)


def reload(root: str, runner, out) -> None:
    """The web servers that read the files, where the machine has them"""
    from keel.system.state import SERVICE_UNIT_DIRS, TLS_SERVICES
    tree = Tree(root)
    units = [u for u in TLS_SERVICES
             if any(tree.exists(f"{d}/{u}") for d in SERVICE_UNIT_DIRS)]
    if not units:
        return
    done = runner(["systemctl", "try-reload-or-restart", *units],
                  capture_output=True, text=True, check=False)
    if done.returncode != 0:
        out(f"tls: the reload of {', '.join(units)} failed:"
            f" {(done.stderr or '').strip()[-160:]}")


def renewal_job(root: str, on: bool, out) -> None:
    """confconsole's daily renewal job: on the primary only"""
    target = os.path.join(root, CRON)
    if not os.path.exists(target):
        source = os.path.join(root, CRON_SOURCE)
        if not on or not os.path.exists(source):
            return
        os.makedirs(os.path.dirname(target), exist_ok=True)
        shutil.copyfile(source, target)
        os.chmod(target, CRON_MODE)
        out(f"tls: the renewal job installed (/{CRON}): this node is the"
            " primary of its pair")
        return
    mode = os.stat(target).st_mode & 0o7777
    running = bool(mode & 0o111)
    if on and not running:
        os.chmod(target, CRON_MODE)
        out(f"tls: the renewal job on (/{CRON}): this node is the primary"
            " of its pair")
    elif not on and running:
        os.chmod(target, mode & ~0o111)
        out(f"tls: the renewal job off (/{CRON}): the certificate of a"
            " replica is the primary's")


def _state(root: str) -> dict:
    try:
        with open(os.path.join(root, STATE)) as fob:
            found = json.load(fob)
        return found if isinstance(found, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(root: str, state: dict) -> None:
    target = os.path.join(root, STATE)
    os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
    with open(target, "w") as fob:
        json.dump(state, fob)
        fob.write("\n")


def _asked_recently(state: dict, now: datetime) -> bool:
    try:
        last = datetime.fromisoformat(str(state.get("asked")))
    except ValueError:
        return False
    return timedelta(0) <= now - last < ASK_EVERY


def primary(root: str, domains: list[str], now: datetime, out,
            err) -> None:
    from keel.system.state import acme_account
    renewal_job(root, True, out)
    own = in_use(root)
    state = _state(root)
    stuck = own is not None and not own.self_signed and \
        own.not_after - now <= RENEW_WITHIN and not acme_account(Tree(root))
    if stuck and not state.get("no_account"):
        if alerting.alert(
                root, err, NO_ACCOUNT_TITLE,
                f"{os.uname().nodename}, the primary of its pair: the"
                " certificate ends on"
                f" {own.not_after.date().isoformat()}, and this machine has"
                " no ACME account, so the renewal job cannot renew it."
                " Set tls.acme.agree_tos to true and run keel spec apply"
                " --system here (decision 0045, section 12).", CHECK):
            _save(root, {**state, "no_account": True})
    elif not stuck and state.get("no_account"):
        _save(root, {k: v for k, v in state.items() if k != "no_account"})


def follow(root: str, doc: dict, spec: str, pair: dbpair.PairState, out,
           err, now: datetime | None = None,
           runner=subprocess.run) -> bool:
    """The certificate of the pair on this node; False when a file could
    not be written (a full disk, a read-only file system). Never raises,
    so the checks of keel database watch after it still run"""
    try:
        return _follow(root, doc, spec, pair, out, err, now, runner)
    except OSError as e:
        out(f"tls: the certificate of the pair could not be kept: {e}")
        return False


def _follow(root: str, doc: dict, spec: str, pair: dbpair.PairState, out,
            err, now: datetime | None, runner) -> bool:
    domains = domains_of(doc)
    if not domains or pair.role not in (dbpair.PRIMARY, dbpair.REPLICA):
        return True
    now = now or datetime.now(timezone.utc)
    if pair.role == dbpair.PRIMARY:
        primary(root, domains, now, out, err)
        return True
    renewal_job(root, False, out)
    own = in_use(root)
    if not due(own, domains, now):
        return True
    if not pair.peer_address:
        out("tls: the certificate of the pair is asked of the other member"
            " once the pair is made (keel vip pair)")
        return True
    state = _state(root)
    if _asked_recently(state, now):
        return True
    _save(root, {**state, "asked": now.isoformat()})
    from keel.mesh.vipnode import VipError
    try:
        value = ask(here_of(root, spec), pair.vip, pair.peer_address)
    except Later as e:
        out(f"tls: {e}; asked again in {int(ASK_EVERY.total_seconds())} s")
        return True
    except (VipError, OSError) as e:
        out(f"tls: {e}")
        return True
    bundle, why = checked(value, now)
    if bundle is not None:
        why = refusal(bundle, own, domains)
    if bundle is None or why:
        out(f"tls: the certificate of the other node is not taken: {why}")
        return True
    install(root, bundle)
    reload(root, runner, out)
    out("tls: copied the primary's certificate for"
        f" {', '.join(domains)}, valid until"
        f" {bundle.leaf.not_after.date().isoformat()}")
    return True

