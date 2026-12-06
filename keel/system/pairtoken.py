# Copyright (c) 2026 KeelLinux maintainers
"""The token of a pair's check address (decision 0045, section 10 A)

The check address https://<name>/.well-known/keel/primary answers
`keel-primary <token>` on the writable primary of a pair
(keel.system.primarycheck). The LUA record of a failover name matches
that body, so both nodes must answer with the same token. The token is
public (the body is public); it is a random value of the pair, not the
VIP.

keel database watch calls follow() on each node of a pair, each 30 s:

- **On the primary** (the runtime role): it makes the token when it
  has none, and never replaces one.
- **On the replica**: it asks the other member for the token on the
  members' channel (a `secret` message `pair/check-token`, answered only
  to the other member of the pair record, keel.mesh.vipserve.shared).
  It asks at each run while it has none, so it holds the token before a
  move, and once each ASK_EVERY after that. It takes the value of the
  other member when it differs: a replica that became the primary
  before it got the token made its own, and the record of the name
  holds the one that DNS gives now. The replica never makes a token.

A peer with a keel before this change refuses the name with 400. That
is no failure: the replica asks again later.
"""

import json
import re
import secrets
import sys
from datetime import datetime, timedelta, timezone

from keel.network.marker import path, write_private
from keel.system import dbpair

NAME = "pair/check-token"
TOKEN = "var/lib/keel/primary-check/token"
ASKED = "var/lib/keel/primary-check/asked"
ASK_EVERY = timedelta(hours=1)
HEX = re.compile(r"[0-9a-f]{32}")
OLDER_KEEL = "no shared secret is named"
NOT_YET = "holds no"


class Later(Exception):
    """The other member cannot give the token now; a later run asks"""


def valid(value: object) -> bool:
    return isinstance(value, str) and HEX.fullmatch(value) is not None


def read(root: str) -> str | None:
    """The token this node holds, or None"""
    try:
        with open(path(root, TOKEN)) as fob:
            found = fob.read().strip()
    except OSError:
        return None
    return found if valid(found) else None


def write(root: str, token: str) -> None:
    """The token, mode 0600, through a temporary file"""
    if not valid(token):
        raise ValueError("not a token of a check address")
    write_private(root, TOKEN, token + "\n")


def ask(here, vip: str, at: str) -> str:
    """The token of the other member at `at`; Later when it cannot give
    one now, VipError when its answer is no token"""
    from keel.mesh import vipmsg
    from keel.mesh.memberlink import LinkError
    from keel.mesh.protocol import ProtocolError
    from keel.mesh.signing import SigningError
    from keel.mesh.vipnode import VipError
    try:
        answer = here.say(vipmsg.SECRET, at, {"vip": vip, "name": NAME})
        value = json.loads(answer.decode()).get("value")
    except LinkError as e:
        if OLDER_KEEL in str(e):
            raise Later(f"the other node at {at} runs an older keel that"
                        " gives no token") from None
        if NOT_YET in str(e):
            raise Later("the other node holds no token yet: the primary"
                        " makes it") from None
        raise Later(f"the other node at {at} did not answer: {e}") \
            from None
    except (SigningError, ProtocolError, ValueError, AttributeError) as e:
        raise VipError(f"the other node at {at} answered no token: {e}") \
            from None
    if not valid(value):
        raise VipError(f"the other node at {at} answered no token")
    return value


def here_of(root: str, spec: str):
    """This node as the members' channel speaks for it"""
    from keel.mesh.node import Node
    from keel.mesh.vipnode import Here
    return Here(Node(root, spec), lambda: datetime.now(timezone.utc),
                lambda line: print(line, file=sys.stderr))


def _asked_recently(root: str, now: datetime) -> bool:
    try:
        with open(path(root, ASKED)) as fob:
            last = datetime.fromisoformat(fob.read().strip())
    except (OSError, ValueError):
        return False
    return timedelta(0) <= now - last < ASK_EVERY


def follow(root: str, spec: str, pair: dbpair.PairState, out,
           now: datetime | None = None) -> bool:
    """The token on this node; False when a file could not be written.
    Never raises, so the checks of keel database watch after it run"""
    try:
        _follow(root, spec, pair, out, now or datetime.now(timezone.utc))
    except OSError as e:
        out(f"check: the token of the check address could not be kept: {e}")
        return False
    return True


def _follow(root: str, spec: str, pair: dbpair.PairState, out,
            now: datetime) -> None:
    held = read(root)
    if pair.role == dbpair.PRIMARY:
        if held is None:
            write(root, secrets.token_hex(16))
            out("check: made the token of the check address of the pair")
        return
    if pair.role != dbpair.REPLICA:
        return
    if not pair.peer_address:
        out("check: the token of the check address is asked of the other"
            " member once the pair is made (keel vip pair)")
        return
    if held is not None and _asked_recently(root, now):
        return
    from keel.mesh.vipnode import VipError
    try:
        value = ask(here_of(root, spec), pair.vip, pair.peer_address)
    except Later as e:
        out(f"check: {e}")
        return
    except VipError as e:
        out(f"check: {e}")
        return
    finally:
        write_private(root, ASKED, now.isoformat() + "\n")
    if value == held:
        return
    write(root, value)
    out("check: " + ("copied" if held is None else "replaced") +
        " the token of the check address from the other member")


__all__ = ["NAME", "TOKEN", "ask", "follow", "read", "valid", "write"]
