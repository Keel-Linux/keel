# Copyright (c) 2026 KeelLinux maintainers
"""The moves and the check address of a Patroni copy (keel issue 391)

On a database that Patroni elects (decision 0101), keel's pair code
never moves the primary: Patroni holds the leader key in etcd, and a
move that keel made by itself beside it could make two primaries. So
each path of keel that moves or checks a pair's primary takes Patroni's
way on a Patroni copy:

- **keel database promote** asks this copy's Patroni, at the copy's own
  address (its REST API listens there, and the allowlist lets the
  copies in, keel.system.patroniconf): POST /switchover with the leader
  and this copy as the candidate. Patroni 4.0.7 refuses a switchover to
  a candidate that is not synchronous (api.py, is_failover_possible).
  With `--old-primary-gone`, POST /failover with this copy as the
  candidate, which Patroni takes when no healthy leader is left. Patroni
  promotes a named failover candidate even when it is not synchronous
  (ha.py, manual_failover_process_no_leader), so keel asks only for a
  copy that /cluster names a synchronous standby: such a copy holds each
  acknowledged write. For another copy, keel refuses, and the operator
  decides with patronictl. The same call is the move of the service checks of decision 0045,
  section 11, once their trigger exists (keel issue 391).
- **The check address** (0045, section 10 A, keel.system.primarycheck)
  answers 200 only while all of these are true: /var/lib/keel/role says
  primary for the VIP (keel.system.patronirole writes it from Patroni),
  the VIP is on wg0, this copy's Patroni says it leads, and the server
  takes writes. The token is the same on each copy and comes from the
  spec alone (`token`): the body of the check is public, so the token is
  no secret, and no copy needs to ask another for it.
"""

import hashlib
import json
import os
import urllib.error
import urllib.request
from collections.abc import Callable

from keel.mesh import vipnet
from keel.network import wireguard
from keel.system import dbpair
from keel.system import patroniconf as conf
from keel.system.patronirole import (
    LEADER_ROLES,
    SYNC_ROLES,
    Fetch,
    fetch,
    leader_of,
)

TIMEOUT = 30
Post = Callable[[str, dict], tuple[int, str]]


def _url(patroni: dict, path: str) -> str:
    address = str(conf.own_copy(patroni)["address"])
    return f"http://[{address}]:{conf.REST_PORT}/{path}"


def post(url: str, body: dict) -> tuple[int, str]:
    """POST `body` as JSON to this copy's Patroni; its status and text,
    0 when it does not answer"""
    if not url.startswith("http://["):
        return 0, "not a URL of Patroni's REST API"
    request = urllib.request.Request(
        url, data=json.dumps(body).encode(), method="POST",
        headers={"Content-Type": "application/json"})
    try:
        # the URL is keel's own: this copy's literal overlay address
        opened = urllib.request.urlopen(request, timeout=TIMEOUT)  # nosec B310
        with opened as answer:
            return answer.status, answer.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")
    except (OSError, ValueError) as e:
        return 0, str(e)


def promote(patroni: dict, gone: bool, ask: Fetch = fetch,
            send: Post = post) -> str | None:
    """This copy made the leader through its Patroni; why not, or None"""
    name = str(patroni["name"])
    found = ask(_url(patroni, "cluster"))
    if found is None:
        return "Patroni's REST API does not answer here"
    if gone:
        own = next((one for one in found.get("members") or []
                    if str(one.get("name")) == name), {})
        if str(own.get("role")) not in SYNC_ROLES:
            return (f"{name} is not a synchronous standby now"
                    f" ({own.get('role') or 'not a member'}): it can lack"
                    " acknowledged writes, so keel asks for no failover to"
                    " it; patronictl failover decides by hand")
        body, path = {"candidate": name}, "failover"
    else:
        leader = leader_of(found)
        if leader is None:
            return ("Patroni names no leader: a switchover needs one; with"
                    " the old primary lost for good, use"
                    " --old-primary-gone (a failover)")
        if str(leader.get("name")) == name:
            return f"{name} leads already: nothing to move"
        body = {"leader": str(leader.get("name")), "candidate": name}
        path = "switchover"
    status, text = send(_url(patroni, path), body)
    if status == 200:
        return None
    return f"Patroni refused the {path} ({status}): {text.strip()}"


def token(patroni: dict) -> str:
    """The token of the check address of a Patroni cluster: the same on
    each copy, from the spec alone; public, as the check's body is"""
    seed = f"keel-patroni-check {patroni['scope']} {patroni.get('vip')}"
    return hashlib.sha256(seed.encode()).hexdigest()[:32]


def _role_says_primary(root: str, vip: str) -> bool:
    try:
        with open(os.path.join(root, dbpair.ROLE_FILE)) as fob:
            lines = fob.read().splitlines()
    except OSError:
        return False
    return "role=primary" in lines and f"vip={vip}" in lines


def examine(root: str, doc: dict, ask: Fetch, output: vipnet.Output,
            writable: Callable[[str], str]):
    """The check of a Patroni copy (keel.system.primarycheck.Verdict),
    the cheap conditions first, the database last"""
    from keel.system.dbpatroni import patroni_spec
    from keel.system.primarycheck import Verdict
    patroni = patroni_spec(doc)
    if not patroni:
        return Verdict(False, "this node is no Patroni copy")
    vip = str(patroni.get("vip") or "")
    if not vip:
        return Verdict(False, "the Patroni cluster has no VIP")
    if not _role_says_primary(root, vip):
        return Verdict(False, "the role file does not say primary for"
                       " the VIP")
    overlay = ((doc.get("network") or {}).get("overlay") or {}).get(
        "wireguard") or {}
    if vipnet.carried(wireguard.interface(overlay), vip,
                      output) is not True:
        return Verdict(False, "the VIP is not on wg0")
    own = ask(_url(patroni, "patroni"))
    if own is None or str(own.get("role")) not in LEADER_ROLES:
        return Verdict(False, "Patroni does not say this copy leads")
    why = writable("postgresql")
    if why:
        return Verdict(False, why)
    return Verdict(True, "", token(patroni))
