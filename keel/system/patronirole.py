# Copyright (c) 2026 KeelLinux maintainers
"""The role of a Patroni copy, its VIP, and the alert of the fallback

Patroni elects; keel follows it here (decision 0101, point 2):

- **The role and the VIP.** Patroni runs its `on_role_change` callback
  as postgres, which cannot change wg0. The callback
  (/usr/lib/keel/patroni-callback) only writes the new role under
  /run/keel/patroni; keel-patroni-role.path then runs `keel database
  patroni-role` as root, and keel-database-watch.timer runs the same
  every 30 s. Both ask Patroni's REST API for the truth, never the file:
  this copy's role from /patroni, the leader from /cluster. The leader
  carries the VIP on wg0 (keel.mesh.vipnet), every other copy drops it
  and routes it to the leader's peer. The role file /var/lib/keel/role
  says the role, as on a keel pair (keel.system.dbpair).
- **The fallback alert** (0101, point 3). In two-centre mode each commit
  waits for the copy in the other centre. When that copy is out, Patroni
  lowers the line to the second copy of the same centre: no copy commits
  alone, but a loss of that centre now loses writes. When two runs in a
  row see it, the leader sends an alert, again each REPEAT_S while it lasts, and once
  when it ends. With no synchronous standby at all, the leader commits
  alone (two centres, 0101 point 3 as amended) or writes stop (three
  centres, strict); that is alerted the same way. The state
  between runs is /var/lib/keel/database/patroni-commit.json.
"""

import json
import os
import time
import urllib.error
import urllib.request
from collections.abc import Callable

from keel.mesh import vipnet
from keel.network import wireguard
from keel.network.wireguard import allowed
from keel.system import dbpair
from keel.system import patroniconf as conf
from keel.system.dbpatroni import patroni_spec

ROLE_FILE = dbpair.ROLE_FILE
STATE = "var/lib/keel/database/patroni-commit.json"
CHECK = "patroni-commit"
REPEAT_S = 3600
TIMEOUT = 3
LEADER_ROLES = ("leader", "primary", "master", "standby_leader")
SYNC_ROLES = ("sync_standby", "quorum_standby")
OK, FALLBACK, STOPPED = "both-centres", "one-centre", "stopped"

Fetch = Callable[[str], dict | None]
Alert = Callable[[str, str], bool]


def fetch(url: str) -> dict | None:
    """One answer of Patroni's REST API, or None. /patroni answers 503 on
    a replica with a body that still holds the state"""
    if not url.startswith("http://["):
        return None
    try:
        # the URL is keel's own: Patroni's REST API on this copy's literal
        # overlay address (_url), never a scheme that a spec chooses
        opened = urllib.request.urlopen(url, timeout=TIMEOUT)  # nosec B310
        with opened as answer:
            body = answer.read()
    except urllib.error.HTTPError as e:
        body = e.read()
    except (OSError, ValueError):
        return None
    try:
        found = json.loads(body)
    except ValueError:
        return None
    return found if isinstance(found, dict) else None


def _url(patroni: dict, path: str) -> str:
    address = str(conf.own_copy(patroni)["address"])
    return f"http://[{address}]:{conf.REST_PORT}/{path}"


def leader_of(cluster: dict | None) -> dict | None:
    for member in (cluster or {}).get("members") or []:
        if str(member.get("role")) in LEADER_ROLES:
            return member
    return None


def commit_state(patroni: dict, cluster: dict | None) -> str | None:
    """Whether a commit of the leader waits for a copy in another
    centre (OK), only for a copy in its own centre (FALLBACK), or for no
    copy (STOPPED); None without a leader"""
    leader = leader_of(cluster)
    if leader is None:
        return None
    centre = {str(one["name"]): str(one["centre"])
              for one in patroni["copies"]}
    own = centre.get(str(leader.get("name")))
    synced = [str(member.get("name")) for member in cluster["members"]
              if str(member.get("role")) in SYNC_ROLES]
    if not synced:
        return STOPPED
    if any(centre.get(name) != own for name in synced):
        return OK
    return FALLBACK


def reconcile(root: str, doc: dict, run: vipnet.Run, output: vipnet.Output,
              ask: Fetch = fetch) -> list[str]:
    """This copy's role file and VIP after Patroni's; the problems"""
    patroni = patroni_spec(doc)
    if patroni is None:
        return []
    own = ask(_url(patroni, "patroni"))
    if own is None:
        return _silent(doc, patroni, run, output, ask)
    cluster = ask(_url(patroni, "cluster"))
    leading = str(own.get("role")) in LEADER_ROLES
    role = dbpair.PRIMARY if leading else dbpair.REPLICA
    vip = str(patroni.get("vip") or "")
    _write(root, ROLE_FILE, dbpair.role_text(role, vip))
    if not vip:
        return []
    overlay = (doc.get("network") or {}).get("overlay") or {}
    wg = overlay.get("wireguard") or {}
    iface = wireguard.interface(wg)
    if leading:
        problem = vipnet.carry(iface, vip, run)
        return [problem] if problem else []
    problems = [one for one in [vipnet.drop(iface, vip, run, output)] if one]
    leader = leader_of(cluster)
    key = _peer_key(wg, str(leader.get("host"))) if leader else None
    return problems + vipnet.route(iface, wg, vip, key, run, output)


def _silent(doc: dict, patroni: dict, run: vipnet.Run,
            output: vipnet.Output, ask: Fetch) -> list[str]:
    """This copy's Patroni does not answer: frozen, stopped or busy. Its
    PostgreSQL can still run and say read-write. When another copy names
    a leader that is not this copy, the VIP leaves this node, so clients
    reach the new leader (a frozen agent in the real test of 0101 kept
    the VIP on the old node). Else nothing changes"""
    problems = ["Patroni's REST API does not answer here"]
    vip = str(patroni.get("vip") or "")
    if not vip:
        return problems
    name = str(patroni["name"])
    for one in patroni["copies"]:
        if str(one["name"]) == name:
            continue
        leader = leader_of(ask(f"http://[{one['address']}]:"
                               f"{conf.REST_PORT}/cluster"))
        if leader is not None and str(leader.get("name")) != name:
            wg = ((doc.get("network") or {}).get("overlay") or {}).get(
                "wireguard") or {}
            dropped = vipnet.drop(wireguard.interface(wg), vip, run, output)
            return problems + [dropped or f"{leader.get('name')} leads:"
                               " the VIP left this node"]
    return problems + ["no other copy names a leader: no change"]


def _peer_key(wg: dict, address: str) -> str | None:
    for peer in wg.get("peers") or []:
        if f"{address}/128" in allowed(peer):
            return str(peer.get("public_key"))
    return None


def alert_commit(root: str, patroni: dict, cluster: dict | None,
                 alert: Alert, now: float | None = None) -> str | None:
    """The fallback alert on the leader; the state it found"""
    found = commit_state(patroni, cluster)
    own = leader_of(cluster)
    if found is None or own is None or \
            str(own.get("name")) != str(patroni["name"]):
        return found
    now = time.time() if now is None else now
    before = _read_state(root)
    was, sent = before.get("state", OK), float(before.get("sent", 0))
    # a state counts when two runs in a row see it: a move leaves the new
    # leader with no synchronous standby for some seconds, and that is
    # not an event to alert
    seen = before.get("seen")
    if found != was and seen != found:
        _write(root, STATE, json.dumps({**before, "seen": found}) + "\n")
        return found
    if found == OK and was == OK:
        return found
    if found == OK:
        title, text = ("commits wait for the other centre again",
                       "A copy in another centre acknowledges each commit"
                       " again (decision 0101, point 3).")
    elif found == was and now - sent < REPEAT_S:
        return found
    elif found == FALLBACK:
        title, text = ("commits wait for one centre only",
                       "No copy in another centre acknowledges commits."
                       " Each commit waits for a copy in the same centre:"
                       " no copy commits alone, but the loss of this centre"
                       " now loses acknowledged writes (decision 0101,"
                       " point 3).")
    else:
        title, text = ("commits in one centre only, on one copy",
                       "No standby is synchronous. With two centres the"
                       " leader commits alone until a copy returns: a"
                       " failure of this copy now loses acknowledged"
                       " writes. With three centres writes wait"
                       " (decision 0101).")
    if alert(f"{patroni['scope']}: {title}", text):
        _write(root, STATE, json.dumps({"state": found, "sent": now,
                                        "seen": found}) + "\n")
    return found


def watch(root: str, doc: dict, out: Callable[[str], None],
          alert: Alert, run: vipnet.Run, output: vipnet.Output,
          ask: Fetch = fetch) -> int:
    """keel database watch on a Patroni copy; 0, or 1 on a problem"""
    patroni = patroni_spec(doc) or {}
    problems = reconcile(root, doc, run, output, ask)
    cluster = ask(_url(patroni, "cluster"))
    found = alert_commit(root, patroni, cluster, alert)
    out(f"database watch: Patroni {patroni.get('scope')}: commits"
        f" {found or 'unknown: no leader'}")
    for one in problems:
        out(f"database watch: {one}")
    return 1 if problems else 0


def _read_state(root: str) -> dict:
    try:
        with open(os.path.join(root, STATE)) as fob:
            found = json.load(fob)
    except (OSError, ValueError):
        return {}
    return found if isinstance(found, dict) else {}


def _write(root: str, path: str, text: str) -> None:
    target = os.path.join(root, path)
    os.makedirs(os.path.dirname(target), mode=0o755, exist_ok=True)
    temporary = f"{target}.tmp"
    with open(temporary, "w") as fob:
        fob.write(text)
    os.replace(temporary, target)
