# Copyright (c) 2026 KeelLinux maintainers
"""Apply the object_store section: Garage on the mesh (decision 0103)

The step comes after the overlay network, so wg0 carries the mesh
address that Garage binds to. It writes, as keel.system.garage renders
them:

- the node key of this node, derived from the RPC secret and the mesh
  address, before the first start of Garage (Garage makes a random key
  when there is none). A different key is replaced only while Garage has
  not run on the node: a node that ran is a member of the cluster under
  its old key, and a new key makes it a new node. keel then refuses and
  says why;
- the copy of the RPC secret that the garage user reads (mode 0600);
- /etc/garage.toml;
- the local endpoint of an application, where Nginx is installed: a
  file that `nginx -t` refuses is put back as it was; then a reload.

Then it starts garage.service, or restarts it when the key, the secret
or the configuration changed. The unit and the garage user come from
keel-overlay-garage; the appliance step only enables the unit, so
Garage never starts before its key is there (keel.system.appliance).
"""

import os
from dataclasses import dataclass, replace

from keel.inspect.accounts import passwd_entries
from keel.inspect.constants import PASSWD
from keel.inspect.tree import File, Tree
from keel.inspect.units import UnitState, read_units
from keel.spec.errors import SpecError
from keel.spec.secretstore import read_secret_file
from keel.spec.validate_store import KEY, OVERLAY, own_address, \
    secret_value_error
from keel.system import garage
from keel.system.actions import Action, InstallNginxFile, MakeDir, Note, \
    Refuse, Run, Step, WriteFile

FIELD = KEY
DIR_MODE = 0o700
SECRET_MODE = 0o600
PUBLIC_MODE = 0o644
# what Garage writes in its metadata directory once it has run
RAN_MARKERS = ("db.sqlite", "db.lmdb", "db.fjall", "cluster_layout")


@dataclass(frozen=True)
class StoreState:
    own: str
    peers: tuple[str, ...]
    # why the files cannot be rendered (the secret, openssl); None if fine
    problem: str | None = None
    secret: str = ""
    node_key: bytes = b""
    peer_ids: tuple[tuple[str, str], ...] = ()
    found_key: bytes | None = None
    found_pub: bytes | None = None
    secret_copy: File | None = None
    config: File | None = None
    endpoint: File | None = None
    nginx: bool = False
    has_run: bool = False
    user: bool = False
    missing_dirs: tuple[str, ...] = ()
    unit: UnitState | None = None


def wanted(doc: dict) -> bool:
    return (isinstance(doc.get(KEY), dict)
            and (doc.get("overlays") or {}).get(OVERLAY) == "enabled")


def observe_store(root: str, doc: dict, live: bool) -> StoreState | None:
    """What the step reads; None when the spec has no store here"""
    own = own_address(doc)
    if not wanted(doc) or own is None:
        return None
    section = doc[KEY]
    peers = tuple(garage.compressed(str(peer["address"]))
                  for peer in section.get("peers") or ())
    tree = Tree(root)
    found = StoreState(
        own=own, peers=peers,
        found_key=read_bytes(tree, garage.NODE_KEY),
        found_pub=read_bytes(tree, garage.NODE_PUB),
        secret_copy=tree.read(garage.SECRET_COPY),
        config=tree.read(garage.CONFIG),
        endpoint=tree.read(garage.ENDPOINT),
        nginx=os.path.isdir(tree.path(garage.NGINX_DIR)),
        has_run=any(tree.exists(f"{garage.META}/{name}")
                    for name in RAN_MARKERS),
        user=garage.USER in passwd_entries(tree.read(PASSWD)),
        missing_dirs=tuple(one for one in (garage.HOME, garage.META,
                                           garage.DATA)
                           if not os.path.isdir(tree.path(one))),
        unit=read_units(tree, (garage.UNIT,), live)[garage.UNIT],
    )
    return keys(found, section.get("rpc_secret"))


def keys(found: StoreState, reference: object) -> StoreState:
    """The secret, the node key of this node and the ids of its peers"""
    path = reference.get("file") if isinstance(reference, dict) else None
    try:
        text = read_secret_file(str(path)).strip()
    except SpecError as e:
        return replace(found, problem=f"rpc_secret: {e}")
    problem = secret_value_error(text)
    if problem:
        return replace(found, problem=f"rpc_secret: {path}: {problem}")
    secret = bytes.fromhex(text)
    try:
        key = garage.node_key(garage.node_seed(secret, found.own))
        ids = tuple((address, garage.public_key(
            garage.node_seed(secret, address)).hex())
            for address in found.peers)
    except garage.GarageKeyError as e:
        return replace(found, problem=f"the node keys: {e}")
    return replace(found, secret=text, node_key=key, peer_ids=ids)


def read_bytes(tree: Tree, relative: str) -> bytes | None:
    try:
        with open(tree.path(relative), "rb") as fob:
            return fob.read()
    except OSError:
        return None


def plan_object_store(state: StoreState | None, live: bool,
                      available: frozenset[str]) -> list[Step]:
    if state is None:
        return []
    if state.problem:
        return [Step(FIELD, (Refuse(state.problem),))]
    if not state.user:
        return [Step(FIELD, (Refuse(
            f"there is no {garage.USER} user: keel-overlay-garage makes it"
            " and owns garage.service; install it, then apply again"),))]
    key = key_actions(state)
    if any(isinstance(action, Refuse) for action in key):
        return [Step(FIELD, tuple(key))]
    actions: list[Action] = [
        MakeDir(one, DIR_MODE, garage.USER, f"make /{one}")
        for one in state.missing_dirs]
    actions += key
    actions += file_actions(state)
    restart = any(isinstance(action, WriteFile) and action.path in (
        garage.NODE_KEY, garage.SECRET_COPY, garage.CONFIG)
        for action in actions)
    actions += endpoint_actions(state, live, available)
    actions += unit_actions(state, restart, live, available)
    if all(isinstance(action, Note) for action in actions):
        actions.append(Note(f"unchanged (/{garage.CONFIG}, the node key"
                            f" and {garage.UNIT})"))
    return [Step(FIELD, tuple(actions))]


def key_actions(state: StoreState) -> list[Action]:
    key, pub = state.node_key, state.node_key[garage.SEED_BYTES:]
    actions: list[Action] = []
    if state.found_key != key:
        if state.found_key is not None and state.has_run:
            return [Refuse(
                f"/{garage.NODE_KEY} holds another node key, and Garage"
                " ran on this node: it is a member of the cluster under"
                " that key, and a new key makes it a new node. keel does"
                " not replace it. Check rpc_secret and the mesh address;"
                " to make the node new, remove it from the layout, move"
                f" /{garage.HOME} away, and apply again")]
        actions.append(WriteFile(
            garage.NODE_KEY, key, SECRET_MODE, garage.USER,
            f"write /{garage.NODE_KEY}, the node key derived from"
            " rpc_secret and the mesh address (never printed)"))
    if state.found_pub != pub:
        actions.append(WriteFile(
            garage.NODE_PUB, pub, PUBLIC_MODE, garage.USER,
            f"write /{garage.NODE_PUB}, node id {pub.hex()[:16]}"))
    return actions


def file_actions(state: StoreState) -> list[Action]:
    actions: list[Action] = []
    if state.secret_copy.text != state.secret + "\n":
        actions.append(WriteFile(
            garage.SECRET_COPY, state.secret + "\n", SECRET_MODE,
            garage.USER, f"write /{garage.SECRET_COPY}, the copy of"
            " rpc_secret that Garage reads"))
    config = garage.render_config(state.own, state.peer_ids)
    if state.config.text != config:
        actions.append(WriteFile(
            garage.CONFIG, config, PUBLIC_MODE, None,
            f"write /{garage.CONFIG}: RPC and S3 on {state.own},"
            f" {len(state.peers)} peer(s), 3 copies, consistent"))
    return actions


def endpoint_actions(state: StoreState, live: bool,
                     available: frozenset[str]) -> list[Action]:
    if not state.nginx:
        return [Note(f"no /{garage.NGINX_DIR}: no local endpoint on this"
                     " node, which serves no application")]
    text = garage.render_endpoint(state.own, state.peers)
    if state.endpoint.text == text:
        return []
    summary = (f"write /{garage.ENDPOINT}: the local endpoint on"
               f" {garage.ENDPOINT_LISTEN}, this node first, then"
               f" {len(state.peers)} peer(s)")
    if not live:
        return [WriteFile(garage.ENDPOINT, text, PUBLIC_MODE, None, summary)]
    if "nginx" not in available or "systemctl" not in available:
        return [WriteFile(garage.ENDPOINT, text, PUBLIC_MODE, None, summary),
                Note("nginx or systemctl not found: Nginx reads the"
                     " endpoint at its next start")]
    return [InstallNginxFile(garage.ENDPOINT, text, summary),
            Run(("systemctl", "reload", "nginx.service"),
                "reload nginx.service: the local endpoint changed")]


def unit_actions(state: StoreState, restart: bool, live: bool,
                 available: frozenset[str]) -> list[Action]:
    if not live or "systemctl" not in available:
        return []
    if not state.unit.is_running:
        return [Run(("systemctl", "start", garage.UNIT),
                    f"start {garage.UNIT}: its node key and configuration"
                    " are there")]
    if restart:
        return [Run(("systemctl", "restart", garage.UNIT),
                    f"restart {garage.UNIT}: its node key, secret or"
                    " configuration changed")]
    return []
