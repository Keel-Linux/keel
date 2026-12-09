# Copyright (c) 2026 KeelLinux maintainers
"""keel vip promote, check and status (decision 0049, third round)

**`keel vip promote`**, on the node that is to become the primary, with
or without a database (`keel database promote` calls it):

1. it finds the newest claim: before etcd, every peer is asked its epoch
   at once and each answer's claim is checked; with etcd, the counter;
2. when another node holds the VIP, it asks that node to release it, for
   the next epoch, and waits for the answer: the old primary drops the
   address first (release before take). **When the old primary does not
   answer, it refuses, unless `--old-primary-gone`**: only the operator
   knows that. With etcd and `--old-primary-gone`, it waits for the old
   primary's lease to expire, up to its TTL, and never revokes it
   (third round, point 5);
3. it claims at the next epoch: before etcd, signed and carried at once;
   with etcd, by the counter's compare-and-swap, carried by the
   controller once the claim stands;
4. it announces the claim to every peer on the members' channel; each
   routes the VIP to this node with one `wg set`.

No step is under 0018's window (0029, 0049): only WireGuard's table of
which peer owns the VIP's /128 changes, and the address on the holder.

**`keel vip check`**, at boot and on keel-vip-check.timer: every VIP this
node knows or declares, each peer asked its epoch; a newer claim is
taken (an old primary that comes back drops the address at once), the
table and wg0.conf set again from what this node holds, and the address
dropped from a node that does not hold it. Without etcd, the holder
carries it again after a restart once a peer answered and none knows a
newer claim; with etcd, that is the controller's.

**`keel vip status`**, also part of `keel mesh status`: each VIP, the role,
the epoch and holder, whether this node carries it, which peer the table
routes it to, whether this node is fenced, and the lease.
"""

import json
import threading
import time
from collections.abc import Callable
from datetime import datetime

from keel import exits
from keel.mesh import etcd, etcdstate, signing, vipetcd, vipmsg, vipnet
from keel.mesh import vipalone, vipnode, vippair, vipreserve
from keel.mesh import vip as vipstate
from keel.mesh.etcdclient import EtcdError, absent, modified
from keel.mesh.memberlink import LinkError
from keel.mesh.node import NodeError
from keel.mesh.protocol import ProtocolError
from keel.mesh.signing import SigningError
from keel.mesh.vip import Claim
from keel.mesh.vipnode import Here, VipError
from keel.network.wireguard import same_key

# a promote asks this member's etcd with keel's usual timeout (10 s), not
# the controller's short one: a member just back from a partition answers
# once it caught up, and an operator's command can wait for it
# how long a promote with etcd waits for the controller to carry the VIP
CARRY_WAIT = 15.0
# how long it waits for the old holder's key to go: a lease revoked by a
# release goes at once; one left to expire goes within its TTL, which a
# leader change extends by an election timeout
GONE_WAIT = vipetcd.TTL + 20.0
POLL = 0.5
ACCEPTED = ("applied", "known")
# how long keel vip pair retries a timeout of etcd, and the longest wait
# between two tries: a cluster that forms over a poor link answers late
# (BR2 9387, keel 0.23.87: one read timed out and the replica never
# paired). Every other refusal is said at once
PAIR_RETRY_S = 120
PAIR_BACKOFF_S = 2
PAIR_BACKOFF_MAX_S = 30
_sleep = time.sleep
_clock = time.monotonic


def with_etcd(here: Here) -> bool:
    """Whether this node moves its VIP through etcd: a cloud advanced
    member of a formed cluster"""
    try:
        return etcd.ready(here.node.document()) and \
            etcdstate.cluster(here.root) is not None
    except (NodeError, etcdstate.StateError):
        return False


def promote(here: Here, gone: bool, out: Callable[[str], None],
            then: Callable[[], int] | None = None,
            alone: bool = False) -> int:
    """`keel vip promote`: this node becomes the VIP's holder. `then`
    runs once the promote succeeded, before the late asks of a gone old
    primary are joined: keel database promote makes the database
    writable there, not after the members' channel's timeout (keel#169).
    `alone` is keel database promote --old-primary-gone: a fenced
    PostgreSQL standby may take the VIP then, and only then"""
    def after(code: int) -> int:
        return then() if then is not None and code == exits.OK else code
    try:
        document = here.node.document()
        vip = vipstate.declared(document)
        if vip is None:
            out("this node declares no appliance.vip: it replicates nothing,"
                " and has no VIP to take")
            return exits.MESH_REFUSED
        problem = vipstate.problem(vip, here.overlay(),
                                   vippair.kept_vips(here.root))
        if problem:
            out(problem)
            return exits.MESH_REFUSED
        from keel.system import dbfollow, dbpgfollow
        refusal = dbpgfollow.promote_refusal(here.root, document, alone) \
            or dbfollow.promote_refusal(here, document, gone)
        if refusal:
            out(refusal)
            return exits.MESH_REFUSED
        if not gone:
            files_first(here, document, out)
        if not with_etcd(here):
            return after(promoted(here, vip, gone, out))
        if not gone:
            return after(promoted_etcd(here, vip, gone, out))
        here = without_waiting(here, vip)
        try:
            return after(promoted_etcd(here, vip, gone, out))
        finally:
            if vipnode.finished(here):
                out("an ask of the old primary is still running after the"
                    " members' channel's timeouts")
    except (VipError, NodeError, ValueError, SigningError) as e:
        out(f"keel vip promote: {e}")
        return exits.APPLY_FAILED


def files_first(here: Here, document: dict,
                out: Callable[[str], None]) -> None:
    """A planned promote waits until this replica needs no file of the
    holder, up to filehold.PROMOTE_LIMIT, while the holder still serves
    (keel#383); after the limit, one alert, and the promote goes on"""
    from keel.system import filehold
    try:
        left, why = filehold.caught_up(here.root, document,
                                       filehold.PROMOTE_LIMIT, out)
        if left != 0:
            out("the promote goes on before this node has every file;"
                " the old primary sends the rest back when it joins as"
                " the replica")
            filehold.alert_late(here.root, "keel vip promote",
                                filehold.PROMOTE_LIMIT, left, why, out)
    except Exception as e:  # noqa: BLE001 - never stops the promote
        out(f"the files were not checked before the promote: {e}")


def without_waiting(here: Here, vip: str) -> Here:
    """With --old-primary-gone and etcd formed, the operator declared the
    other member of the pair gone: every ask of it (the release, the
    announcement) waits at most vipnode.GONE_BOUND, so a dead node no
    longer costs 10 s each time (keel#108). The promote still waits for
    its lease to go, and never revokes it (0049): the lease fences it.
    The ask goes on after the bound and the promote waits for it before
    it returns, so a live old primary that is slow still gets the
    release and the claim. Without etcd nothing fences a live old
    primary, so nothing is bounded there"""
    try:
        pair_record = vipnode.kept(here, vip)
        own = here.own_key()
    except VipError:
        return here
    other = {vipnode.peer_at(here, key) for key in pair_record.members
             if not same_key(key, own)} - {None}
    return vipnode.bounded(here, other) if other else here


def pair(here: Here, at: str, out: Callable[[str], None],
         sleep=None, clock=None) -> int:
    """`keel vip pair ADDRESS`: the pair record of this node's VIP with
    the peer at ADDRESS, signed by both and kept by both. A timeout of
    etcd, here or at the member asked to sign, is tried again with a
    backoff for up to PAIR_RETRY_S; the reservation a try made is this
    pair's, so the next try finds it"""
    sleep = sleep or _sleep
    clock = clock or _clock
    deadline = clock() + PAIR_RETRY_S
    wait = PAIR_BACKOFF_S
    while True:
        said: list[str] = []
        code = _pair_once(here, at, said.append)
        if code == exits.OK or \
                not any(vipreserve.transient(line) for line in said) or \
                clock() + wait > deadline:
            for line in said:
                out(line)
            return code
        out(f"keel vip pair: etcd did not answer in time; trying again in"
            f" {wait} s")
        sleep(wait)
        wait = min(wait * 2, PAIR_BACKOFF_MAX_S)


def _pair_once(here: Here, at: str, out: Callable[[str], None]) -> int:
    try:
        vip = vipstate.declared(here.node.document())
        if vip is None:
            out("this node declares no appliance.vip: there is no pair to"
                " record")
            return exits.MESH_REFUSED
        peer = next((one.public_key for one in here.node.peers("")
                     if one.address == at), None)
        if peer is None:
            out(f"{at} is no peer of this node")
            return exits.MESH_REFUSED
        own = here.own_key()
        draft = vippair.made(here.mesh_id(), vip, (own, peer))
        problem = vipnode.new_pair_problem(here, draft)
        if problem:
            out(problem)
            return exits.MESH_REFUSED
        etcd_mode = with_etcd(here)
        if etcd_mode:
            # the VIP is one pair's across the mesh: reserved by a
            # compare-and-swap before the other member is asked to sign
            problem = vipreserve.reserve(
                vipetcd.local(here), draft, own, signer(here),
                vipnode.signer_of(here))
            if problem:
                out(problem)
                return exits.MESH_REFUSED
        mine = vippair.sign(here.root, draft, own)
        answer = here.say(vipmsg.PAIR, at, {"pair": mine.dumps()})
        both = vippair.loads(json.loads(answer.decode()).get("pair"))
        if both.record() != draft.record():
            raise VipError("the peer answered another pair record")
        problem = vipnode.record_problem(here, both)
        if problem:
            raise VipError(problem)
        vippair.write(here.root, both)
    except (LinkError, VipError, NodeError, ValueError, SigningError,
            ProtocolError) as e:
        out(f"keel vip pair: {e}")
        return exits.MESH_REFUSED
    out(f"{vip} is the VIP of {own} and {peer}, signed by both")
    if not etcd_mode:
        return exits.OK
    return paired_in_etcd(here, both, own, out)


def signer(here: Here) -> Callable[[bytes], str]:
    return lambda message: signing.sign(here.root, message)


def paired_in_etcd(here: Here, both: vippair.Pair, own: str,
                   out: Callable[[str], None]) -> int:
    """With etcd, once both members signed: the reservation kept for
    good, and the pair's role asked of the root's holder"""
    try:
        problem = vipreserve.kept(vipetcd.local(here), both, own,
                                  signer(here), vipnode.signer_of(here))
    except (EtcdError, SigningError) as e:
        problem = str(e)
    if problem:
        out(f"the reservation of {both.vip} in etcd is not kept for good"
            f" ({problem}): it ends {vipreserve.TTL // 3600} h after it"
            " was made. Run keel vip pair again: it finds this pair's"
            " reservation and keeps it")
        return exits.APPLY_FAILED
    # the pair's two members alone may write its keys in etcd: the
    # root's holder grants the role (keel.mesh.etcdauth)
    from keel.mesh import etcdauth
    for line in etcdauth.announce(etcd.Etcd(here.node, here.clock,
                                            here.err)):
        out(line)
    return exits.OK


def unpair(here: Here, text: str, out: Callable[[str], None]) -> int:
    """`keel vip unpair VIP`: this pair's reservation of a VIP no longer
    used released in etcd, so another pair may reserve it"""
    try:
        vip = vipstate.address(text)
        if vipstate.declared(here.node.document()) == vip:
            out(f"this node's appliance.vip is {vip}: remove it from the"
                " spec of both members and apply, then release it")
            return exits.MESH_REFUSED
        if not with_etcd(here):
            out("this node is in no formed etcd cluster: nothing is"
                " reserved, so nothing is released")
            return exits.OK
        problem = vipreserve.release(vipetcd.local(here), here.mesh_id(),
                                     vip, here.own_key(),
                                     vipnode.signer_of(here))
    except EtcdError as e:
        out(f"etcd did not answer: {e}")
        return exits.APPLY_FAILED
    except (VipError, NodeError, ValueError, SigningError) as e:
        out(f"keel vip unpair: {e}")
        return exits.MESH_REFUSED
    if problem:
        out(problem)
        return exits.MESH_REFUSED
    out(f"{vip}: its reservation in etcd is released. Each node keeps"
        " the pair record it holds")
    return exits.OK


def released(here: Here, vip: str, newest: Claim, epoch: int, gone: bool,
             out: Callable[[str], None]) -> bool:
    """The old holder asked to release; whether to go on"""
    out(f"asking the primary, {newest.holder} at {newest.address}, to"
        f" release {vip}…")
    try:
        here.say("release", newest.address, {"vip": vip, "epoch": epoch})
    except (LinkError, VipError, SigningError) as e:
        if not gone:
            out(f"the primary at {newest.address} did not release it: {e}."
                " Nothing was changed. Only you know whether that node is"
                " gone: if it is, run keel vip promote --old-primary-gone")
            return False
        out(f"the primary at {newest.address} did not answer ({e});"
            " --old-primary-gone: it will drop the VIP when it learns the"
            " newer claim")
        return True
    out(f"released by {newest.address}")
    return True


# the announcements to the members outside the pair, told after the
# handover in the background (keel#137); `announced` waits for them.
# BACKGROUND False tells them before the promote returns (the tests that
# read the peers right after a promote)
PENDING: list[threading.Thread] = []
BACKGROUND = True


def pair_peer(here: Here, vip: str) -> str | None:
    """The other member of the pair's overlay address, or None"""
    try:
        record = vipnode.kept(here, vip)
        own = here.own_key()
    except VipError:
        return None
    return next((vipnode.peer_at(here, key) for key in record.members
                 if not same_key(key, own)), None)


def promoted(here: Here, vip: str, gone: bool,
             out: Callable[[str], None]) -> int:
    """Before etcd: release, take, announce. The other member of the
    pair alone gates the handover (keel#137): its epoch, its release,
    its taking the claim, each waited for in full (nothing fences a live
    old primary without etcd); the members outside the pair are told
    after, in the background. With --old-primary-gone the other member
    is declared gone, so every peer is asked and the claim is carried
    on a majority of those that answer, as before"""
    other = None if gone else pair_peer(here, vip)
    if other is None:
        return promoted_by_all(here, vip, gone, out)
    own = here.own_key()
    held = vipnode.current(here, vip)
    # the other member's claim known here: the release is asked at the
    # next epoch at once, and its epoch only when it refuses that as
    # stale (two round trips with it, not three)
    known = held.claim is not None and not same_key(held.claim.holder, own)
    newest = held.claim if known else asked_epoch(here, vip, other, held,
                                                  out)
    if newest is not None and same_key(newest.holder, own) and \
            held.holds(own) and vipnet.carried(
                here.iface(), vip, here.node.output):
        out(f"this node holds {vip} already, at epoch {newest.epoch}")
        return exits.OK
    epoch = (newest.epoch if newest else 0) + 1
    if newest is not None and not same_key(newest.holder, own):
        why = asked_release(here, vip, newest, epoch, out)
        if why == STALE and known:
            newest = asked_epoch(here, vip, other, held, out)
            epoch = (newest.epoch if newest else 0) + 1
            why = None if newest is None or same_key(newest.holder, own) \
                else asked_release(here, vip, newest, epoch, out)
        if why:
            out(f"the primary at {newest.address} did not release it: {why}."
                " Nothing was changed. Only you know whether that node is"
                " gone: if it is, run keel vip promote --old-primary-gone")
            return exits.MESH_REFUSED
    made = vipnode.signed_claim(here, vip, epoch)
    vipnode.hold(here, made, False)
    what = vipnode.announce(here, made, {other}).get(
        other, "unreachable: not a peer of this node")
    out(f"  {other}: {what}")
    if what not in ACCEPTED:
        vipnode.release(here, vip, lambda lease: None)
        out(f"the other member of the pair, at {other}, did not take the"
            f" claim at epoch {epoch}: this node does not carry {vip}")
        return exits.MESH_REFUSED
    if not vipnode.carry_held(here, vip):
        out(f"the VIP could not be added to {here.iface()}")
        return exits.APPLY_FAILED
    out(f"this node holds {vip} at epoch {epoch}, on {here.iface()},"
        " taken by the other member of the pair; the other peers are told"
        " in the background")
    in_background(here, made, {other})
    return exits.OK


STALE = "stale"


def asked_epoch(here: Here, vip: str, other: str, held,
                out: Callable[[str], None]) -> Claim | None:
    """The newest claim this node and the other member of the pair know"""
    answers = vipnode.epochs(here, vip, {other})
    for at, one in answers.items():
        if isinstance(one, str):
            out(f"  {at}: {one}")
    claims = [one for one in answers.values() if isinstance(one, Claim)]
    return vipnode.newest(claims + ([held.claim] if held.claim else []))


def asked_release(here: Here, vip: str, newest: Claim, epoch: int,
                  out: Callable[[str], None]) -> str | None:
    """The holder asked to release, for `epoch`: None once it did, STALE
    when it knows that epoch or a newer one, else why not"""
    out(f"asking the primary, {newest.holder} at {newest.address}, to"
        f" release {vip}…")
    try:
        here.say("release", newest.address, {"vip": vip, "epoch": epoch})
    except (LinkError, VipError, SigningError) as e:
        if "stale release" in str(e):
            out(f"the primary at {newest.address} knows a newer epoch;"
                " asking it")
            return STALE
        return str(e)
    out(f"released by {newest.address}")
    return None


def in_background(here: Here, made: Claim, told_already: set[str]) -> None:
    """The claim told to every other peer in a thread of its own, not a
    daemon (the process ends after it), what each said logged"""
    peers = {one.address for one in here.node.peers("")} - told_already
    if not peers:
        return

    def tell() -> None:
        for at, what in sorted(vipnode.announce(here, made, peers).items()):
            here.err(f"vip {made.vip}: {at}: {what}")
    if not BACKGROUND:
        tell()
        return
    worker = threading.Thread(target=tell)
    PENDING.append(worker)
    worker.start()


def announced(timeout: float | None = None) -> int:
    """Wait for the announcements in the background; how many there were"""
    done = 0
    while PENDING:
        PENDING.pop(0).join(timeout)
        done += 1
    return done


def promoted_by_all(here: Here, vip: str, gone: bool,
                    out: Callable[[str], None]) -> int:
    """Every peer asked and told, the claim carried on a majority of the
    peers that answer (the flag is the acceptance when none does)"""
    own = here.own_key()
    held = vipnode.current(here, vip)
    answers = vipnode.epochs(here, vip)
    claims = [one for one in answers.values() if isinstance(one, Claim)]
    newest = vipnode.newest(claims + ([held.claim] if held.claim else []))
    for at, one in answers.items():
        if isinstance(one, str):
            out(f"  {at}: {one}")
    if newest is not None and same_key(newest.holder, own) and \
            held.holds(own) and vipnet.carried(
                here.iface(), vip, here.node.output):
        out(f"this node holds {vip} already, at epoch {newest.epoch}")
        return exits.OK
    epoch = (newest.epoch if newest else 0) + 1
    if newest is not None and not same_key(newest.holder, own) and \
            not released(here, vip, newest, epoch, gone, out):
        return exits.MESH_REFUSED
    made = vipnode.signed_claim(here, vip, epoch)
    vipnode.hold(here, made, False)
    said = told(here, made, out)
    accepted = sum(1 for what in said.values() if what in ACCEPTED)
    answered = accepted + sum(1 for what in said.values()
                              if what.startswith("refused"))
    # a majority of the peers that answered refusing it, or none
    # answering, is no acceptance; with --old-primary-gone, none answering
    # is what the operator said (in a two-node mesh, the only peer is the
    # one that is gone), and the flag is the acceptance
    if (answered and accepted * 2 <= answered) or (not answered and
                                                   not gone):
        vipnode.release(here, vip, lambda lease: None)
        out(f"the claim at epoch {epoch} was taken by {accepted} of the"
            f" {answered} peer(s) that answered: not a majority, so this"
            f" node does not carry {vip}. Nothing routes it here but the"
            " peers that took it; keel vip status on them says which")
        return exits.MESH_REFUSED
    if not vipnode.carry_held(here, vip):
        out(f"the VIP could not be added to {here.iface()}")
        return exits.APPLY_FAILED
    out(f"this node holds {vip} at epoch {epoch}, on {here.iface()},"
        f" taken by {accepted} of {answered} peer(s)")
    return exits.OK


def told(here: Here, made: Claim,
         out: Callable[[str], None]) -> dict[str, str]:
    said = vipnode.announce(here, made)
    for at, what in sorted(said.items()):
        out(f"  {at}: {what}")
    missed = [at for at, what in said.items() if what not in ACCEPTED]
    if missed:
        out(f"{len(missed)} peer(s) did not take the claim now; each takes"
            " it at its next keel vip check, and routes the VIP to the old"
            " primary until then")
    return said


def current_claim(here: Here, vip: str,
                  now: vipetcd.Seen) -> Claim | None:
    """The newest claim this node knows: its own record, or the
    counter's when that one is newer and verified here"""
    held = vipnode.current(here, vip).claim
    found = now.epoch
    if found is not None and (held is None or found.epoch > held.epoch) \
            and vipnode.verified(here, found) is None:
        return found
    return held


def gone_lease(here: Here, vip: str, lease: str | None,
               wait: float) -> vipetcd.Seen | None:
    """The VIP's keys once `lease` is gone, or once this node's own
    controller claimed meanwhile, waited for; None when it lives on"""
    own = here.own_key()
    deadline = here.monotonic() + wait
    while True:
        try:
            client = here.local()
            now = vipetcd.seen(client, here.mesh_id(),
                               here.err).get(vip) or vipetcd.Seen(vip)
            if now.epoch is not None and same_key(now.epoch.holder, own):
                return now
            if lease is None or vipetcd.gone(client.time_to_live(lease)):
                return now
        except EtcdError:
            pass
        if here.monotonic() >= deadline:
            return None
        here.sleep(POLL)


def promoted_etcd(here: Here, vip: str, gone: bool,
                  out: Callable[[str], None]) -> int:
    """With etcd: release, compare-and-swap, the controller carries"""
    own = here.own_key()
    try:
        now = vipetcd.seen(here.local(), here.mesh_id(),
                           here.err).get(vip) or vipetcd.Seen(vip)
    except EtcdError as e:
        out(f"etcd did not answer: {e}. With etcd, the VIP moves only"
            " through it")
        return exits.APPLY_FAILED
    holder = current_claim(here, vip, now)
    if holder is not None and same_key(holder.holder, own) and \
            vipnode.current(here, vip).holds(own):
        out(f"this node holds {vip} already, at epoch {holder.epoch}")
        return exits.OK
    extra: list[dict] = []
    if holder is not None and not same_key(holder.holder, own):
        refused, extra = alone_refusal(here, vip, now, gone)
        if refused:
            out(refused)
            return exits.MESH_REFUSED
        epoch = max(now.epoch.epoch if now.epoch else 0, holder.epoch) + 1
        why = asked_release(here, vip, holder, epoch, out)
        if why and not gone:
            out(f"the primary at {holder.address} did not release it: {why}."
                " Nothing was changed. Only you know whether that node is"
                " gone: if it is, run keel vip promote --old-primary-gone")
            return exits.MESH_REFUSED
        if why is None:
            # it dropped the address first and revoked its own lease; the
            # compare-and-swap is on the counter alone: claimed at once
            # (keel#138), on the counter read before the release
            return claimed_etcd(here, vip, now, own, out, extra)
        out(f"the primary at {holder.address} did not answer ({why});"
            " --old-primary-gone: it will drop the VIP when it learns the"
            " newer claim")
        out("waiting for the primary's lease to go"
            f" (at most {GONE_WAIT:g} s)…")
        now = gone_lease(here, vip, holder.lease, GONE_WAIT)
        if now is None:
            out("the primary's lease is still alive: nothing was claimed."
                " keel never revokes another node's lease")
            return exits.MESH_REFUSED
        if now.epoch is not None and same_key(now.epoch.holder, own):
            return raced(here, vip, own, out)
    return claimed_etcd(here, vip, now, own, out, extra)


ALONE_REFUSED = (
    "refused: the primary of {vip} stated in etcd that it commits alone,"
    " so this node may lack writes that it acknowledged, and a move now"
    " discards them (decision 0054, amendment of 2026-12-06). Nothing was"
    " changed. Wait until its standby streams again: the statement goes"
    " once the standby has every write (keel database status). Only when"
    " that node is lost for good, run keel database promote"
    " --old-primary-gone here: the writes that only it acknowledged are"
    " then lost"
)


def alone_refusal(here: Here, vip: str, now: vipetcd.Seen, gone: bool
                  ) -> tuple[str, list[dict]]:
    """A planned promote and the holder's statement that it commits
    alone (keel#368): why it is refused, or the comparison of the
    statement as read for the claim's transaction, so a statement
    written after this read fails the claim. With --old-primary-gone the
    operator takes that loss: no refusal and no comparison. A statement
    that cannot be read refuses: nothing proves there is none"""
    if gone:
        return "", []
    key = vipalone.key(here.mesh_id(), vip)
    try:
        statement, revision = vipalone.stated(here.local(), here.mesh_id(),
                                              vip)
    except EtcdError as e:
        return (f"refused: etcd did not say whether the primary commits"
                f" alone ({e}). Nothing was changed"), []
    if vipalone.stops(statement, now.epoch.raw if now.epoch else None):
        return ALONE_REFUSED.format(vip=vip), []
    return "", [modified(key, revision) if revision else absent(key)]


def claimed_etcd(here: Here, vip: str, now: vipetcd.Seen, own: str,
                 out: Callable[[str], None],
                 extra: list[dict] | None = None) -> int:
    """The claim by compare-and-swap on the counter read in `now`, the
    address carried, the peers told; `extra` more comparisons for its
    transaction (the holder's statement as read, keel#368)"""
    try:
        made = vipetcd.claim(
            here.local(), here.mesh_id(), vip, now,
            vipnode.current(here, vip).epoch,
            lambda which, epoch, lease: vipnode.signed_claim(
                here, which, epoch, lease), here.monotonic, extra or None)
    except EtcdError as e:
        out(f"etcd did not take the claim: {e}")
        return exits.APPLY_FAILED
    if made is None:
        return raced(here, vip, own, out)
    vipnode.hold(here, made[0], False, made[1])
    out(f"this node holds {vip} at epoch {made[0].epoch}, by etcd's lease"
        f" {made[1]}")
    # the majority granted the lease and wrote the claim with it after
    # `asked`, as a renewal would confirm it: the address is carried now,
    # for what is left of the release time after that moment, and the
    # controller extends it once it renewed (keel#138: the wait for its
    # next renewal was most of a planned promote's write gap)
    carried = vipnode.carry_held(here, vip, here.monotonic() - made[2])
    # etcd holds the claim; the peers are told in the background (keel#137),
    # as soon as the address is here, so they route the VIP to it at once
    out("the peers are told in the background")
    if carried:
        in_background(here, made[0], set())
    if not carried_soon(here, vip):
        out(f"keel-vip.service did not carry {vip} on {here.iface()} and"
            f" renew its lease within {CARRY_WAIT:g} s: is it running? The"
            f" address goes {vipetcd.RELEASE_AFTER:g} s after the claim, and"
            f" the lease {vipetcd.TTL} s after its last renewal")
        return exits.APPLY_FAILED
    if not carried:
        in_background(here, made[0], set())
    return exits.OK


def raced(here: Here, vip: str, own: str,
          out: Callable[[str], None]) -> int:
    """The compare-and-swap lost: to this node's own controller, or to
    another node"""
    try:
        now = vipetcd.seen(here.local(), here.mesh_id(),
                           here.err).get(vip)
    except EtcdError as e:
        out(f"etcd did not answer: {e}")
        return exits.APPLY_FAILED
    if now is None or now.epoch is None or \
            not same_key(now.epoch.holder, own):
        out("another claim came first: nothing was claimed here; keel vip"
            " status says who holds it")
        return exits.MESH_REFUSED
    out(f"this node holds {vip} at epoch {now.epoch.epoch}, claimed by its"
        " controller")
    held = vipnode.current(here, vip)
    if now.epoch.lease and (held.claim is None or
                            held.claim.raw != now.epoch.raw or
                            held.lease != now.epoch.lease):
        # this node's own claim in etcd that its file does not hold with
        # its lease (a transaction that committed after its answer was
        # lost, keel#135): recorded, so the controller renews the lease
        # and carries the address
        problem = vipnode.verified(here, now.epoch)
        if problem:
            out(f"this node's claim in etcd is not taken: {problem}")
            return exits.APPLY_FAILED
        try:
            vipnode.hold(here, now.epoch, False, now.epoch.lease)
        except VipError as e:
            out(f"this node's claim in etcd is not taken: {e}")
            return exits.APPLY_FAILED
    if not carried_soon(here, vip):
        out(f"keel-vip.service did not add {vip} to {here.iface()} within"
            f" {CARRY_WAIT:g} s: is it running?")
        return exits.APPLY_FAILED
    return exits.OK


def carried_soon(here: Here, vip: str) -> bool:
    """Whether keel-vip.service carries the VIP within CARRY_WAIT: the
    address on wg0 and, for a claim on an etcd lease, a renewal of that
    lease by the controller (its time to live goes up), since the promote
    adds the address itself for the release time alone (keel#138)"""
    deadline = here.monotonic() + CARRY_WAIT
    lease = vipnode.current(here, vip).lease
    first = None
    while True:
        if vipnet.carried(here.iface(), vip, here.node.output):
            if lease is None:
                return True
            try:
                left = here.local().time_to_live(lease)
            except EtcdError:
                left = None
            now = here.monotonic()
            if left is not None:
                if first is None:
                    first = (now, left)
                elif left > first[1] - (now - first[0]) + 1:
                    return True
        if here.monotonic() >= deadline:
            return False
        here.sleep(POLL)


def check(here: Here, out: Callable[[str], None]) -> int:
    """`keel vip check`: learn newer claims, set the table again"""
    try:
        own_vip = vipstate.declared(here.node.document())
        vips = sorted(set(vipstate.known(here.root)) |
                      ({own_vip} if own_vip else set()))
        etcd_mode = with_etcd(here)
        for vip in vips:
            checked(here, vip, etcd_mode, out)
    except (VipError, NodeError, ValueError) as e:
        out(f"keel vip check: {e}")
        return exits.APPLY_FAILED
    return exits.OK


def checked(here: Here, vip: str, etcd_mode: bool,
            out: Callable[[str], None], answers: dict | None = None) -> None:
    """keel vip check for `vip`; `answers` are the peers' answers when the
    caller asked them already (keel#428)"""
    if answers is None:
        answers = vipnode.epochs(here, vip)
    claims = [one for one in answers.values() if isinstance(one, Claim)]
    newest = vipnode.newest(claims)
    if newest is not None and vipnode.take(here, newest):
        out(f"vip {vip}: took epoch {newest.epoch}, held by"
            f" {newest.holder}")
    held = vipnode.current(here, vip)
    mine = held.holds(here.own_key())
    live = vipnet.carried(here.iface(), vip, here.node.output)
    if live and not mine:
        problem = vipnet.drop(here.iface(), vip, here.node.run,
                              here.node.output)
        out(f"vip {vip}: dropped, this node does not hold it"
            f"{': ' + problem if problem else ''}")
    elif mine and not live and not etcd_mode and \
            any(not isinstance(one, str) for one in answers.values()):
        if vipnode.carry_held(here, vip):
            out(f"vip {vip}: carried again, epoch {held.epoch}")
    vipnode.routed(here, vip, held.holder)


def lines(here: Here, live: bool, now: datetime | None = None) -> list[str]:
    """What status prints of the VIPs; `live` False off the live system"""
    try:
        doc = here.node.document()
        own_vip = vipstate.declared(doc)
    except (NodeError, ValueError) as e:
        return [f"vip: {e}"]
    vips = sorted(set(vipstate.known(here.root)) |
                  ({own_vip} if own_vip else set()))
    if not vips:
        return ["vip: none (this node declares no appliance.vip and routes"
                " no other pair's)"]
    try:
        own = here.own_key()
    except VipError:
        own = None
    found = []
    for vip in vips:
        try:
            held = vipnode.current(here, vip)
        except VipError as e:
            found.append(f"vip {vip}: {e}")
            continue
        found += one_vip(here, vip, held, doc, own, own_vip, live)
    return found


def one_vip(here: Here, vip: str, held: vipstate.Held, doc: dict,
            own: str | None, own_vip: str | None, live: bool) -> list[str]:
    whose = "this node's appliance.vip" if vip == own_vip else \
        "another pair's, routed"
    found = [f"vip {vip}: {whose}"]
    if vip == own_vip:
        found.append(f"  role: {vipstate.role(doc, held, own)}")
    if held.claim is None:
        found.append("  holder: none known yet")
    else:
        found.append(f"  epoch {held.epoch}, held by {held.holder} at"
                     f" {held.claim.address}")
    if held.fenced:
        found.append("  fenced: this node lost it while cut off or away, and"
                     " takes it again only by keel vip promote here")
    if held.released:
        found.append("  released: this node let it go when asked, and waits"
                     " for the new holder's claim")
    if held.lease:
        found.append(f"  etcd lease {held.lease}")
    if not live:
        found.append("  not the live system: wg0 not read")
        return found
    carried = vipnet.carried(here.iface(), vip, here.node.output)
    to = vipnet.routed_to(here.iface(), vip, here.node.output)
    found.append("  carried here: " + {True: "yes", False: "no"}.get(
        carried, "unknown (ip did not answer)"))
    found.append(f"  routed to: {to or 'no peer'}")
    return found

