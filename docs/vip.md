# keel vip

The service VIP of a replicated appliance pair on the WireGuard mesh
(handbook decision 0049, its third round of 2026-10-04). A pair has one
VIP, `appliance.vip` in the spec of each of its two nodes: a `/128` of
the overlay's **VIP range**, `<prefix>::ffff:n`, the `/112` at the top
index of the seventh group, which no region owns (0051, keel#97): the
two members of a pair are normally in two regions, and either carries
the VIP, so the VIP belongs to neither region. `keel mesh invite` never
allocates from that range, and no node address or peer `allowed_ips` of
a spec may lie in it ([docs/mesh.md](mesh.md), "The address"). **The
primary is the node that holds it** (third round, point 2): there is no
role field beside it. The primary carries
the address on `wg0`; every other node of the mesh routes it to the
primary by listing it in the `allowed_ips` of the primary's peer entry.
Everything the pair serves to the mesh is reached at it; replication and
node-to-node traffic use the nodes' own addresses, never the VIP (0029).

```
keel vip pair ADDRESS                # once, on one node of the pair
keel vip unpair VIP                  # a VIP no longer used, with etcd
keel vip promote [--old-primary-gone]
keel vip status
keel vip check                       # keel-vip-check.timer
keel vip tend [--stopped]            # keel-vip.service, the root helper
keel vip control SOCKET              # its unprivileged controller
```

`keel vip pair ADDRESS`: `ADDRESS` is the **other node's overlay
address** (`fd2a:9c41:7e03::2:1`, the one `keel mesh status` lists it
at), not the VIP: the VIP is what both specs declare under
`appliance.vip`, and the record binds the two members to it.

### The reservation in etcd

With etcd, `keel vip pair` first **reserves the VIP**: one key,
`/keel/<mesh>/vips/<vip>/pair`, written by a compare-and-swap only when
it does not exist. The value names the mesh, the VIP, the two members
and the member that reserves (`by`). That member signs it with its node
signing key (decision 0048), over `keel vip reserve 1\n` and the
canonical JSON. A VIP another pair reserved is refused before anything
is signed, so uniqueness rests on etcd's consensus, not on any inviter.
The same two members that pair again find their own reservation. The
member asked to sign checks the reservation too: it signs only a pair
whose VIP etcd holds for that pair, so a node that skips the
reservation gets no signature.

Every reader checks the signature with the signing key its trust store
holds for `by`, and checks that `by` is a member the value names. A
value that is unsigned, or signed by a key the reader does not trust
for `by`, is an **alert**: keel prints `ALERT: the reservation of <vip>
in etcd ... is not signed by a member it names`, the VIP stays blocked,
and keel never overwrites or deletes the key. Find who wrote it. Remove
it as etcd's root user (`etcdctl del <key>`) only when no pair uses
the VIP.

The reservation is written on a **lease of 24 h**. When both members
signed the pair record, `keel vip pair` takes the key off its lease, so
it stays as long as the pair does. A pair whose other member never
signed lets its VIP go when the lease ends. When that last step fails,
`keel vip pair` says so and exits non-zero; run it again: it finds the
pair's reservation and keeps it.

**A timeout of etcd is tried again** (keel 0.23.89). When etcd does not
answer in time, on this node or on the member asked to sign, `keel vip
pair` says so and tries again after 2, 4, 8, 16, then 30 s, for up to
120 s. A cluster that forms over a poor link answers late. Every other
refusal is said at once.

`keel vip unpair VIP` **releases** a VIP no longer used: remove
`appliance.vip` from the spec of both members and apply first, then run
it on either member. It deletes the pair's reservation only at the
revision it read (a compare-and-swap), and never another pair's or an
unverified one. Each node keeps the pair record it holds: the record
binds the VIP to its two members on every node that took it.

Every member may write under `/keel/<mesh>/vips/` (the member role,
[docs/mesh.md](mesh.md), "etcd's users and roles"): the pair's own role
exists only once the pair does, so etcd cannot keep one member off
another pair's reservation. The signature makes a forged value visible.
A reservation is never a claim: a claim rests on the signed pair record,
which every node checks. Before etcd, the two signatures on the record
are what binds the VIP.

### VIPs paired before the range

Before 0.23.3 a VIP was an address of the `/112` of its members, for
example `fd2a:9c41:7e03::100`. After the upgrade such a pair keeps
working: a VIP outside the range stays valid when a signed pair record
already names it.

- **Validation and apply**: `appliance.vip` outside the range is valid
  on a node that keeps a pair record for that VIP
  (`/var/lib/keel/vip/<vip>.pair`).
- **Claims**: a node takes a claim for it when it keeps the same pair's
  record, or, when it keeps no record, when the VIP is inside the `/112`
  of a member's address, where every record signed before the range had
  its VIP.
- **`keel diff`** prints one information line,
  `appliance.vip.range: not compared (<vip> is outside the VIP range
  ...)`, which never changes the exit code.
- **A new pair** outside the range is refused: by `keel vip pair`, by
  the other member, which does not sign it, and by spec validation on a
  node that keeps no record. The same pair may sign its record again.

To move a VIP into the range, declare a VIP of the range on both
members, apply, and run `keel vip pair` again.

`keel database promote` moves the VIP first, with the same
`--old-primary-gone`, when the spec declares one. The units are shipped
by `keel-overlay-vip` (Keel-Linux/common), as the etcd overlay ships
etcd's; the code is keel's.

## The pair record

"Only the nodes of the pair may claim the VIP: the nodes whose spec
declares the same `appliance.vip`, and that are trusted members" (third
round, point 3). A node's word about its own spec is not enough for the
others, so the pair is bound by a **record**: the mesh, the VIP and the
two members' WireGuard keys, signed by both. `keel vip pair ADDRESS`,
run once the operator declared `appliance.vip` on both nodes, signs it
and sends it to the other node over the members' channel, which signs
it too only when its own spec declares that VIP and the record names
both, and both keep it (`/var/lib/keel/vip/<vip>.pair`). A trust root of
0048's amendment may sign in place of a member.

Every claim carries the record, and every node checks it: each signature
by the key its trust store holds for that member, the claim's holder one
of the two, the claim's VIP the record's, the VIP nobody's overlay
address and inside the overlay's VIP range (0051, keel#97; a pair made
before the range keeps its VIP, "VIPs paired before the range"). The first
record a node takes for a VIP is kept, and one naming other members is
refused. A release is taken only from the other member of the record.

## The move, and why it is not under the window

- **The holder carries it**: `ip -6 addr replace <vip>/128 dev wg0
  valid_lft N preferred_lft 0 nodad`. A deprecated address answers every
  connection made to it and is never the source of one the node makes,
  so the members' channel and every other node-to-node exchange keep the
  node's own overlay address. With etcd, N is what is left of the
  release time after the last renewal the majority confirmed, less the
  1 s the kernel may be late, so the kernel itself removes the address by that
  deadline unless a renewal gives it a new lifetime; before etcd it is
  carried for good.
- **Every other node routes it to the holder**: `wg set wg0 peer <holder>
  allowed-ips <holder>/128,<vip>/128`, which also takes it from the peer
  that had it, then the same list in `/etc/wireguard/wg0.conf`, so a
  restart keeps it. apply renders `wg0.conf` with each VIP routed to its
  holder (from the state below), so a move is never an overlay change to
  apply, and `inspect` reads the peers back without the VIP's `/128`, so
  a move is never drift in `keel diff`.

No step is under 0018's window (0029, extended by 0049): no key,
endpoint, kernel route or node's own address changes. The VIP is in the
overlay prefix and is nobody's address, which `spec validate` checks
(`appliance.vip`, [docs/spec.md](spec.md)), so it can capture no gateway
and no operator's client. The allocator of `keel mesh invite` reserves
every VIP the node knows or declares (0049).

## Claims and the epoch

A claim is a message the holder signs with its Ed25519 key, `keel vip
1\n` and the canonical JSON of the VIP, the holder's overlay address,
the pair record and an **epoch**, a counter that only grows. A node takes
a claim only when it is newer than the one it holds (a higher epoch, or
the same epoch and a lower public key), signed by the key its trust
store holds for the holder, for this mesh, from a peer at the address
the claim names, on a record it takes, and **at most 64 above the epoch
it knows**: a claim far above is refused, so no member can push the
epoch out of every honest node's reach.

On the members' channel, `POST /v1/vip` carries `claim` (the new holder
announces), `release` (the other member asks the holder to let go),
`epoch` (the newest claim a node took, which the asker checks itself)
and `pair` (the record, to be countersigned). A stale claim is refused
with 409 and the epoch known.

State, never the spec, one file per VIP under `/var/lib/keel/vip`,
root's and 0600: the newest claim taken, verbatim; whether this node is
**fenced** (it lost the VIP without letting it go: cut off, or away
while another took it; it never claims it again by itself, except by
the take-back of keel#360 when no node claimed after its own claim; a
promote here clears it, and so does keel database follow on a PostgreSQL
standby that is the holder's copy and caught up with it, after the
confirmed reseed, keel#166); whether it **released** it when asked (a
replica, not fenced); and with etcd the lease of its own claim. When the
lease was last renewed is never kept: a time of one boot means nothing
in the next.

## keel vip promote

On the node that is to become the primary, which must hold the pair
record:

1. it finds the newest claim: before etcd, the claim of the other
   member of the pair that this node holds, else that member is asked
   its epoch (every peer with `--old-primary-gone`); a release refused
   as stale asks the epoch, then the release again; with etcd, the
   counter;
2. when another node holds the VIP, it asks it to release, for the next
   epoch: **the old primary drops the address first and answers after**.
   When the old primary does not answer, **it refuses, unless
   `--old-primary-gone`**. With etcd and `--old-primary-gone`, it waits
   for the old primary's lease to expire, up to its TTL, and **never
   revokes another node's lease** (third round, point 5);
3. it claims at the next epoch. Before etcd, **the other member of the
   pair alone gates the handover** (keel#137): this node carries the VIP
   only once that member took the claim; when it refuses or does not
   answer, it exits non-zero and does not carry it. The members outside
   the pair are told after, in the background, and what each said is
   logged: one that is down no longer holds up the promote (two 10 s
   timeouts on keel 0.23.13). With `--old-primary-gone` the other member
   is declared gone, so every peer is asked and told, and **this node
   carries the VIP only when a majority of the peers that answered took
   it**; with no peer answering (a mesh of the two nodes alone, the
   other one gone), the operator's flag is the acceptance. With
   etcd, the claim is the counter's compare-and-swap. The promote adds
   the address at once, for what is left of the release time after it
   asked for the lease (the majority granted it and wrote the claim with
   it, as a renewal confirms it), and the controller extends it once it
   renewed the claim's lease; the promote checks that renewal before it
   returns (keel#138). A transaction
   that etcd does not answer in time may have committed (keel#135): the
   counter is read first; this node's own claim at the epoch is the
   claim made, and is recorded with its lease; another claim ends the
   promote; an unchanged counter is tried again with the same
   comparison, never a blind write, at most 3 times and none started
   30 s after the first, a lease older than 10 s replaced first. The
   leases of the tries that did not win are revoked, so a late
   transaction with one of them fails in etcd;
4. each peer routes the VIP with one `wg set`; one that did not answer
   takes it at its next check. With etcd, the peers are told in the
   background too.

With `--old-primary-gone`, the operator declared the other member of
the pair gone. **With etcd**, its lease fences it: each ask of it in
steps 2 and 4 waits at most 1.5 s (`keel.mesh.vipnode.GONE_BOUND`) and
does not hold up the other peers, the wait for its lease does not
change, and the ask goes on after the bound: the promote waits for it
before it returns, so a live old primary that is slow still gets the
release and the claim. `keel database promote` makes the database
follow the VIP before that wait, not after it: the wait for a dead node
is the channel's 10 s connect timeout, and the writes came back 12 s
after the VIP on a real pair (keel#169). A dead node cost the members'
channel's 10 s timeout each time, 30.5 s on a real pair (keel#108). **Without etcd**
nothing fences a live old primary, so every ask of it waits the
channel's full timeout, as before. Without etcd, an old primary that is
alive but cannot be reached keeps the VIP on its `wg0` and stays
writable until it learns the newer claim (its next `keel vip check`, at
boot and every minute): only the operator knows that it is gone.

An old primary that comes back, before etcd, learns the newer claim at
its next `keel vip check` (at boot, then every minute), drops the
address at once and is fenced. That it then turns read only, catches up
and rejoins as a replica is the database's part of 0049:
`keel-database-follow.path` runs `keel database follow` when the VIP's
state changes ([docs/replication.md](replication.md)).

`keel-vip-check.timer` is part of `keel-vip.service`, which needs etcd.
So on a pair without etcd, nothing ran `keel vip check` (keel#154). On a
node that declares `database.server`, `keel database follow` does the
check of the pair's VIP now: at boot, at each VIP change and at each
watch run. It asks the other members only when its newest claim is its
own and the VIP is not on `wg0`. A newer claim is taken, and the server
follows the holder in the same run. If a peer answers and none knows a
newer claim, the holder carries the VIP again. If the VIP lands on
`wg0` while the asks wait for a peer that does not answer (the promote
of a `cloud_simple` pair writes its claim before it carries the VIP),
follow stops waiting: the carry proves the claim, and the server turns
writable in that run, not after the channel's timeouts (keel#428). A
node without `database.server` still learns only from `keel vip check`.

## With etcd: the lease is the fence

A claim with etcd carries, signed into it, the ID of the lease that
holds it. Two keys per VIP:

| Key | What it holds |
| --- | --- |
| `/keel/<mesh id>/vip/<vip>/epoch` | the newest claim, kept for good: the counter |
| `/keel/<mesh id>/vip/<vip>/holder` | the same claim, attached to its lease; shown, and read by no decision |

A node claims only by one transaction: a new lease, the claim signed
with it at the next epoch, both keys written only when the counter is
still at the revision the node read. A stale claim, from a counter
another write has moved since, fails that comparison and is never
written. Every node takes from etcd only counter values it verifies as
above. The VIP's address is in the overlay's VIP range, no region's
(0051, keel#97), so the keys need no region of their own.

**Only the pair writes its keys, and what follows is defence in depth
behind that.** Since keel#83 the root signs every certificate etcd is
shown and names it after its member, so etcd's users are the members,
and once `keel mesh etcd reissue` has turned etcd's auth on, the keys
under `/keel/<mesh>/vip/<vip>/` are read-write for the pair's two
members alone and read-only for everyone else ([docs/mesh.md](mesh.md),
"etcd's users and roles"): a member outside the pair cannot write or
delete them, nor revoke a lease attached to them. The root's holder
gives a pair its role when one of its members sends it the pair record:
`keel vip pair` does, and `keel mesh etcd tend` sends it again on each
member of the pair, so a new pair claims once the holder has answered.
etcd 3.5 checks no permission for a lease's keep-alive, so any member
can still keep a lease alive by its ID, and with auth off (before the
reissue, or after its rollback) any member can write these keys; so no
decision rests on a key's value alone:

- **the holder decides only by its own lease.** A value written to the
  holder key, or the key deleted, neither fences it nor keeps it. A
  lease etcd says is gone after the holder was cut off past its release
  time expired: it fences the holder. One gone while the holder still
  renewed it with the majority was revoked, by anyone: the holder drops
  the address at that renewal (two seconds at most), lost nothing, and
  claims again at the next epoch by the counter's transaction, which
  serialises it with any claim of the other node. Revokes in a row
  never leave the pair fenced;
- **the other node of the pair claims only once the lease of the newest
  claim it verified is gone**, asked of etcd by the ID signed into that
  claim (TimeToLive), never because the holder key was deleted or
  rewritten. A lease that ends before its TTL ran out was revoked, and
  the holder learns that only at its next renewal, or, cut off, at its
  release time, so the other node waits a grace of 14 s (the release
  time, a renewal period and a call) after it saw the lease gone early,
  and by then the holder, connected, has usually claimed again. No
  double holder follows, and no outage longer than the TTL;
- a counter value that is no valid claim, or an older one, is ignored,
  and a claim's transaction replaces it.

keel-vip.service runs on every cloud advanced member of a formed
cluster, split as keel#75 splits an invite:

- **the root helper**, `keel vip tend`, with CAP_NET_ADMIN alone, which
  alone holds the state, the trust store and the signing key, and alone
  adds or removes the address and sets a peer's allowed-ips, each
  checked against the pair record. It starts the controller as the
  transient unit `keel-vip-control`, as the system user `_keel-vip`
  (keel#455, docs/mesh.md), no capability and the listener's sandbox,
  in its own network namespace. They meet on
  an abstract unix socket of that namespace, under a fresh name of 16
  random bytes the helper binds before it starts the controller and
  hands to it, so no process can take the name first: each end checks
  the other by SO_PEERCRED, the helper against the controller's unit's
  MainPID, the controller for root. The helper hands
  it etcd's root certificate and this member's certificate and key as
  memfds, writes them into the same memfds again when a renewal or
  `keel mesh etcd reissue` changes them, and sets no-new-privileges on
  itself when its unit did not;
- **the controller**, `keel vip control`, which faces etcd and the
  overlay and asks the helper for every change:
  - it asks etcd with etcdctl over gRPC (keel.mesh.etcdclient), each
    call a process handed the memfds as /proc/self/fd paths, so the key
    is in no file; about 35 ms of process before etcd answers, measured
    on the design case's links by tests/test_etcd_auth_netns.py, within
    the 2 s a call may take. A call that fails or prints anything but
    etcd's JSON is no renewal;
  - **the holder renews its lease every 2 s, and carries the address
    only while the last renewal the majority confirmed is under 15 s
    old**, counted from the renewal's send on CLOCK_BOOTTIME (suspend
    counts), kept in the controller's memory, and **enforced by the
    kernel**: each confirmed renewal gives the address the rest of the
    15 s as its lifetime, so it is gone by then whatever becomes of the
    controller, stopped, restarting, crashed or frozen. A controller
    that starts after a restart leaves an address a previous one gave a
    lifetime to the kernel and extends it only once it renewed the same
    lease itself; one with no lifetime (an older keel's) it drops. After
    a reboot there is nothing to extend. A renewal counts once a
    linearizable read, which needs the majority, answers after it,
    whichever member relays it: the controller asks this member's etcd
    first, then the others of the cluster record, so the holder renews
    while its own etcd restarts. Any error of etcd is no renewal;
  - every node follows the counter and takes a newer claim as from the
    channel;
  - the other node of the pair claims as above: 0020's automatic
    failover, which etcd's three voters make possible. It announces the
    claim on the channel for the nodes that are not cloud advanced
    (third round, point 4). When the lease expired at its due time, and
    the controller saw it alive before, the claim also states that the
    old primary is gone (`/var/lib/keel/vip/old-primary-gone`, with
    the epoch of the claim, in the state directory that the unit may
    write, keel#178). Then a PostgreSQL primary commits
    alone, as after `--old-primary-gone` (keel#165,
    `docs/replication-postgresql.md`). A revoked lease, or one that the
    controller never saw alive, states nothing.

`--stopped`, the unit's `ExecStopPost`, drops every VIP the node
carries, **except while the unit restarts**: a restart job of the unit
(an upgrade's `try-restart`), or a helper that died, which Restart=always
starts again 2 s later (`$SERVICE_RESULT` other than `success`). Then an
address with a lifetime stays, and the kernel removes it at the release
time unless the next controller renews the lease. On a restart job,
the helper first lets the controller carry the VIP one more time, so
the address has the lifetime of a fresh renewal (keel#244); after a
crash, it has the lifetime of the last renewal. `--stopped` asks etcd
nothing: the unit's `RestrictAddressFamilies=AF_UNIX AF_NETLINK`
prevents it from reaching etcd, and a renewal tried there used 2.5 s
and got no answer, time the next controller needs to start and renew
(keel 0.23.94). A `systemctl stop`, the
overlay disabled by `keel spec apply`, or a shutdown drops it at once.
The unit has no start limit, so it is never left stopped for good.

**The TTL is 20 s, the release 15 s.** etcd cannot expire a lease before
TTL seconds after the last renewal it answered, so a holder cut off from
the majority has dropped the VIP at least 5 s before any other node can
win it.
Against etcd's 5 s election timeout ([docs/mesh.md](mesh.md),
"Timeouts"): a re-election in the majority takes 5 to 10 s, during which
renewals fail, but etcd gives every lease its full TTL again on a leader
change, so 15 s rides out one re-election without a move. The release
was 10 s before keel#167: the kernel then ended the address about 8 s
after the last confirmed renewal, and a cut of the site of etcd's
leader took 7.4 s to a new leader on real nodes. The holder dropped the
VIP for 2 to 4 s, and its database stopped. etcd's leader
renews a lease by itself, without the majority, so a leader cut off
would answer renewals until it steps down, up to two election timeouts;
it cannot answer the linearizable read. The cut off holder so drops the
VIP at most 19 s after the last renewal the majority confirmed (one
renewal period and a call's timeout late), and the lease expires no
sooner than 20 s after it (25 s when the majority elects a new leader,
which gives the lease an election timeout more). The address's lifetime
makes the kernel drop it sooner, by 14 s after that renewal, also
for a frozen process (a stopped container), which no controller can
cover: `tests/test_vip_upgrade_netns.py` (d).

### The old holder takes its VIP back (keel#360)

In the real test of keel#358 on a PostgreSQL pair, the holder A's mesh
was cut for 70 s while B was still reseeding after an earlier cut of
its own. B was fenced, as a node with no full copy is, so it did not
claim. A was cut past its release time, so its lease expired and it
was fenced on its own claim. After the cut both nodes were fenced, and
the pair had no writable server until `keel database promote
--old-primary-gone` by hand.

Now the controller of a node that is fenced on its own claim (not
released) takes the VIP back when, for `TAKE_BACK` (21 s, below), no
read of etcd has shown one of these false, and the read of the turn
that claims, which needs the majority, shows them all true:

- the counter still holds this node's own claim, byte for byte. No node
  claimed after it, so no node took a write after it, and this node
  holds every write of the pair;
- the lease of that claim is gone (-1).

A read that fails proves nothing, so it does not start the wait again:
at 250 ms with loss, a call to etcd fails now and then, and with a
wait that started again at each failure, a failure each 10 s kept the
pair with no writable server (keel 0.23.123; the real test claimed
32.5 s after the fence, not about 22 s).

`TAKE_BACK` is `GRACE` (19 s) and two turns of the controller. The other
member claims within `GRACE` of the end of the lease when it can: it is
then neither fenced nor released, so its copy was caught up (keel#166).
So when it can claim, it claims first, and the old holder stays fenced
(0049). When it does not claim, it is fenced (still reseeding, not
caught up), released, or gone. The take-back is the counter's
transaction on the revision read, at the next epoch, so a claim of the
other member can only come first, never beside it: two holders cannot
follow.

The claim writes `/var/lib/keel/vip/taken-back` with its epoch first.
The root half writes it only when the claim it held was its own and it
was fenced on it. For PostgreSQL, keel database follow promotes the
standby that follows nobody with no drain and commits alone until the
other member streams ([docs/replication-postgresql.md](replication-postgresql.md)).
A MariaDB holder that is read only and replicates from nobody is made
writable after the wait for its replica, as after a restart (keel#242).
The other member then follows the new claim and reseeds or rejoins from
the old holder.

A claim of the other member at a newer epoch stops the take-back for
good: the counter then holds that claim.

### The holder's doubt (keel#195)

The holder renews its lease every 2 s. When its last renewal that the
majority confirmed is 6 s old (`DOUBT`), the controller marks its
doubt: its root half writes `/var/lib/keel/vip/<vip>.unconfirmed`.
The holder keeps the VIP, as before, until the release at 15 s. At
the next confirmed renewal the mark goes. A mark that an earlier
controller left goes at the first renewal that the new one confirms,
so a stale mark only keeps the node read only, never writable.

The mark is for the database: `keel database follow` turns a MariaDB
holder read only while the mark is there, with the fence of keel#186,
and `keel database watch` does not lift it
([docs/replication.md](replication.md)). On a cut MariaDB holder, a
write that waits for the replica returns OK when the dump thread to
the cut replica ends. With `net.ipv4.tcp_retries2 = 5` that is about
12.6 s after the cut, before the release. 6 s is above the longest
normal gap between two confirmed renewals (a renewal period and a
call, 4 s). An etcd re-election that stops renewals for more than 6 s
turns the MariaDB holder read only for the rest of it. That costs
writes for some seconds, and it loses no acknowledged write.

A PostgreSQL holder cannot be read only while it runs. When the mark is
there and the holder commits with no standby (its synchronous line is
empty: it commits alone, or the watch fell back), `keel database
follow` stops its server as its first step, before its lock and before
any ask of the other member (keel#366). A MariaDB holder is made read
only there too, with its clients ended, before the follow asks anything
of the other member. The same first step makes a MariaDB server read
only, with its clients ended, when the VIP's state names another holder
(or this node released, or was fenced) and the server is still
writable: under a load of 40 to 74 the old holder stayed writable for
2 min 23 s behind the lock of `keel database watch`, and a background
job of the application committed there (the comment of keel#386). With
the synchronous line a
commit is acknowledged only once the standby has it, so a holder whose
commits wait is left running. The timing, with t0 the send of the last
renewal that the majority confirmed: the mark is at t0 + 6 s, plus one
turn and one call (at most 2.2 s), and the stop comes at once after it.
The other member claims at the earliest at t0 + 19 s (`GRACE`, a lease
that ended early) or t0 + 20 s (the TTL): etcd counts a lease's time
from a renewal that it answered, which is at or after its send.

### The statement that the holder commits alone (keel#366)

A holder that commits with no standby acknowledges writes that the
other member may not have. If the other member claimed on the end of
its lease, the old holder's rejoin would discard those writes. Decision
0045, section 11, limit 2: the move waits until the replica is caught
up. So the holder writes a statement to etcd before it empties its
synchronous line, `/keel/<mesh id>/etcd/alone/<vip>`, with its claim as
the value. It writes it in one transaction on the revision of the
counter that holds its claim; a holder cut off from the majority cannot
write it, and then it does not commit alone (and the watch does not fall
back). The other member's controller reads the statement before it
claims on the end of the lease, and does not claim while the statement
holds the counter's claim; its claim's transaction compares the
statement's revision as it read it. The old holder then takes the VIP
back when it returns (keel#360). If it never returns, `keel database
promote --old-primary-gone` on the other member claims with no regard to
the statement. The holder removes the statement once its synchronous
line is back and its standby flushed the position that the holder had
written once the standby was synchronous again, in the same run when the
standby flushes it within 10 s. A statement of an older
claim stops nothing, and the next holder removes it. A holder that
commits alone with a new claim (the take-back after a fallback, or the
claim after a revoked lease) writes the statement of the new claim in
the claim's own transaction, which compares the statement's revision as
read (keel 0.23.126: until then a second cut, before the follow wrote it,
let the other member claim); the follow and the watch write it too when
it is missing, and when they cannot, the synchronous line comes back and
the commits wait
(`keel.mesh.vipalone`, `keel.system.dbpgalone`).

**The alert (keel#368).** When the statement stops its claim, the other
member's controller marks the stop in the VIP's state directory
(`/var/lib/keel/vip/<vip>.stopped`, with the epoch and the lease of the
holder's claim), through its root half. Neither half of keel-vip.service
can reach the monitor's channels, so `keel database follow`, which
keel-database-follow.path starts at the mark, sends one alert through
the monitor's channels (check `database-pair-stopped`), before its lock
and before any ask of the holder. The alert names the case (decision
0045, section 11, limit 2) and the command for the operator: `keel
database promote --old-primary-gone` on this node, only when the old
holder is lost for good. It goes once for each epoch and lease
(`/var/lib/keel/database/stopped-alerted`); `keel database watch` sends
it when no channel took it, or when the mark came while the follow ran.
The node never claims by itself.

**A planned promote (keel#368).** `keel vip promote` and `keel database
promote` without `--old-primary-gone` refuse, and change nothing, while
the statement holds the counter's claim: the move would discard the
writes that the holder acknowledged alone. A statement that cannot be
read refuses too. Otherwise the claim's transaction compares the
statement's revision as read, so a statement written after the read
fails the claim. With `--old-primary-gone` the operator takes that loss.

**The doubt before a promotion (keel#370).** A follow can start before
the doubt mark. Just before it promotes a standby (with or without a
drain), and again just before the holder commits alone, the follow reads
the mark again, and refuses while it is there. Before a promotion it
also writes the pair's synchronous line back when an earlier claim or
fallback left it empty, so the promoted server acknowledges no write
until etcd holds its statement. keel-database-follow.path starts no run
for a change that comes while the unit is active, so `keel database
follow` runs again, at most twice, when the VIP's state directory
changed during a run.

### The margin between the two holders (keel#126)

etcd gives a lease's time to live in whole seconds, rounded down. A
lease with less than 1 s left shows 0, and a renewal in that second
keeps it. Thus only -1 shows a lease that is gone: it expired at etcd's
leader, or somebody revoked it, and no renewal can keep it. The other
node of the pair, and `keel vip promote`, claim only on -1.

Before 0.23.9, they also claimed on 0. In CI run 37892870474
(`etcd-auth / trixie`, on a loaded runner), A, the holder, was cut off
for 10.1 s. After the heal, its renewals failed for some seconds more.
Its first renewal that the majority confirmed came in the last second of
its lease. In that second, B read 0 and claimed. Both carried the VIP
for 0.2 to 0.4 s, until A took B's newer claim from the counter at its
next turn (1 s at most).

The margin now, with s the send time of the holder's last renewal that
the majority confirmed:

| Event | When, at the latest or at the earliest |
| --- | --- |
| the holder's controller drops the address | s + 15 s + one turn (0.2 s) + one call to the helper |
| the kernel removes the address | s + 15 s at the latest: the lifetime is int(15 - age) - 1 s, and the kernel can be 0.25 s late (EXPIRY_SLACK, 1 s, covers that and a busy work queue) |
| etcd's leader gets that renewal | r, not before s |
| the lease expires | r + 20 s, not before s + 20 s (an election in the majority adds an election timeout) |
| the other node claims | when etcd shows -1: not before the expiry |

The old holder's address is gone at s + 15 s. A claim is possible at
s + 20 s at the earliest. The margin is 5 s or more.

On the design case (250 ms ±25 ms, 2% loss on each leg), a renewal gets
to the leader at about s + 0.16 s (half a round trip and the start of
etcdctl). The lease thus expires at about s + 20.16 s, and the margin is
about 5.2 s. Delay and loss move r later, or make the renewal fail,
which is no renewal: they make the margin larger, never smaller. This
is also true on a loaded runner (a round trip of 2.1 s was seen). The
two hosts' clocks measure intervals only; a rate error of 100 ppm is 2
ms in 20 s.

## Upgrading a pair without downtime

The maintainer's requirement of 2026-10-10: an `apt full-upgrade` on any
node of the pair, or on any etcd member, neither drops the VIP nor moves
it, beyond a short blip, measured below.

What each package does on upgrade:

| Package | On upgrade | The VIP |
| --- | --- | --- |
| `keel-overlay-vip` | `try-restart keel-vip.service`, never a stop first; nothing started that was stopped | kept: the address and its lease survive the restart (above) |
| `keel` | restarts its own units (the members' channel, sync, etcd's tend); a trigger in `keel-overlay-vip` try-restarts `keel-vip.service`, so the new code runs | kept, as above |
| `etcd-server` | `restart etcd.service`, through keel-overlay-etcd's gate: one member at a time ([docs/mesh.md](mesh.md), "keel mesh etcd gate, and upgrades") | kept: the holder renews through the other members while its own etcd restarts |

The procedure, one node at a time:

1. on the node, `keel mesh upgrade-check`: 0 when every other etcd
   member is healthy and none restarts; it also says whether this node
   holds the VIP;
2. `apt full-upgrade` on it; a second node's etcd restart waits in its
   gate until this one is back, so a fleet tool that runs apt on several
   at once loses no majority, only time;
3. once `keel mesh upgrade-check` passes again, the next node. **The
   holder last**, or, to take no risk with it at all, `keel vip promote`
   on the replica first: a planned move, about 3 to 4 s with no answer
   (the vip job's (b)), and the upgraded replica serves meanwhile;
4. a reboot (a new kernel) is a planned move too: promote the replica
   first, as above. Rebooted, a node carries nothing until its own claim
   is renewed, and a former holder never claims again by itself.

The first upgrade *into* the keel that keeps the address over a restart
still blips once on the holder: the old helper, in memory, drops it as
it stops, and the new controller carries it again at its first renewal.

Measured in CI (`vip-upgrade / trixie`, links of 250 ms ±25 ms with 2%
loss, three runs), the longest gap in a third node's answers to the VIP,
pinged every 50 ms. Gaps this short are the links' own loss: the address
never left wg0. Before keel 0.21.0, the same restart of the holder's
keel-vip.service cost 2.8 to 3.2 s, and its helper killed 4.4 s:

| Restart, as the package does it | Gap | Failover |
| --- | --- | --- |
| keel-vip.service on the holder (try-restart) | 0.12 to 0.30 s | none |
| keel-vip.service on the replica | 0.13 to 0.28 s | none |
| the holder's helper killed (Restart=always, 2 s) | 0.14 to 0.17 s | none |
| etcd on the third member, the holder, the replica (10 to 15 s each, through the gate) | 0.13 to 0.39 s | none |

The holder's controller frozen (SIGSTOP) is no upgrade, but the kernel's
part shows there: the address was gone 6.2 to 6.9 s after the freeze, and
the replica carried the VIP once the lease expired, 21 s after it, never
both at once. Before, the frozen holder kept it until the replica's claim
reached it: both carried it for 0.8 s.

## The check address (decision 0045, section 10 A)

Each node of a pair serves `https://<name>/.well-known/keel/primary`.
The DNS servers of Keel DNS check it with `ifurlup`, and give the
address of a node only while it answers 200 with the body
`keel-primary <token>`. It answers 200 only when all of these are true
at the time of the request:

1. `/var/lib/keel/role` says `role=primary` for the VIP of the pair.
2. The VIP is on `wg0`.
3. The mark of the holder's doubt, `/var/lib/keel/vip/<vip>.unconfirmed`,
   is not there.
4. The newest claim this node knows is its own, not fenced and not
   released.
5. The database accepts writes: MariaDB `read_only` is off, or
   PostgreSQL is not in recovery. A pair of files only has no database
   to ask.

The node must also hold the token of the pair. Otherwise the answer is
503. It never redirects.

`keel-primary-check.socket` listens on `/run/keel/primary-check.sock`.
nginx of keel-web passes the request there before Anubis. At the first
request, the socket starts `keel vip serve-check`. It examines the five
conditions once each second (a round longer than that is followed at
once), and keeps the last result. A request gets 200 only while the last
result passed and is less than 3 s old, and while the files of conditions
1 to 3 still say so: they are read again at each request, with no
process started, so a pass never outlives a drop of the VIP, a role file
that changed, or the doubt. Thus a failure of keel gives a refusal, never
two nodes with 200: a stopped responder gives nginx no answer (nginx
then answers 503), a hung examination leaves a result that becomes too
old, and an examination that fails is a refusal.

The database is asked through one client that stays open for the life
of the responder (keel#378): each round sends `SELECT
pg_is_in_recovery();` (MariaDB: `SELECT @@global.read_only;`) and a
marker of the round, and reads the answer before that marker. Under
load, a new `psql` for each round took a median of 1.2 s and more than
2.5 s in 1 round of 4, and a healthy primary answered 503 for up to 27 s
at a time. On an open client a question takes milliseconds. Its limit is
0.8 s (a new client has 2.5 s), so a round with no answer and the next
round land within 3 s. A client that gives no answer in time is killed,
and that round is no refusal: the last pass stays, with its own time,
and ends at 3 s as before. A client that ended is started again in the
same round; a database that refuses the connection, is stopped, or is
read only is a refusal at once. The spec and the node's own key are read
again only when their file changed, and the VIP is read from
`/proc/net/if_inet6`, so a round starts no process. The first request
after a start waits up to 1.5 s for the first round. The responder writes
one journal line each time its verdict changes, with the reason and the
time of the round. keel writes no marker
file for this, because a marker stays when keel stops.

**The token** is a random value of the pair, in
`/var/lib/keel/primary-check/token` (0600). It is public, because the
body is public, but it is not the VIP. `keel database watch` makes it
on the primary when there is none, and never replaces it. On the
replica, it asks the other member for it on the members' channel (the
shared secret `pair/check-token`) at each run while it has none, and
once an hour after that. It takes the other member's value when it
differs. A peer with an older keel refuses the name with 400, and the
replica asks again later.

## What status, inspect and diff show

`keel vip status`, also at the end of `keel mesh status`: each VIP this
node declares or routes, the role (on the pair's nodes), the epoch and
holder, fenced or released, the etcd lease, whether wg0 carries it and
which peer the table routes it to. `keel inspect` writes `appliance.vip`
from the spec the installer emitted, and reports beside the spec one line
per VIP: the role, the epoch and holder, fenced, and on the live system
carried and routed to. That is what the follow-up of tracker#57 reads to
bind Webmin per role. `keel diff` compares `appliance.vip` like any field
and the peers without the VIP.

## Tests

- the claims, their order, the state file and the routing in and out of
  the overlay's file, pure (`tests/test_mesh_vip.py`);
- the pair record: `keel vip pair`, the countersignature, a trust root's
  signature, a member's address or another region as the VIP, a claim
  by a trusted member outside the pair, a record of its own making, an
  epoch jump, a release from outside the pair, the majority a promote
  needs, the allocator (`tests/test_mesh_vippair.py`);
- promote, release, the announcement, the check and the channel's
  refusals, before etcd, with a pair and a third node in one process
  (`tests/test_mesh_vipmove.py`, `tests/vip_helpers.py`);
- the counter's compare-and-swap, the lease signed into a claim, a
  counter value that is no claim, the root half's checks, the
  controller's renewal, carry, following and failover, a holder
  restarted or rebooted with its state, an error of etcd, a member
  outside the pair putting an old claim or the current one without its
  lease under the holder key, deleting it, putting an old claim under
  the counter, and revoking the holder's lease, twice in a row and with
  the holder cut off too, a lease in its last second (etcd shows 0) not
  gone for the other node nor for promote, and promote through etcd, on
  a fake etcd with a clock that gives the time to live as etcd does
  (`tests/test_mesh_vipetcd.py`), the client's lease and transaction
  calls against a recording etcdctl, a failed or unparseable call never
  a renewal (`tests/test_mesh_etcdclient.py`), the pair's role
  (`tests/test_mesh_etcd_auth.py`);
- the helper and the controller over their socket, the fresh abstract
  name the helper binds (the old fixed name taken by another process
  changes nothing) and the credentials checks, the credentials as memfds,
  written again into them when they change, a controller
  with capabilities refused, no-new-privileges, and the controller's
  unit (`tests/test_mesh_vipbridge.py`); a two-node mesh promoted with
  `--old-primary-gone` (`tests/test_mesh_vippair.py`);
- the wiring: the channel, the commands, `keel database promote`, the
  spec, inspect and apply's rendering (`tests/test_mesh_vipwiring.py`,
  `tests/test_mesh_vipedges.py`);
- end to end, `tests/test_vip_netns.py` runs `tests/vip_netns.py` as root
  in a network namespace that routes for three others, on links of
  250 ms ±25 ms with 2% loss measured first (judged by the minimum round
  trip), the real wg-quick and etcd 3.5. Each node runs the members'
  channel (its listener without capabilities), and keel vip tend as a
  systemd unit joined to its namespace with keel-vip.service's sandbox,
  which starts the controller as its own unit: the controller's uid and
  capabilities, and the helper's bounding set, are read from the
  kernel. A and B are paired with `keel vip pair`, C routes the VIP and
  pings it every 50 ms; a sampler reads every node's wg0 every 200 ms,
  and a watcher (`tests/vip_overlap.py`), a process of its own, reads
  every node in a tight loop, in a palindromic order with CLOCK_MONOTONIC,
  and proves each instant two nodes carry it (keel#126).
  (a) A promotes and C reaches the VIP; (b) B promotes, planned, A
  releases first, and the longest gap in C's answers is the downtime;
  (c) B, made etcd's leader, is cut off: it drops the VIP within the
  release time and A claims it once B's lease expired; (d) healed, B
  never carries it again; (e) B's claim at its old epoch is refused by C
  on the channel and by etcd's compare; (f) B promoted again, C made
  etcd's leader, and B, a follower, cut off: the same; (g) B promoted
  again, C, outside the pair, writes the old claim and the current one
  without its lease under the holder key and deletes it (nothing moves),
  then revokes the holder's lease twice in a row: each time it drops the
  VIP at its next renewal and a node carries it again within the TTL.
  At no sample, and at no instant the watcher reads, do two nodes carry
  it. In CI, `vip / trixie`, with systemd booted.
- upgrades: the address's lifetime and its arithmetic, a renewal giving
  it a new one, a restarted controller keeping a bounded address and
  dropping one with none, `--stopped` on a restart, a crash and a stop,
  the controller's endpoints (`tests/test_mesh_vipupgrade.py`); etcd's
  gate and `keel mesh upgrade-check` on a fake etcd
  (`tests/test_mesh_etcdgate.py`); end to end,
  `tests/test_vip_upgrade_netns.py` on the nodes and links above:
  keel-vip.service try-restarted on the holder three times and on the
  replica, the holder's helper killed, etcd restarted through its gate on
  C, the holder A and B in turn, C held down while B's gate waits and
  `upgrade-check` names C, and the holder's controller frozen (SIGSTOP),
  the kernel dropping the address. No failover, never two holders, and
  under 1 s without an answer for each upgrade-style restart. In CI,
  `vip-upgrade / trixie`.
