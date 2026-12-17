# The instance spec

One file describes one instance (brief section 5.2). This document describes
the format as implemented, not as planned. Every example uses IPv6.

Default path: `/etc/keel/instance.yaml`, overridable with `$KEEL_SPEC` or
`--spec`. The final path is a maintainer decision (brief section 11).

## How to read the tables

| Marking | Meaning |
| --- | --- |
| read | Validated and rendered into the conf by `spec apply` today |
| system | Validated, and converged by `spec apply --system` ([docs/apply.md](apply.md)); without the flag `apply` warns that the section was left alone |
| accepted | Validated, but `spec apply` does not act on it yet; `apply` prints a warning where the gap is silent otherwise |

Anything not listed is rejected. Unknown keys are errors at every level, so a
typo fails validation instead of being ignored.

## What `apply` produces

`apply` renders the spec into shell `export` lines and writes them to the conf
file (default `/etc/inithooks.conf`, mode 0600). Those are the variables the
existing firstboot hooks already source, which is why an appliance gains a
declarative front end without any hook changing.

If the conf file already holds something other than whitespace, `apply` leaves
it alone, warns, and exits 0. The spec never overwrites a preseed.

With `--system`, `apply` then converges the `users`, `locale` and `monitor`
sections and `security.alerts` against the system itself (accounts,
authorized keys, timezone, language, where alerts are mailed, what monit
watches),
only where they differ, and never touches a password. That phase, its flags
and what it never does are in [docs/apply.md](apply.md).

## Top level

```yaml
version: 1
```

| Field | State | Notes |
| --- | --- | --- |
| `version` | read | Must be `1`. Absent or different is an error |

The other top level keys are `instance`, `network`, `tls`, `secrets`, `app`,
`hub`, `security`, `first_login_wizard`, `preseed`, `users`, `locale`,
`database`, `monitor`, `appliance`, `installation`, `overlays`, `firewall`,
`object_store` and `mail`, each optional and each a mapping except `first_login_wizard`. A file with `version: 1` and nothing else is valid and renders to an
empty conf.

## instance

```yaml
instance:
  hostname: blog
  fqdn: blog.example.org
```

| Field | State | Conf variable | Notes |
| --- | --- | --- | --- |
| `instance.hostname` | read, system | `HOSTNAME` | A domain name. A path, a port or an empty label is an error. `apply --system` renames a running machine to it ([docs/apply.md](apply.md)) |
| `instance.fqdn` | read, system | `FQDN` | Same validation as `hostname`. `apply --system` also writes the `/etc/hosts` entry that makes `hostname -f` answer it, which no upstream hook writes ([docs/apply.md](apply.md)); without `--system`, `apply` warns that it was not written |

## network

```yaml
network:
  managed_by: host
  interfaces:
    eth0:
      ipv6:
        method: static
        address: 2001:db8:1::10/64
        gateway: fe80::1
  nameservers:
    - 2001:db8:1::53
    - 2001:db8:1::54
```

| Field | State | Notes |
| --- | --- | --- |
| `network.managed_by` | read | `host` or `file`. Default: `host` on a container, `file` otherwise, decided at apply time |
| `network.interfaces.<name>.ipv6.method` | read | One of `static`, `dhcp`, `auto`, `manual`, `none`. `auto` is an address from a router advertisement (SLAAC), `dhcp` an address from a DHCPv6 lease; see "auto and dhcp are two things" below |
| `network.interfaces.<name>.ipv6.address` | read | Required when the method is `static`. Must carry a prefix length and must be a unicast address, so link local, loopback and multicast are rejected |
| `network.interfaces.<name>.ipv6.gateway` | read | An IPv6 address. A link local gateway such as `fe80::1` is normal and is accepted |
| `network.interfaces.<name>.ipv6.slaac` | read | `true` or `false`, only with `method: static`; default `true`. See "static and SLAAC" below |
| `network.interfaces.<name>.ipv4.method` | read | One of `static`, `dhcp`, `manual`, `none`. Optional everywhere |
| `network.interfaces.<name>.ipv4.address` | read | Required when the method is `static`. Must carry a prefix length |
| `network.interfaces.<name>.ipv4.gateway` | read | An IPv4 address |
| `network.nameservers` | read | A list of addresses of either family |
| `network.overlay.wireguard` | system | The WireGuard overlay of a replicated appliance; see "overlay" below |

What "read" means per case:

- `managed_by: host` is the container case, where the host owns the interface
  configuration. Nothing is written: no `IP_*` or `IP6_*` variable is
  exported. `apply` compares each declared IPv6 address with the live
  addresses on that interface and warns when they differ, so a mismatch is
  visible without stopping a boot.
- `managed_by: file` exports the variables the `01ipconfig` hook reads, and
  the hook writes `/etc/network/interfaces` from them, one `inet` and one
  `inet6` stanza for the interface it configures (`eth0`, or `br0` in an LXC
  build). The hook configures that one interface, so when the spec declares
  several, the last `ipv4` block and the last `ipv6` block win, each as a
  whole.
- `nameservers` go where the file can hold them. ifupdown writes
  `dns-nameservers` only in a static stanza, two per stanza, and resolvconf
  takes them from any stanza whatever the server's family. So:
  - when one family is `static` and the other is not (or is not declared,
    which leaves it dynamic), the static stanza carries servers of both
    families, two of them, in the spec's order: the first server of each
    family before a second of either. With IPv4 static, IPv6 `auto` and
    `2001:db8:1::53`, `2001:db8:2::53`, `192.0.2.53` declared, the stanza
    gets `2001:db8:1::53 192.0.2.53`: an upstream of one family that fails
    still leaves a resolver of the other, which matters because `inet6
    auto` adds none to resolv.conf. The price is said here: the static
    family's own second server can be the one left out, as `192.0.2.54`
    would be after `192.0.2.53` and `2001:db8:1::53`;
  - when both are static, or neither, they are split by family: the first
    two IPv4 addresses become `IP_DNS1` and `IP_DNS2`, the first two IPv6
    addresses `IP6_DNS1` and `IP6_DNS2`. With neither static the file holds
    none of them.

  A server left out is never dropped in silence: `keel spec apply` warns
  with the servers the file will not hold, and `apply --system` names them
  in its plan ([docs/apply.md](apply.md)). `IP6_*` variables are exported
  only when an interface declares an `ipv6` block.

  At first boot the conf is written by inithooks' own reader
  (`00declarative`), not by keel, and that reader exports no `IP6_*`
  variable and refuses `ipv6.method: static` with `managed_by: file`; so
  what this section says about IPv6 in the conf applies to `keel spec
  apply` and to `apply --system` on a running machine.

| Spec value | Conf variables |
| --- | --- |
| `ipv4.method: dhcp` or `manual` | `IP_CONFIG=dhcp` or `IP_CONFIG=manual` |
| `ipv4.method: static` | `IP_CONFIG=static`, `IP_ADDRESS` (the address alone), `IP_NETMASK` (dotted, from the prefix length), `IP_GW` when set |
| `ipv4.method: none`, or no `ipv4` block | nothing |
| `ipv6.method: static` | `IP6_CONFIG=static`, `IP6_ADDRESS` (address with its prefix length, as an `inet6` stanza has no netmask), `IP6_GW` when set, `IP6_SLAAC=no` with `slaac: false` |
| `ipv6.method: dhcp` or `auto` | `IP6_CONFIG=dhcp`. ifupdown has one method for both: `inet6 dhcp` is what the hook writes either way, and it keeps SLAAC on as confconsole does |
| `ipv6.method: manual` | `IP6_CONFIG=manual` |
| `ipv6.method: none`, or no `ipv6` block | nothing, and no `IP6_DNS*` |
| `nameservers` | `IP_DNS1`, `IP_DNS2` and `IP6_DNS1`, `IP6_DNS2`, placed as described above |

### static and SLAAC

On ifupdown-ng an `inet6 static` stanza does not stop SLAAC: the interface
keeps taking an address from the router's advertisements beside the static
one. That is the default, `slaac: true`, and it is what a static spec has
always rendered.

`slaac: false` makes the static address the only global one. The stanza
turns `autoconf` off for the interface before the address is added, and
back on when the stanza goes down, so bringing the interface up on another
file gives SLAAC back:

```
iface eth0 inet6 static
    hostname blog
    address 2001:db8:1::10/64
    gateway fe80::1
    pre-up sysctl -q -w net/ipv6/conf/eth0/autoconf=0
    post-down sysctl -q -w net/ipv6/conf/eth0/autoconf=1
```

`accept_ra` stays on, so the routes the router advertises are kept;
ifupdown-ng has no option of its own for this (its `ipv6-ra` setting
toggles `accept_ra`, which would drop them). The key is written with
slashes, so an interface name with a dot (a VLAN such as `eth0.45`) stays
one part of it. The lines are written by inithooks' `lib/ipconfig.sh` from
`IP6_SLAAC=no`, by `01ipconfig` from a conf `keel spec apply` rendered and
by `apply --system` on a running machine; inithooks' first boot reader
accepts the field but, as said above, does not render static IPv6 for a
file managed network yet. An inithooks older than the option cannot write
the lines, and `apply --system` then refuses instead of writing a file that
keeps SLAAC. `slaac` with any other method is a validation error: `auto`
and `dhcp` already take the advertisements, and `manual` configures nothing.

A change on a running machine, and its revert, give the interface's
`autoconf` setting back before `ifup` on a file that keeps SLAAC: the
value it had before the change, or 1 when the file being left is the one
that turned it off. ifupdown-ng runs `post-down` only for an interface it
recorded as up, and it records that only after `post-up`, so a file whose
`pre-up` ran and whose `up` then failed would otherwise leave SLAAC off
until a reboot. The `sysctl -w` of `pre-up` is not persisted and keel
writes nothing under `sysctl.d`, so a reboot starts from the kernel's
default (or the image's own `sysctl.d`), and the boot revert, which runs
before networking, writes nothing.

### auto and dhcp are two things

`auto` means the address is formed from a router advertisement (SLAAC).
`dhcp` means it comes from a DHCPv6 lease. Both are written to
`/etc/network/interfaces` as `iface <name> inet6 dhcp`, because ifupdown has
no separate method, so the file cannot say which one a spec declared. A file
that already says `iface <name> inet6 auto`, as some images ship it, means
`auto` too, and `apply --system` keeps that word when it rewrites the file
for `method: auto` rather than turning it into `dhcp`.

The running machine can, and `keel inspect` reads it there:

| Evidence | Method reported |
| --- | --- |
| A DHCPv6 lease file for the interface (`/var/lib/dhcpcd/<name>.lease6`, `/var/lib/dhcp/dhclient6*.leases`) | `dhcp` |
| No lease, and a global address marked `mngtmpaddr` in `ip -6 addr show`, which is how the kernel marks an address whose prefix came from a router advertisement | `auto` |
| Neither | not inferred, naming both candidates and everything that was checked |

The third line is deliberate: inspect used to answer `dhcp` for an `inet6
dhcp` stanza whatever the machine had done with it, so a SLAAC container
reported drift against a spec that correctly declared `auto`. A field that
cannot be read is reported as not inferred, which `keel diff` shows as
unknown with that reason, and never as drift.

An offline root (`--root DIR`) has the lease files but no live addresses, so
a machine that took a DHCPv6 lease is still read as `dhcp` there, and a SLAAC
one is not inferred.

A static address on both families:

```yaml
network:
  managed_by: file
  interfaces:
    eth0:
      ipv6:
        method: static
        address: 2001:db8:1::10/64
        gateway: fe80::1
      ipv4:
        method: static
        address: 192.0.2.10/24
        gateway: 192.0.2.1
  nameservers:
    - 2001:db8:1::53
    - 2001:db8:2::53
    - 192.0.2.53
```

```
export IP_CONFIG=static
export IP_ADDRESS=192.0.2.10
export IP_NETMASK=255.255.255.0
export IP_GW=192.0.2.1
export IP_DNS1=192.0.2.53
export IP6_CONFIG=static
export IP6_ADDRESS=2001:db8:1::10/64
export IP6_GW=fe80::1
export IP6_DNS1=2001:db8:1::53
export IP6_DNS2=2001:db8:2::53
```

The hook validates every `IP6_*` value again before writing anything, with
the same rules as the spec (an IPv6 address, a prefix length on `IP6_ADDRESS`,
no multicast, loopback or link local address as the address itself; a
nameserver of either family), so a value the spec accepted is never rejected
at first boot. An IPv4 nameserver in `IP6_DNS*`, which a static IPv6 beside
IPv4 on DHCP exports, and `IP6_SLAAC` need an inithooks that reads them
(2.3.6+keel9 or later): an older `01ipconfig` stops with a fatal error on
the first, before it touches the file, so the image's file stays and the
declared address is not applied, and it ignores the second. The keel
package therefore declares `Breaks: inithooks (<< 2.3.6+keel9~)`: it does
not depend on inithooks, but it cannot be installed beside an older one.

### overlay: the WireGuard interface

The private network the nodes of a replicated appliance share (handbook
decision 0020): this node's side of it, its address, its port, where its
private key is, and the peers it accepts. Each node declares its own; no
node lists the others' configuration, only their public keys.

```yaml
network:
  managed_by: host
  overlay:
    wireguard:
      interface: wg0
      address: fd00:6b65:1::1/64
      listen_port: 51820
      private_key:
        file: /etc/wireguard/wg0.key
      peers:
        - public_key: 0niNkgzhpbKmTSrWCzukb6jaYogKZkGhW+xWlh52Mh8=
          endpoint: "[2001:db8:2::20]:51820"
          allowed_ips: [fd00:6b65:1::2/128]
          persistent_keepalive: 25
```

| Field | State | Notes |
| --- | --- | --- |
| `network.overlay.wireguard.interface` | system | The interface name, as wg-quick accepts it (at most 15 of `A-Z a-z 0-9 _ = + . -`). Default `wg0`. Not a name `network.interfaces` declares |
| `network.overlay.wireguard.address` | system | Required. This node's IPv6 address on the overlay, with its prefix length: a unique local address (`fc00::/7`, RFC 4193), the whole prefix inside that range. `keel network wireguard suggest-address` prints a random one in `fd00::/8` for the first node, `::1` on its /64, and the others take `::2`, `::3` on the same /64. The prefix may not overlap what `network.interfaces` declares or a peer's endpoint address (see "Routes" below). The address may not lie in the overlay's VIP range, `<prefix>::ffff:0/112` ([docs/vip.md](vip.md)) |
| `network.overlay.wireguard.ipv4_address` | system | Optional, an IPv4 address with its prefix length beside the IPv6 one: private, RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) or the shared `100.64.0.0/10` (RFC 6598), the whole prefix inside one of them, and clear of the uplink as the IPv6 one is |
| `network.overlay.wireguard.listen_port` | system | The UDP port. Default 51820, written out so peers can name it in their endpoint |
| `network.overlay.wireguard.private_key.file` | system | Where the private key is. Default `/etc/wireguard/<interface>.key`. Only a file: no other backend, and never a value. An absolute path of letters, digits and `. _ - /`, because wg-quick hands it to a shell. Absent, the key is **made** by `apply --system` on the machine itself, `wg genkey` into the file, mode 0600, the first time the overlay is converged (or by `keel network wireguard key`); never under `--root`, where it would end up in an image every appliance built from it would share (keel-core#8). Present, it must be root's and 0600, as every secret file |
| `network.overlay.wireguard.peers` | system | A list; may be empty. Each peer is known by its public key |
| `...peers[].public_key` | system | Required. The peer's key as `wg pubkey` prints it (44 characters of base64). Each key once, and never this node's own: with secret files checked, the public key of this node's private key file, when it exists, is refused as a peer's |
| `...peers[].endpoint` | system | Optional: where to reach the peer, `host:port`. An IPv6 literal goes in brackets, `[2001:db8:2::20]:51820`, as wg writes it; a name or an IPv4 address without. Without it this node waits for the peer to reach it |
| `...peers[].allowed_ips` | system | Required, at least one prefix: what is routed to this peer and accepted from it. For a node, its overlay address as a `/128` (and `/32`). A prefix with host bits set is an error, and so is a prefix given to two peers, since wg would silently keep it for the last one only. Each prefix must be inside the private ranges the overlay addresses use (`fc00::/7`; RFC 1918 or `100.64.0.0/10`): a `/0`, a public prefix (a `::/1` and `8000::/1` pair takes as much as `::/0`) and a prefix that overlaps the uplink or a peer's endpoint are refused (see "Routes" below). A prefix inside the overlay's VIP range is refused too: keel routes a VIP to its holder at runtime, never in the spec |
| `...peers[].persistent_keepalive` | system | Optional, seconds between 1 and 65535: keeps a path through a NAT or a stateful firewall open. Left out, keel writes 25 for every peer (keel#140): the state stays open between sites, and a last handshake older than 180 s means the member is unreachable. A file without it is drift in keel diff |

**Joining with one command.** The peers and the address need not be
typed: `keel mesh invite`, on a node already in the mesh, prints a `keel
mesh join keel1:<token>` line that carries the inviter's key, endpoint
and port and an address reserved for the new node, and `keel mesh join
--dry-run` on the new node prints the `address` and the peer entry it
makes of them, exactly the fields above (handbook decision 0048,
[docs/mesh.md](mesh.md)). Nothing in the spec records how a peer was
added.

**Routes.** `wg-quick` adds a route for the overlay's own prefixes and
for each peer's `allowed_ips`. A route that covers the uplink would send
the uplink's replies into the overlay, and the machine would be cut off
from the network it is managed over. So an overlay address and every
`allowed_ips` prefix must be private (`fc00::/7`; RFC 1918 or
`100.64.0.0/10`), which refuses a `/0` and any public prefix whatever the
uplink is, and validation refuses one that overlaps anything
`network.interfaces` declares (an address's prefix, a gateway) or the
address of a peer's endpoint. An endpoint given by name, and an uplink
on a private prefix left to DHCP, SLAAC or the container's host, cannot
be checked from the spec: `keel network confirm` asks the machine where
the routes to the gateways, declared and live, and to the confirming
client leave through ([docs/apply.md](apply.md)).

The overlay belongs to the appliance on either kind of machine (decision
0018): its file is `/etc/wireguard/<interface>.conf`, which the host of a
container does not write, so it is converged from inside even with
`managed_by: host`. `apply --system` renders it, brings it up under the
same confirmation window as the uplink and enables `wg-quick@<interface>`
once the change is confirmed ([docs/apply.md](apply.md)); `keel inspect`
reads it back, with the public key the key file gives, and `keel diff`
compares each peer with the peer of the same key. The file holds no
private key: a `PostUp` line gives the key file to `wg set`, so the key
is read by `wg` alone. The `MTU` line is always 1280, the minimum MTU of
IPv6, on every node (keel#119): without it, wg-quick takes the MTU of
the route to an endpoint less 80, so a node behind PPPoE has 1412 and a
node on an uplink of 1500 has 1420. WireGuard pads each packet up to the
MTU of its interface, so the node of 1420 sends full segments as 1500
bytes on the wire, and a path of 1492 drops them. With 1280 a packet is
at most 1360 bytes on the wire over IPv6:

```
[Interface]
Address = fd00:6b65:1::1/64
ListenPort = 51820
MTU = 1280
PostUp = wg set %i private-key /etc/wireguard/wg0.key

[Peer]
PublicKey = 0niNkgzhpbKmTSrWCzukb6jaYogKZkGhW+xWlh52Mh8=
Endpoint = [2001:db8:2::20]:51820
AllowedIPs = fd00:6b65:1::2/128
PersistentKeepalive = 25
```

What it needs from the machine: the `wireguard-tools` package (`wg`,
`wg-quick`), and the `wireguard` kernel module. A VM loads the module
itself when the interface comes up. An unprivileged container cannot: the
host must have it loaded (`modprobe wireguard` on the host, and
`wireguard` in its `/etc/modules-load.d/`), and without it `apply`
refuses and says so, and `keel inspect` reports it.

The overlay is not removed when the section is: a spec without it leaves
the interface as it is.

### access: the administrators' WireGuard interface

Handbook decision 0098. The computers of the administrators reach the
node through a WireGuard interface of its own, `keel-access`, never
through the mesh's `wg0`. A computer is an **access peer**: it is not in
`network.overlay.wireguard.peers`, so `--adopt` never makes it an
operator root and `keel mesh sync` never sends it to another node. On
`keel-access`, keel's firewall opens only the `expose: access` ports of
the manifests, the ports sshd listens on, and the database relay. The
section works in every mode; a `simple` node has an access network and
no mesh.

```yaml
network:
  access:
    interface: keel-access
    address: fd12:3456:789a:1::1/64
    listen_port: 51822
    token_minutes: 15
    peers:
      - name: laptop
        public_key: 0niNkgzhpbKmTSrWCzukb6jaYogKZkGhW+xWlh52Mh8=
        address: fd12:3456:789a:1::2/128
        enrolled: "2026-11-25"
```

| Field | State | Notes |
| --- | --- | --- |
| `network.access.interface` | system | The interface name, as wg-quick accepts it. Default `keel-access`. Not the overlay's interface and not a name of `network.interfaces` |
| `network.access.address` | system | Required. This node's address on the access network: a unique local address (`fc00::/7`) in a `/64` of its own (answer 3). The prefix may not overlap the uplink, the mesh prefix, a mesh peer's `allowed_ips` or a mesh peer's endpoint |
| `network.access.listen_port` | system | The UDP port, open on every interface. Default 51822 (answer 2). Not the overlay's port |
| `network.access.private_key.file` | system | The node's key on the access network. Default `/etc/wireguard/<interface>.key`. Made on the node by `wg genkey` at the first converge, never under `--root`; a key of its own, not the mesh's. No private key of an administrator is ever on the node |
| `network.access.token_minutes` | system | How long an enrolment token is valid: 5 to 60, default 15 (answer 10) |
| `network.access.peers` | system | The computers. Each has `name` (1 to 32 of `a-z 0-9 -`), `public_key`, `address` (one `/128` in the access prefix, not the node's) and `enrolled` (`YYYY-MM-DD`). Each name, key and address once. A key that is also a mesh peer's is refused: an access peer is never a mesh member. A peer has no endpoint and no keepalive: the computer starts each handshake |

`firewall.state: off` is refused with this section: the firewall is what
holds an access peer to its ports.

The file is `/etc/keel/access/<interface>.conf`, not under
`/etc/wireguard`, where every file is the mesh's, and
`keel-access@<interface>.service` gives it to `wg-quick up` by its path.
As for the overlay, the private key is not in it: `PostUp` gives the key
file to `wg set`. A change of a peer is made live with `wg set`, one peer
at a time, so the other computers' sessions live; a peer the interface
holds and the spec does not declare is removed. Only a change of the
address, the port or the key file restarts the unit. There is no
confirmation window: the interface routes only the `/128` of each
computer inside its own unique local `/64`, so it cannot capture the
route of the session that runs the apply.

The database relay (answer 5): where `database.server.engine` is
`mariadb` or `postgresql`, keel writes `keel-access-relay-<port>.socket`
on `[<address>]:<port>` (FreeBind; keel's firewall drops what comes to
that address on another interface) and its `.service`, which runs
`systemd-socket-proxyd 127.0.0.1:<port>` as the system user
`_keel-relay`, which keel's package makes (keel#455). The
database's bind addresses and accounts do not change: the connection
comes from the loopback. A spec that declares no `database.server.engine`
takes the engine installed on the node: the server binary of MariaDB or
of PostgreSQL that `keel inspect` looks for, when only one of the two is
there. The first boot applies before `75keel-role` records
`database.server`, and no apply follows that hook, so the relay and its
firewall port come from that first apply (keel#340). A declared engine
always comes first.

**Enrolment.** `keel access invite --name NAME` (root) prints one line to
paste in a terminal on the computer, Linux or macOS, with
wireguard-tools, curl and openssl:

```
(f=$(mktemp) || exit 1; if curl -fsS --proto '=https' --connect-timeout 20 --max-time 60 -k --pinnedpubkey 'sha256//<pin>' -o "$f" 'https://[<node>]:<port>/access/<id>/enrol.sh'; then printf '%s\n' '<secret>' | sudo sh "$f"; s=$?; [ $s -eq 0 ] || echo "keel access: the enrolment failed (exit $s)" >&2; else s=$?; echo "keel access: the script did not come from the node (curl exit $s): the line is used, expired or wrong, or the node is not reachable" >&2; fi; rm -f "$f"; exit $s)
```

The script runs only once it is whole on disk, and its body is one
function called on its last line. The line waits at most 20 s for a
connection and 60 s for the script; the script waits at most 300 s for
the node's answer, which comes after the node's apply. A closed port (a
used or expired line), a wrong pin, a refusal or a failed step gives a
message and a non-zero exit: the status of curl or of the script
(keel#331). The secret reaches the script on its standard
input from the shell's own printf, and the script computes the HMAC with
`openssl dgst` on data alone: no secret and no key is on the argv of a
process. The node must have a stable global IPv6 address (not temporary,
not deprecated) and an IPv6 default route (answer 8), or `--endpoint`
names where the computer reaches it: a global IPv6 literal or a DNS name,
with an optional `:port` for WireGuard (`[address]:port`). The endpoint
is kept with the enrolment, and the script and the WireGuard `Endpoint`
use it. At the first
enrolment it writes `network.access` with a random unique local /64 and
applies it. The enrolment is valid once and for `token_minutes`: its TCP
port is in keel's set `access_invites` (IPv6 only) with that timeout.
The listener is keel mesh's, as `keel-access-listen@<id>` with a dynamic
user and no capability, with a certificate of its own whose public key
the line pins. The script makes the key pair on the computer and sends
the public key and an HMAC proof of the secret; the secret is in no URL,
and the node keeps only a key derived from it. The node adds the
computer to `network.access.peers`, applies, and answers with its /128.
`keel access invites` lists the enrolments that wait, `keel access
cancel ID` ends one.

`keel access list` prints the computers (`--json` for confconsole) and,
on the live system, the last handshake of each. `keel access remove NAME`
removes one from the spec and applies, so its packets get no answer from
then on. In a pair, each node has its own access network and its own
list: one enrolment for each node, and a removal on each node (answer
7). A spec without the section takes keel's interface and relays down;
the key file stays.

## tls

```yaml
tls:
  acme:
    enabled: true
    challenge: http-01
    agree_tos: true
    domains:
      - blog.example.org
```

| Field | State | Notes |
| --- | --- | --- |
| `tls.acme.enabled` | system | `true` or `false`; absent counts as false for `diff`. `true`: `apply --system` requests a certificate for the domains when the one in use does not carry them (docs/apply.md). `false`, stated, over a certificate a CA issued: `apply --system` goes back to a self-signed one. Absent: `apply` leaves the certificate as it is. When false, the fields below it are kept in the file and `keel diff` does not compare them ([docs/diff.md](diff.md)), so an operator prepares a certificate configuration before turning it on |
| `tls.acme.challenge` | system | `http-01` or `dns-01`. `apply` refuses to request with `dns-01`, which needs a DNS provider and credentials the spec has no field for yet |
| `tls.acme.domains` | system | A list of domain names, each validated |
| `tls.acme.agree_tos` | system | `true` accepts the Let's Encrypt terms of service, which registering an account does. Needed only on a machine with no account yet; `keel diff` never compares it |

## secrets

Secrets are referenced, never inlined. A reference names exactly one backend.

```yaml
secrets:
  root_password:
    file: /etc/keel/secrets/root_password
  db_password:
    generate: true
```

| Field | State | Conf variable | Notes |
| --- | --- | --- | --- |
| `secrets.root_password` | read | `ROOT_PASS` | |
| `secrets.db_password` | read | `DB_PASS` | |
| `secrets.app_password` | read | `APP_PASS` | |

| Backend | State | Notes |
| --- | --- | --- |
| `file: PATH` | read | `PATH` must be a non empty string. The file must exist, be owned by root (or by the caller), and be mode 0600 or stricter; a single trailing newline is stripped. The file is checked at validation time by `spec validate`, `spec render` and `spec apply`, and not by `keel diff` or `spec validate --no-secret-files`, see below |
| `generate: true` | read | A value is generated at apply time with `secrets.token_urlsafe` |

`generate` is refused for `root_password` and `app_password` unless
`first_login_wizard` is true, because otherwise nobody can ever log in with
the generated value.

A spec that names an appliance also accepts every secret its manifests
declare (see "appliance, installation and overlays"), rendered as
`KEEL_SECRET_<NAME>`, the name upper cased, and masked like the three
above; `generate: true` is refused for one whose manifest says `generate:
never`, since a person must choose it. Any other name is an error.

Values are shell quoted, so a password containing spaces, quotes or `$`
survives being sourced.

`spec render` never resolves a secret: it substitutes `[masked]` before
rendering, so a preview cannot read a file or generate a value.

### Checking the structure without the files

A secret is a reference, so a spec can be valid on a machine that does
not hold the value: the operator's workstation, or a fresh container that
`keel inspect` described but where the secrets have not been materialised
yet. `spec.validate()` takes a keyword for that case:

```python
errors = spec.validate(document, check_secret_files=False)
```

With `check_secret_files=False` every secret reference is still checked
for structure (exactly one known backend, a `file:` value that is a non
empty string, `generate` only where `first_login_wizard` allows it), but
the existence, owner and mode of the file are not. The default is `True`,
so `spec apply` and `spec render` behave as before.

`keel diff` always loads the spec this way, because it never compares
secrets ([docs/diff.md](diff.md)). `keel spec validate` checks the files
by default and takes `--no-secret-files` to skip them; its output says
which was done:

```
$ keel spec validate --spec instance.yaml
Error: instance.yaml: secrets.root_password: /etc/keel/secrets/root_password: secret file not found
$ keel spec validate --spec instance.yaml --no-secret-files
instance.yaml: ok (secret files not checked)
```

## app

```yaml
app:
  email: admin@example.org
  domain: blog.example.org
  options:
    ip_bind: "[2001:db8:1::10]"
```

| Field | State | Conf variable | Notes |
| --- | --- | --- | --- |
| `app.email` | read | `APP_EMAIL` | |
| `app.domain` | read | `APP_DOMAIN` | |
| `app.options.<key>` | read | `APP_<KEY>` | The key is upper cased and prefixed. It must be a valid shell variable name. This is where appliance specific inithook parameters go. In a spec that names an appliance the keys are the options its manifests declare, each of its declared type (`string`, matching its `pattern` when there is one; `integer`; `boolean`; `enum`, one of its `values`), and an option declared without a default must be given |

## hub

```yaml
hub:
  api_key: skip
```

| Field | State | Conf variable | Notes |
| --- | --- | --- | --- |
| `hub.api_key` | read | `HUB_APIKEY` | Either the string `skip`, which renders as `SKIP`, or a secret reference with the same backends as `secrets` |

Making the endpoint itself configurable is brief section 5.6 and is not part of
this version: only the key is declared here.

## security

```yaml
security:
  alerts: admin@example.org
  updates_at_first_boot: force
```

| Field | State | Conf variable | Notes |
| --- | --- | --- | --- |
| `security.alerts` | read, system | `SEC_ALERTS` | An email address, or `skip`; converged on a running machine by `apply --system` ([docs/apply.md](apply.md)) |
| `security.updates_at_first_boot` | read | `SEC_UPDATES` | `skip` or `force`. Renamed from `security.updates`, which is still accepted with a warning |

`skip` and `force` are upper cased on the way out, because the hooks compare
them upper case. An email address is passed through unchanged.

### What `updates_at_first_boot` controls, and what it does not

`force` makes the `95secupdates` hook install the pending security updates
once, during the first boot, without asking. `skip` makes it install nothing
and log that it was skipped. Unset, the hook asks, which is why the field is
required for a headless boot ([docs/inspect.md](inspect.md)).

It does not control whether the appliance keeps its security updates current
afterwards. That is `cron-apt`, which the image ships configured either way,
so a machine with `updates_at_first_boot: skip` still installs security
updates on a schedule. The field was called `security.updates`, which said
the opposite: `keel inspect` read the cron-apt install action, reported
`force`, and every spec that declared `skip` drifted against a machine that
was doing exactly what the spec asked. The name now says what the value
does, and `keel diff` does not compare it at all, because the machine keeps
no record of which value was used ([docs/diff.md](diff.md)).

### Deprecated names

A field that is renamed keeps working under the old name for the benefit of
specs already on disk:

```
$ keel spec validate --spec instance.yaml
Warning: instance.yaml: security.updates is deprecated, rename it to security.updates_at_first_boot: it reads as the machine's update policy, and it only ever controlled whether the first boot installs the pending security updates; the appliance keeps them current either way
instance.yaml: ok (secret files checked)
```

The table is `keel.spec.compat.RENAMED`. Every command warns once, then
works on the document under the current names, so nothing else in the
library knows the old ones. A file that declares both names keeps the
current one, and the warning says so.

## first_login_wizard

```yaml
first_login_wizard: false
```

| Field | State | Conf variable | Notes |
| --- | --- | --- | --- |
| `first_login_wizard` | read | `AUTO_RUN` | True exports `AUTO_RUN=TRUE`. False exports nothing |

## preseed

```yaml
preseed:
  AUTOGROW: ONCE
```

| Field | State | Notes |
| --- | --- | --- |
| `preseed.<KEY>` | read | An escape hatch: each key is exported verbatim, after being checked as a valid shell variable name. Use it for a hook variable the spec does not model yet |

## users

```yaml
users:
  root:
    authorized_keys:
      - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyMaterialOnly admin@blog
  admin:
    shell: /bin/bash
    groups: [sudo, adm]
    authorized_keys:
      - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyMaterialOnly admin@laptop
```

| Field | State | Notes |
| --- | --- | --- |
| `users.<name>` | system | A user name (lower case, as `useradd` accepts). The value is a mapping of the keys below, or empty. `apply --system` creates the account when absent and never deletes one |
| `users.<name>.authorized_keys` | system | A list of public key lines: a key type (`ssh-`, `ecdsa-`, `sk-`) followed by the key material. `apply --system` sets `<home>/.ssh/authorized_keys` to exactly these lines, mode 0600, owned by the user |
| `users.<name>.shell` | system | An absolute path such as `/bin/bash`. Passed to `useradd --shell` on creation, `usermod --shell` when an existing account has another |
| `users.<name>.groups` | system | A list of group names the user belongs to. Passed to `useradd --groups` on creation; missing ones are added with `usermod --append --groups`, none is removed. The groups must exist |

Nothing else about a user is modelled, and in particular no password: the
`secrets` section names the root password by reference and the hooks set it
(`ROOT_PASS`). `keel inspect` writes this section from the `authorized_keys`
files it finds, with the shell from `/etc/passwd` and the groups from
`/etc/group`. Without `--system`, `apply` warns that the section was left
alone.

## locale

```yaml
locale:
  timezone: Europe/Lisbon
  lang: en_US.UTF-8
```

| Field | State | Notes |
| --- | --- | --- |
| `locale.timezone` | system | A zoneinfo name such as `Europe/Lisbon` or `Etc/UTC`. `apply --system` sets it through `timedatectl` on the live system, else writes `/etc/timezone` and the `/etc/localtime` symlink |
| `locale.lang` | system | A locale name such as `en_US.UTF-8` or `C.UTF-8`. `apply --system` writes `LANG` in `/etc/default/locale` and generates the locale on the live system (`locale-gen`, else `localedef`) |

Written by `keel inspect` from `/etc/timezone` (or the `/etc/localtime`
symlink) and `/etc/default/locale`. Applied only where the observed value
differs ([docs/apply.md](apply.md)). Without `--system`, `apply` warns that
the section was left alone.

## database

Two subjects, which one field cannot serve. A machine that **runs** a database
server has a role. A machine that **uses** a database names where that database
is. A machine can have both, either, or neither, so `server` and `client` are
separate mappings and neither implies the other.

```yaml
database:
  server:
    engine: mariadb
    role: standalone
    listen:
      - "::1"
      - 127.0.0.1
  client:
    engine: mariadb
    primary:
      host: "::1"
      port: 3306
      name: wordpress
      user: wordpress
      secret:
        file: /etc/keel/secrets/db_password
```

`database.server` is converged by the system phase of `apply`
([docs/apply.md](apply.md)) for MariaDB, which writes the server id, the
addresses, the binary log, the authorizations of a primary and the
replication of a replica. PostgreSQL and Redis are read
([docs/inspect.md](inspect.md)) and compared ([docs/diff.md](diff.md)) and
say so instead of being configured, which is decision 0013 taking the engines
one at a time.

`database.client` is read and compared and never applied: where an
application reaches a database is the application's own configuration.

### database.server: what this machine is

| Field | State | Notes |
| --- | --- | --- |
| `database.server.engine` | accepted | `mariadb`, `postgresql` or `redis`. Required when the section is declared |
| `database.server.role` | accepted | `standalone`, `primary` or `replica`. Required. A machine in a mode the spec has no value for, a Galera node or a Redis Cluster node, is reported by `inspect` as a role it could not infer rather than forced into one of these three |
| `database.server.listen` | accepted | A list of literal addresses the server answers on. Never a name, see below |
| `database.server.replication.primary.host` | accepted | The literal address this node replicates from. Required when the role is `replica` |
| `database.server.replication.primary.port` | accepted | A port number. Absent means the engine's default: 3306, 5432, 6379 |
| `database.server.replication.allowed_from` | accepted | A list of origins allowed to replicate from this node. Meaningful when the role is `primary`; see "A primary authorizes, it does not enumerate" |
| `database.server.replication.secret` | accepted | The replication credential, by reference, with the same backends as `secrets`. What it unlocks differs per engine, see below |
| `database.server.replication.manager` | accepted | `keel` (the default: keel's own pair, 0054) or `patroni` (decision 0101: Patroni elects, keel declares). Per database. `patroni` is for `postgresql` only and never with `appliance.vip` |
| `database.server.replication.patroni.scope` | accepted | With `manager: patroni`: the name of the cluster, lower case letters, digits and hyphens. Patroni's keys in etcd are under `/keel-patroni/<scope>/` |
| `database.server.replication.patroni.name` | accepted | The copy that this node holds, one of `copies` |
| `database.server.replication.patroni.copies` | accepted | Three copies, each `name`, `address` (literal) and `centre`. Two centres: the primary centre holds two copies, each commit waits for the copy in the other centre (`synchronous_node_count: 2`), and falls back to the second copy of the primary centre with an alert. Three centres: one copy each, `ANY 1 (the other two)` |
| `database.server.replication.patroni.primary_centre` | accepted | The centre whose copies take the primary role first (`failover_priority` 2, the others 1) |
| `database.server.replication.patroni.vip` | accepted | Optional. A literal address that the leader carries on wg0, and that every other copy routes to the leader |
| `database.server.replication.patroni.clients` | accepted | Optional. The prefixes the applications connect from with a password (pg_hba). keel's firewall opens 5432 to them. Between the copies only, on wg0, it opens 5432 and 8008 (Patroni's REST API), and 2378 on the etcd voter (decision 0097, keel#391). Patroni's REST API lets only the copies and `::1` make changes (`restapi.allowlist`) |
| `database.server.replication.patroni.etcd.hosts` | accepted | The etcd members whose JSON gateway Patroni asks (port 2378), literal addresses, at least 2. They are also the voters: a copy is an etcd voter only when this list names it, and it names at most one copy of each centre (decision 0101, point 3; keel#391). The voter declares `overlays.etcd: enabled`, the other copy of its centre `disabled`: that copy joins no etcd cluster. On that copy, when haproxy is installed, Patroni's only host is a local proxy on `[::1]:23780` (`keel-patroni-gateway.service`), which sends to the gateway of its centre's voter and to the others as backups, each checked by `/health` each second (keel#410). Without haproxy, Patroni uses these gateways directly and does not start while the first one is down, and `keel spec apply` and `keel diff` end with a refusal that names `apt-get install haproxy`. haproxy comes with the Patroni path only: keel only suggests it, and a plain PostgreSQL node does not carry it. When this proxy does not run, Patroni on that copy has no etcd and demotes |
| `database.server.replication.patroni.etcd.secret` | accepted | The password of the etcd user `keel-patroni-<scope>`, by reference, with no white space. keel spec apply asks the root's holder for Patroni's client certificate (no common name) and gives the user this password (keel#391). With `manager: patroni`, `replication.secret` is the password of Patroni's replication and rewind users |
| `database.server.dump.enabled` | accepted | `true` or `false`, default `true`. Only with `appliance.vip`, and only for `mariadb` and `postgresql`. See [docs/replication.md](replication.md), "Dumps on the standby" |
| `database.server.dump.every_hours` | accepted | Whole hours from 1 to 720, default 24 |
| `database.server.dump.keep` | accepted | The dumps that stay, from 1 to 365, default 7 |
| `database.server.dump.min_free_percent` | accepted | The part of the disk that a dump leaves free, from 1 to 90, default 10 |

Three roles and no more. `multi_primary` and the shard roles are not in the
list, and adding them later renames nothing that is in it, which is the point
of naming the field `role` and not `cloud` or `mode` (decision 0013).

### database.server on a pair: `appliance.vip`

With `appliance.vip` declared (decision 0049, [docs/vip.md](vip.md)),
the server is one of a replicated pair and the primary is the VIP's
holder. `role` is then the role chosen at installation, which decides
who seeds from whom before the first claim; from the first claim on the
role is runtime state, the VIP's (decision 0020): `keel inspect` reports
it, `keel diff` reports the difference from the declared role as
information and never as drift to repair, and `apply` never converges it
(the maintainer, 2026-10-11, recorded under 0049). With the pair record
of `keel vip pair`, `replication.primary`, `replication.allowed_from`
and `replication.secret` are each optional: the primary is the holder's
own overlay address, the other member is who may replicate, and the
credential is the pair's, made on the primary and asked for by the other
member over the members' channel ([docs/replication.md](replication.md)).
Declared, each stands, and `secret` wins over the pair's.

`replication.primary` is optional only when the node has the pair record.
With `role: replica`, `appliance.vip`, no `replication.primary` and no record,
keel does not know where to replicate from. `keel spec validate`, `keel spec
apply` with the system phase and `keel diff` refuse that spec with exit 3, and
apply changes nothing. So a replica that boots before `keel vip pair` declares
`replication.primary.host`, the overlay address of the primary, and the
primary must be in the mesh before the replica boots. The conf phase and the
mesh commands do not apply this rule, because they read the spec before a
record can exist.

The same three commands refuse these specs on a node with no pair record:
`replication.primary.host` that is the VIP (decision 0029) or this node's own
overlay address, `role: standalone` beside `appliance.vip`, and `appliance.vip`
with `overlays.vip` or `overlays.wireguard` disabled. A node with a record is
not refused for these: its pair exists, and the holder's claim decides the
direction.

### database.client: where the database this machine uses is

| Field | State | Notes |
| --- | --- | --- |
| `database.client.engine` | accepted | `mariadb`, `postgresql` or `redis`. Required when the section is declared |
| `database.client.primary.host` | accepted | Where writes go, as a literal address. Required. A machine using its own server writes `::1`, or `127.0.0.1`, and never `localhost` |
| `database.client.primary.port` | accepted | A port number; absent means the engine's default |
| `database.client.primary.name` | accepted | The database within the server: a schema name for MariaDB and PostgreSQL, the numbered database for Redis |
| `database.client.primary.user` | accepted | The account the application authenticates as. A Redis server without ACL users has none, so the field is left out there |
| `database.client.primary.secret` | accepted | The credential, by reference |
| `database.client.replicas` | accepted | A list of read endpoints, each `host` and optionally `port`. Optional: reads go to the primary when it is empty |

A read endpoint carries no credential of its own. A replica is a copy of the
primary, so it accepts the same account, and a second credential in the file
would be a second thing to rotate.

### Addresses are literal, never `localhost`

Every address in this section is checked as a literal address, and the word
`localhost` is refused by name with the reason in the message:

```
$ keel spec validate --spec instance.yaml
Error: instance.yaml: database.server.listen: "localhost" is a name, not an address: Debian maps ::1 to ip6-localhost and never to localhost, so a resolver asked for localhost answers one family only; write ::1 and 127.0.0.1
```

That is not a style rule. Debian's `/etc/hosts` maps `::1` to `ip6-localhost`
and never to `localhost`, so `listen_addresses = 'localhost'` in PostgreSQL and
`bind localhost` in Redis bind one family, which is how the PostgreSQL
appliance shipped listening on IPv4 only (docs/traps.md). A description that
can say `localhost` can ship that defect again.

`ip6-localhost` and `ip6-loopback` are refused with the same message, because a
description that names one family is the same defect written the other way
round.

### A primary authorizes, it does not enumerate

`allowed_from` is a list of origins that **may** replicate from this node, not
a list of the replicas that do. In asynchronous replication the replica opens
the connection and the primary never holds a list of who is replicating, so a
field that promised one would be a field no machine could ever answer. What the
machine does hold is who is allowed, which is local configuration of the
machine the console runs on, and that keeps the whole subject inside the line
decision 0013 drew: each screen configures the machine it runs on.

| Engine | What an entry becomes |
| --- | --- |
| mariadb | A grant of `REPLICATION SLAVE` to the replication account from that origin, which is the `Host` part of the account, with `SELECT`, `SHOW VIEW`, `TRIGGER` and `EVENT` beside it so a new replica can copy what the primary already holds ([docs/apply.md](apply.md)) |
| postgresql | A line in `pg_hba.conf` for the `replication` pseudo database with that address |
| redis | Reachability: the origin has to be inside `listen`, and the credential is an ACL user or `requirepass`. Redis has no per origin authorization at all, so `inspect` reports this field as one it cannot infer on Redis and says why |

An entry is an address, a prefix, a host pattern, or a name:

```yaml
database:
  server:
    engine: postgresql
    role: primary
    listen: ["::"]
    replication:
      allowed_from:
        - 2001:db8:1::/64        # the prefix a fleet lives on: prefer this
        - 2001:db8:2::20         # one machine
        - 2001:db8:3:%           # a host pattern: MariaDB's own spelling
        - replica.example.org    # a name: accepted, and fragile
      secret:
        file: /etc/keel/secrets/replication_password
```

**A prefix is the form to prefer.** With IPv6 and no NAT the `/64` a fleet
lives on is a stable fact, where a list of single addresses goes stale every
time a container is rebuilt.

**A host pattern is a prefix in MariaDB's own spelling.** MariaDB takes an
address and a netmask for IPv4 only, so a grant that authorizes an IPv6 `/64`
can only be written `2001:db8:1:%`, and that is what the server holds and what
`inspect` reads back off it. The field accepts it for that reason: a schema that
refused it would make `allowed_from` unusable on MariaDB and would report drift
on every primary `inspect` described.

**Write the prefix.** A group aligned prefix and the pattern for it are one
origin: `keel diff` compares them as the same value, and `keel spec apply`
grants the pattern the engine needs from the prefix the description wrote
(`keel.spec.origins`). A prefix that stops inside a group, a `/56` or a `/28`,
has no pattern at all, and apply says so rather than authorizing a wider or a
narrower range than the description asked for.

**On MariaDB, an IPv6 prefix with a zero group the text can drop has no
pattern either.** The pattern is matched against the text of the client's
address, and that text writes the longest run of zero groups as `::`. When
the last group of the prefix is zero, or two of its groups in a row are, some
addresses of the prefix are written without them: in `fd3d:80b2:d0d7::/64`,
which is what `keel network wireguard suggest-address` prints, the replica
`fd3d:80b2:d0d7::2` does not match `fd3d:80b2:d0d7:0:%`. No pattern holds
such a prefix exactly and MariaDB has no IPv6 netmask, so validation refuses
it when the engine is `mariadb`, naming an address it would have missed. A
host pattern with `::` is refused on every engine: `::` stands for a number
of zero groups no wildcard counts, so `2001::5:%` holds addresses outside any
one prefix. **Write each replica's address
instead**, as the overlay's peers are written:

```yaml
    replication:
      allowed_from:
        - fd3d:80b2:d0d7::2      # the replica's overlay address
        - fd3d:80b2:d0d7::3
```

A prefix whose groups are all written, `2804:710:d0:5::/64` or
`2001:db8:0:5::/64` (a lone zero between two groups is never compressed),
keeps working as a pattern, and PostgreSQL takes any prefix as it is.

**A name is accepted and it is fragile.** MariaDB resolves the `Host` of a
grant, and `pg_hba.conf` matches a name by reverse resolving the client address
and then forward resolving the answer. Both fail quietly: the authorization
stays in place, matches nothing, and the replica is refused with no hint that
DNS is the reason. So `inspect` reports the origins the **server** holds rather
than the ones the description asked for, and a name that stopped resolving
shows up in `keel diff` as drift rather than as nothing at all
([docs/diff.md](diff.md)).

### What the credential means, per engine

The replication secret and the client secret are file references, like every
other secret in this format (`secrets` above). What the value unlocks is not
the same thing in all three engines, and a description that pretended
otherwise would mislead whoever creates the file:

| Engine | `database.server.replication.secret` | `database.client.primary.secret` |
| --- | --- | --- |
| mariadb | The password of the replication account, the one `CHANGE MASTER TO ... MASTER_PASSWORD` uses | The password of `database.client.primary.user` |
| postgresql | The password of the replication role, what `primary_conninfo` carries | The password of the role in `primary.user` |
| redis | `masterauth` on the replica: the value of `requirepass`, or the password of the ACL user allowed to replicate. Redis has no database account, so there is no user to name unless an ACL user exists | `requirepass`, or the password of an ACL user |

No value is ever read by `inspect` or compared by `diff`, on any engine.

## monitor

A resource monitor that tells the operator what to do (handbook decision
0021): monit watches the disks, the memory, the CPU and the declared
network interfaces, and every alert runs `keel notify`, which sends the
message to the channels declared here. The operator writes thresholds,
not monit syntax.

```yaml
monitor:
  enabled: true
  checks:
    disk: {warn: 80, critical: 90}       # percent used
    inodes: {critical: 90}
    memory: {warn: 85, for_minutes: 5}
    swap: {warn: 50, for_minutes: 5}
    cpu: {warn: 90, for_minutes: 10}
    load_per_core: {warn: 2.0, for_minutes: 10}
    network:
      eth0: {link: true, max_mbit: 800, for_minutes: 5}
  notify:
    email: true                          # security.alerts' address
    telegram:
      chat_id: "-1001234567890"
      token: {file: /etc/keel/secrets/telegram_token}
    ntfy:
      url: https://ntfy.example.org/keel-blog
      token: {file: /etc/keel/secrets/ntfy_token}
    webhook:
      url: https://hooks.example.org/keel
    details: true                        # directory sizes in the message
```

| Field | State | Notes |
| --- | --- | --- |
| `monitor.enabled` | system | `true` or `false`; absent inside a declared `monitor` section is off. `apply --system` writes `/etc/monit/conf.d/keel.conf` and `/etc/keel/monitor.json` when true and removes them, if keel wrote them, otherwise ([docs/apply.md](apply.md)). A spec with no `monitor` section at all leaves the monitor as an earlier apply set it, as every other section does when absent, and says so: only `enabled: false`, or a section that does not say `enabled: true`, turns it off (keel#46). `monitor:` with no value is YAML for no section and counts as one. On a node of a pair (`installation.mode` `cloud_simple` or `cloud_advanced`) with no `monitor` section, `apply --system` includes the manifest's Monit checks (`/etc/keel/monit/keel-manifest.conf`, linked from `/etc/monit/conf.d/`) when monit is installed, so Monit restarts a stopped service of the pair. keel-init writes no `monitor` section, and before this nothing restarted such a service (keel#389). The checks only restart: with no channel, keel says each alert in the journal ("no alert sent"). `enabled: false` removes the link. `keel diff` compares the link on such a node. `true` without a working channel under `notify` is an error: a monitor with nobody to tell looks like one and is not |
| `monitor.checks.disk.warn`, `.critical` | system | Percent of the space used, above 0 and below 100, `warn` below `critical`. Default 80 and 90. Watched on every filesystem that holds data, as two separate checks |
| `monitor.checks.inodes.critical` | system | Percent of the inodes used. Default 90 |
| `monitor.checks.memory.warn`, `.for_minutes` | system | Default 85 percent for 5 minutes |
| `monitor.checks.swap.warn`, `.for_minutes` | system | Default 50 percent for 5 minutes |
| `monitor.checks.cpu.warn`, `.for_minutes` | system | Default 90 percent for 10 minutes |
| `monitor.checks.load_per_core.warn`, `.for_minutes` | system | The one minute load average divided by the number of cores, a number above 0. Default 2 for 10 minutes |
| `monitor.checks.network.<name>.link` | system | `true` watches that the link is up. No interface is watched unless declared |
| `monitor.checks.network.<name>.max_mbit` | system | Throughput in Mbit/s, each direction; no default, because what is too much depends on the link |
| `monitor.checks.network.<name>.for_minutes` | system | How long a condition of this interface holds before it is told, link included. Default 5 |
| `monitor.notify.email` | system | `true` mails `security.alerts`' address through the local MTA. An error while `security.alerts` is `skip` or absent. Best effort: postfix needs disk to queue, so a full disk is what this channel cannot report |
| `monitor.notify.telegram.chat_id`, `.token` | system | The Bot API's `sendMessage`. The chat id is a number (`-1001234567890`) or a channel name (`@keel_ops`); the token is a secret reference and must be a `file:` |
| `monitor.notify.ntfy.url`, `.token` | system | One HTTPS POST to the topic URL, given as the URL or, since a public topic is its own credential, as a secret reference `{file: ...}` holding it; the token, optional, is sent as `Authorization: Bearer` and must be a `file:` |
| `monitor.notify.ntfy` as a list | system | A list of 1 to 5 mappings, each with `url` and `token` as above (decision 0063). keel sends each alert to every server. Each server has its own line in the report, numbered from 1 (`ntfy 1: sent`). The alert counts as taken when at least one channel or server took it. The URLs must be different, and an error names the entry (`monitor.notify.ntfy[1].url`). One mapping, not a list, works as before |
| `monitor.notify.webhook.url` | system | The URL, or a secret reference to a file holding it: a Slack or Discord webhook URL is a credential. One HTTPS POST whose JSON body is Slack compatible, `{"text": ...}`, plus the fields `host`, `address`, `check`, `target`, `direction`, `value`, `threshold`, `level`, `service` and `event`. Slack and Mattermost take it as it is; Discord at its webhook URL with `/slack` appended; Matrix through a bridge such as hookshot |
| `monitor.notify.details` | system | `true` adds the three largest directories (disk, inodes) or processes (memory, swap, CPU, load) to the message. Default `false` |

### Several ntfy servers

The `ntfy` channel takes one server, or a list of servers. Use a list
when each site has its own `keel-ntfy` server (decision 0063). keel sends
each alert to all of them, and the phone app subscribes to the same topic
on each. A server that is down does not stop the others.

```yaml
monitor:
  enabled: true
  notify:
    ntfy:
      - url: https://ntfy-br1.pop.coop/keel-blog
        token: {file: /etc/keel/secrets/ntfy_br1_token}
      - url: https://ntfy-br2.pop.coop/keel-blog
        token: {file: /etc/keel/secrets/ntfy_br2_token}
      - url: https://ntfy-br3.pop.coop/keel-blog
        token: {file: /etc/keel/secrets/ntfy_br3_token}
```

Each server has its own token file. If one server fails, its line says so
and the others still send. If every server and every other channel fail,
`keel notify` uses its last resort: syslog and the mailbox of root.

Every URL must be `https` and carry no user or password: a token is a
secret reference of its own, never part of the spec. No error message
repeats a URL, since it may be a credential. `for_minutes` is a whole
number of minutes. monit holds a condition for at most 64 cycles of the
cycle the machine's monit runs at, which keel reads and never sets, so
whether a duration fits is decided by `apply --system` on that machine,
which refuses one that does not; validation only refuses more than 3840
minutes, which no cycle of an hour or less could hold.

**Privacy.** A message carries the host name, its first static address
and, with `details: true`, the names and sizes of its largest directories
or processes, to whichever service the section declares, Telegram's
servers included. `details: false`, the default, leaves those lists out.
`apply --system` writes the channels to `/etc/keel/monitor.json`, mode
0600, with the paths of the token files and never their values; `keel
notify` reads that file, never the spec, and reads the tokens from their
files when an alert fires. They are never written to monit's
configuration, an argument vector or a line of output.

`keel diff` compares `enabled` and the checks, read back from monit's
file, and never the channels: a URL can be a credential, so diff neither
compares nor repeats them, not even in its JSON ([docs/diff.md](diff.md)).
Without `--system`, `apply` warns that the section was left alone.

## appliance, installation and overlays

What this machine runs, as the appliance manifests of handbook decision
0041 describe it (docs/manifest-v1.md in the handbook; docs/manifest.md
here). The manifest holds the facts (which overlays an appliance
carries, their default in each mode, what each runs and listens on); the
spec holds this machine's choices.

```yaml
appliance:
  name: core
  vip: fd2a:9c41:7e03::ffff:1  # optional: the pair's VIP (0049)
installation:
  mode: simple              # simple, cloud_simple or cloud_advanced (0028)
  # role: witness           # optional, cloud_advanced: witness or observer
overlays:                   # every overlay of the chain, written out (0027)
  installer: enabled
  wireguard: disabled
  etcd: disabled
  crowdsec: disabled
```

| Field | State | Notes |
| --- | --- | --- |
| `appliance.name` | system | The appliance manifest this machine runs, `[a-z][a-z0-9-]*`, at most 32 characters. It must be installed under `/usr/share/keel/appliances/` of the root the command works on, valid, and resolve along its `base` chain |
| `appliance.vip` | read | The service VIP of this node's replicated pair (decision 0049): one IPv6 address, the same on both nodes of the pair, a `/128` of the overlay's VIP range `<prefix>::ffff:n` (the top `/112`, no region's: 0051, [docs/vip.md](vip.md)) that is neither this node's address nor inside a peer's `allowed_ips`. A VIP paired before 0.23.3, outside the range, stays valid on a node that keeps its signed pair record ([docs/vip.md](vip.md), "VIPs paired before the range"). Optional; a node that replicates nothing has none. Who holds it is state, never the spec: the holder is the primary ([docs/vip.md](vip.md)). Chosen once, at installation, by the primary's installer, and handed to the replica: in a cloud mode `keel mesh invite` proposes it and carries it in the token, and `keel mesh status --json` gives it on the node that joined ([docs/mesh.md](mesh.md), "The VIP"); nothing converges it |
| `installation.mode` | read | `simple`, `cloud_simple` or `cloud_advanced`. Chosen once, at installation: it picks the column of defaults the installer starts from, and nothing converges it. Moving a machine between modes is out of scope |
| `installation.role` | system | Optional, `cloud_advanced` only, on an appliance whose manifest says `witness: true` (Keel Core), never with `appliance.vip`. `witness`: the etcd voter of 0057 that also observes the pairs (`overlays.etcd: enabled`); in production the tie-breaker of decision 0101, point 3 (an etcd voter, the observer, later a DNS server). `observer`: observes the pairs and is no etcd member (`overlays.etcd: disabled`): its join sends no etcd request, and it reads and writes etcd as a client of the voters. The role, not the order of the mark and the join, makes the node a voter or a client. `apply --system` writes `/var/lib/keel/observer/enabled` and enables and starts `keel-observer.service` ([docs/mesh.md](mesh.md), "The observers"); `diff` reports a role whose mark or unit is missing. Chosen at installation (confconsole's Role screen); with no role, nothing is converged and `keel mesh observer enable` works by hand as before. `keel mesh observer disable` is refused while the spec declares a role |
| `overlays.<name>` | system | `enabled` or `disabled`, for every overlay of the resolved chain, none left out (but one an upgrade added, below) and none added. `apply --system` enables and starts, or stops and disables, the overlay's units, and derives Monit's checks from what is enabled ([docs/apply.md](apply.md)). `etcd: enabled` is refused unless `installation.mode` is `cloud_advanced` (decisions 0041 and 0048); it says only that etcd runs: its members and certificates are state ([docs/mesh.md](mesh.md), "etcd") |

The words are `enabled` and `disabled`: YAML reads an unquoted `on`,
`off`, `yes` or `no` as a boolean, and such a value is refused with that
reason. `ask` is the manifest's, a question the installer asks, and never
reaches a spec. `overlays` without `appliance` is an error.

**Held against the manifests** (rules 25 to 27 of the format). A spec
that names an appliance is checked against the manifests installed under
the root of the command: `/` for `spec validate`, `spec render` and
`network wireguard key`, `--root` for `spec validate --root`, `apply`,
`diff` and `database promote`. The appliance must be installed and
resolve; `overlays` names exactly the overlays of the chain, but for one
the chain gained after the spec was last applied (below); an `enabled`
overlay has every overlay it `requires` enabled; a secret is one of the
three above or a name a manifest declares, and `generate: true` is
refused where the manifest says `never`; `app.options` are declared
options of their type, a required one present. A spec that names no
appliance is checked as before, and needs no manifest at all.

**An overlay an upgrade adds to the chain.** A package upgrade can add an
overlay to the chain, as keel-core 0.1.3 added `vip` to Core, and a spec
written before it does not name it. An upgrade never breaks a working
machine, so such an overlay takes the default its manifest gives for
`installation.mode`: every command that reads the spec warns
`overlays.vip: not declared (default: disabled)`, `apply --system`
converges it to that default, and `diff` lists it as `not declared
(default: disabled, observed disabled)`, or as drift when the machine is
off the default. The spec on disk is never rewritten; writing the
overlay out (as `inspect` does) silences the warning.

What tells a gained overlay from one the spec dropped is
`/var/lib/keel/spec/overlays.yaml`, which `apply --system` writes after a
run that did not fail: the overlays the spec itself declared, never the
defaults it filled in. An overlay in that record that the spec leaves
out is the error it always was. Without a record (a machine where no
`apply --system` ran since keel 0.20.1), nothing the spec leaves out is
refused, and each takes its default with the warning. There is no
default to take without `installation.mode`, nor for an overlay whose
default in the mode is `ask`: those stay errors.

**An overlay the appliance refuses** (manifest `refuses:`, keel
0.23.178, [docs/manifest.md](manifest.md)). A refused overlay is
`disabled` in every mode, and `enabled` is refused. A node can run the
overlay already when its appliance gains the key, by a new layer or
package of the appliance. Keel never rewrites what a person wrote, so:

- A spec that declares the overlay `enabled`: `spec validate`, `spec
  apply` and `diff` refuse it with exit 3 and change nothing. The
  services keep the state they had. The message names the one line to
  change: `overlays.anubis: enabled, but opencloud refuses anubis (its
  manifest, refuses:): write disabled: change overlays.anubis to
  disabled in this file, then run keel spec apply --system`. Each apply
  is refused until that line changes; then apply stops the overlay.
  While the spec is refused, the commands that write it are refused too:
  `keel-certificate.service` requests no certificate, and `keel mesh
  sync` adds no member. The firewall stays as it is.
- A spec that leaves the overlay out: it takes `disabled`, the state of
  the manifest, as an overlay an upgrade adds (above). Every command
  that reads the spec warns `overlays.anubis: not declared: opencloud
  refuses anubis (its manifest, refuses:), so apply turns it off; write
  anubis: disabled under overlays`, and the next `apply --system` stops
  the overlay.
- `keel spec complete` writes a refused overlay that the spec leaves out
  as `disabled`, also when its units run, and says that apply turns it
  off. It does not change a line that the spec has.

The first boot is the same: a preseed that declares a refused overlay
`enabled` is refused with the alert of a refused first boot, and the
installer (confconsole 2.2.3+keel34) does not ask about a refused
overlay and writes it `disabled`.

**A spec that names no appliance on a machine that has one.** A first
boot whose spec declared `installation.mode` and no appliance (a
preseed, before confconsole 2.2.3+keel30) never named the
appliance, so keel converged no overlay, no Monit file and no firewall
on that node. `keel diff` says it on an `appliance` line, a warning and
not drift. `keel spec complete` writes `appliance.name` and each overlay
of the chain the spec leaves out, at the state the machine has now (from
systemd, as `inspect` reads it; an overlay that runs no unit and was
never applied takes the manifest's default for the mode, which is what
the image installed), so the next apply changes no overlay. An overlay
whose units disagree (one enabled and one not) is not guessed: the
command names it, writes nothing, and the person declares it. It keeps the
text and comments of the file, adds the sections at its end (or writes
the whole file again when an appended section would not read back as
the same document), keeps the
file as it was beside it (`instance.yaml.before-complete`, mode 0600),
and writes no `firewall` section. `--dry-run` prints the lines and writes
nothing. It needs `installation.mode`, which keel cannot read from the
machine. Then `keel spec apply --system --dry-run` says which public
ports the firewall closes (docs/apply.md) before the person applies
(handbook decision 0106).

`keel inspect` writes `appliance.name` from the one installed appliance
manifest no other is built on, the overlays that own units from systemd,
and `installation.mode` and the overlays without a unit from the spec the
installer emitted at `/etc/keel/instance.yaml`, reporting them as not
inferred otherwise. `keel diff` compares the name, each overlay's state
with systemd, and Monit's derived file with what apply renders
([docs/diff.md](diff.md)).

## firewall

The firewall derived from the manifests (decisions 0041 and 0097): every
`public` port of the appliance's processes and of its enabled overlays'
processes opened on every interface, every `mesh` one on the WireGuard
interface only, the overlay's UDP port, every port sshd listens on, and
the ports of `firewall.allow`. With `network.access` (decision 0098), every
`access` port, the ports sshd listens on and the database relay on the
access interface only and to the node's access address only, before
every other rule, then a drop of everything else from that interface, a
drop of what comes to the access address on another interface, and a forward chain that drops what
comes in on it; both drops are in `report` too. SSH (answer 6, B): the
ports sshd listens on open on IPv6 and on the access interface only,
where the live node has a global IPv6 address and an IPv6 default route
and sshd listens on IPv6 (`sshd -T`), the first time at an apply a person
runs; else keel refuses to close them on IPv4 and the plan says so. The
first boot's run is not a person (keel#328): while inithooks' first boot
is not over (`RUN_FIRSTBOOT=true` in `/etc/default/inithooks` and no
`/run/inithooks-complete`), the applies of its hooks keep IPv4 22 open.
Every run with no person (the first boot, `keel mesh`, `keel firewall
refresh`) keeps what keel's file says of IPv4 22, also while the node has
no global IPv6 for a moment; `keel diff` compares with what the file says
of it too.
`/usr/lib/keel/firewall-ssh-guard` runs once the network is online at
boot (`keel-firewall-ssh-guard.service`) and at each run of
`keel-firewall-watch` (every 30 s): where the file closes IPv4 22 and the
node has no global IPv6 address and IPv6 default route now, it opens
IPv4 22 again with one rule of its own and a line in the journal, so the
node is never closed; when IPv6 is back, it removes that rule. At boot
(keel#329) an address of DHCPv6 can come after network-online, so the
boot unit first waits up to about 60 s for a global IPv6 address and an
IPv6 default route, with no lock held, and the watch leaves the decision
to it meanwhile; when IPv6 does not come, it opens IPv4 22 as above.
The watch's first run can come before the boot unit: until the boot unit
has decided (`/run/keel/ssh-guard-boot.done`), the watch leaves the
decision to it, for at most 180 s of uptime. Decision 0097 ends the scope of
2026-09-30 (cloud advanced only): keel writes it in every mode, simple,
cloud simple and cloud advanced, the etcd witness included, and the
section is valid in each.

```yaml
firewall:
  state: enforce
  allow:
    - {port: 8080, protocol: tcp}
    - {port: 5432, protocol: tcp, from: [192.0.2.0/24, "2001:db8::/32"]}
```

| Field | State | Notes |
| --- | --- | --- |
| `firewall.state` | system | `enforce`, `report` or `off`. `enforce` loads `inet keel` with a drop policy on input. `report` loads the same rules with an accept policy and one counter as the last rule: it drops nothing, and counts what enforce would drop; `keel diff` lists each socket enforce would close. `off` removes keel's file and table, and the plan and `keel diff` warn. An unquoted `off` is YAML's false, and reads as `off`. Not declared, the state is `report`, and an apply a person runs moves the node to `enforce` by itself when each socket on an address that is not a loopback belongs to a unit of the manifests (rule B, [docs/apply.md](apply.md)), and `keel diff` says in advance which state that apply writes; once keel's file is in enforce, it stays there until the spec says otherwise. `keel mesh` never begins enforcement, not even where the spec says `enforce`: it keeps report until a person applies. `keel inspect` writes `state: enforce` from keel's ruleset file, and leaves a report out, so a re-emitted spec never pins a node in report |
| `firewall.enabled` | system | The spelling of keel 0.23.97 and before: `true` is `state: enforce`; `false` records no choice (inspect wrote it where it found no file), and reads as a section that says nothing. Refused together with `state` |
| `firewall.allow` | system | A list of the administrator's ports: each `port` (1 to 65535), `protocol` (`tcp` or `udp`) and an optional `from`, a list of IPv4 and IPv6 prefixes (an address alone is its /32 or /128). Without `from`, the port opens on every interface; with it, only for those sources, one rule per family. A socket on such a port counts as declared for rule B. `keel diff` warns of each item that opens a database port (3306, 5432, 6379) with no `from` |

What each spelling means, as `keel spec apply --system` reads it
(decision 0097; tested from the command in
`tests/test_appliance_cli.py`, `TestLiveEntry`):

| The spec says | The state | Who moves it |
| --- | --- | --- |
| no `firewall:` key (every published spec) | report, then enforce by rule B | the first apply a person runs whose sockets all belong to the manifests; never keel mesh. Once keel's file is in enforce, it stays |
| `firewall: {enabled: false}` (what keel inspect of 0.23.97 wrote) | the same as no key | the same |
| `firewall: {allow: [...]}` with no state | the same as no key, with those ports | the same |
| `firewall: {enabled: true}` | enforce | an apply a person runs; keel mesh keeps report until then |
| `firewall: {state: enforce}` | enforce | the same |
| `firewall: {state: report}` | report, kept on purpose: rule B never moves it | only a change of the spec |
| `firewall: {state: off}` | no table of keel's; the plan and keel diff warn | only a change of the spec |

`state: report` is the one way to keep a node in report on purpose.

: the ports
come from its manifests. `apply --system` writes
`/etc/keel/firewall/keel-manifest.nft` and loads it; under `--root` it
writes the file and `keel-firewall.service` loads it at boot. An image
build that wants a node closed from its first packet declares
`state: enforce`: under `--root` keel sees no socket, so a section that
says nothing writes report there.

## object_store

The object store of the node (handbook decision 0103): Garage on the
mesh, with one node in each zone. Garage keeps 3 copies of each object,
one in each zone, and answers a write when 2 zones have it. Nextcloud
keeps its files there in the cloud modes.

```yaml
overlays:
  garage: enabled
object_store:
  zone: br1
  capacity: 200G
  rpc_secret:
    file: /etc/keel/secrets/garage-rpc
  peers:
    - {address: fd1e:f93c:cc96::2, zone: br2, capacity: 200G}
    - {address: fd1e:f93c:cc96::3, zone: z3, capacity: 200G}
```

| Field | State | Notes |
| --- | --- | --- |
| `object_store` | system | Only in `installation.mode` `cloud_simple` or `cloud_advanced`: standalone keeps the data directory. It needs `overlays.garage: enabled`, and `overlays.garage: enabled` needs it. It needs `network.overlay.wireguard.address`: Garage binds to the mesh address of the node, never to the VIP |
| `object_store.zone` | system | Required. The zone of this node, 1 to 32 of `a-z 0-9 -`. One zone in each site: keel cannot see the site of a node, so the commissioning checks it |
| `object_store.capacity` | system | Required. The space that this node gives to the store, a number and `G` or `T` (`200G`, `2T`) |
| `object_store.rpc_secret` | system | Required. The RPC secret of the cluster, the same on each store node, as a `file:` reference (a mapping, `{file: PATH}`). The file holds 64 hexadecimal characters (`openssl rand -hex 32`). A `generate:` is refused: it differs on each node |
| `object_store.peers` | system | Required. The other store nodes, at least 2, the same list on each node less the node itself. Each one is a mapping of `address` (its mesh address, IPv6, not the address of this node, not in the VIP range, once only), `zone` (not the zone of this node, once only) and `capacity` |

**What apply writes** ([docs/apply.md](apply.md)): the node key, the
copy of the secret that Garage reads, `/etc/garage.toml` and the local
endpoint of an application. No key goes over the network: each node
derives the node id of each peer from the secret and the address of the
peer.

## mail

Where the local Postfix sends the mail of the node (handbook decision 0092
and its amendment of 2026-12-16). Each application sends to `127.0.0.1:25`
or `/usr/sbin/sendmail`; this section says what Postfix does next. The
console screen Mail Relay writes it.

```yaml
mail:
  relay:
    host: smtp.example.org
    port: 587
    user: keel@example.org
    password: {file: /etc/keel/secrets/mail_relay_password}
    tls: verify
    send_as: keel@example.org
```

| Field | State | Notes |
| --- | --- | --- |
| `mail` | system | Absent: `apply --system` does not change Postfix, and `keel diff` shows the relay it finds as not declared. A relay of the old console screen stays until the screen saves it again or `keel mail adopt` moves it (the upgrade of keel runs it) |
| `mail.relay` | system | Required in the section. `skip` is direct delivery: `apply --system` removes the relay settings, the password table and its `.db`, and sets `smtp_tls_security_level = may`. A mapping is a relay |
| `mail.relay.host` | system | Required. A name, or an IP address with `tls` `encrypt` or `may` |
| `mail.relay.port` | system | 1 to 65535, default 587. 465 writes `smtp_tls_wrappermode = yes` and refuses `tls: may` |
| `mail.relay.user`, `.password` | system | Both or neither. The password is a `file:` secret reference; `apply --system` copies it to `/etc/postfix/keel_relay_passwd` (mode 0600) and runs `postmap`. `keel diff` does not compare the reference |
| `mail.relay.tls` | system | `verify` (default): TLS with the certificate checked against the system authorities and `host` (Postfix level `secure`). `encrypt`: TLS, no check. `may`: TLS when offered, only with no password and not on port 465 |
| `mail.relay.send_as` | system | Optional. Each envelope sender and the `From:` header become this address when the message leaves the node; the old address stays in the display name (`"WordPress (wordpress@DOMAIN)" <send_as>`). `Reply-To:`, `To:` and `Cc:` stay. The screen writes it only when the relay refuses the address of the application |

With the section, `apply --system` also sets `myhostname` to
`instance.fqdn`, or to `app.domain` when it holds a dot, and
`myorigin = $myhostname`, so mail to `root` keeps a full name and stays on
the node, where the alias of `security.alerts` sends it on. It sets
`notify_classes = resource, software`: no copy of each bounce goes to
the postmaster, because root goes on to `security.alerts` through the
relay, and a relay that refuses that address would make a new bounce of
each copy (keel#463). With `relay: skip` it sets `notify_classes =
bounce, resource, software`. The rewrite of `send_as` does not change
the null sender of a bounce (Postfix looks it up as `""`) and the
senders of Postfix itself (`double-bounce`, `MAILER-DAEMON`): Postfix
discards a failed bounce, and that stops a loop. A relay that accepts
only the `send_as` sender refuses a notice of Postfix itself (a full
queue, a software error), and Postfix discards it: that is the cost of
the guard. `keel mail refresh` writes the Postfix settings and tables of
the mail section again and nothing else; the upgrade of keel runs it on
a node that has a `send_as` table. When `monitor.enabled` is
true and the spec declares a relay, monit runs `keel mail check`: a
message deferred for 15 minutes or more goes to every channel of
`monitor.notify` as the check `mail`.

`keel mail test [--to ADDRESS]` sends one message and shows the `status=`
line Postfix logs for it (exit 0 sent, 1 deferred or bounced, 2 no result
in time). `keel mail check [--older-than MINUTES]` and `keel mail flush`
look at and send the queue.

## Not in the spec yet

Named in brief section 5.2 but not part of the format today, so declaring them
is an unknown key error rather than a silent no-op: enabled services and the
backup target. Each needs a hook or a converge step behind it before it earns
a field.

## Error reporting

`validate` returns every error it finds rather than stopping at the first, so
an operator fixes the whole file in one pass:

```
$ keel spec validate --spec instance.yaml
Error: instance.yaml: version: must be 1
Error: instance.yaml: network.interfaces.eth0.ipv6.address: prefix length is required (2001:db8:1::10)
```

Exit codes are in the [README](../README.md).
