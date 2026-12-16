# keel diff

`keel diff` reports drift between the declared spec and the machine,
field by field (brief section 5.2). The declared side is the spec file,
loaded and validated exactly as `spec apply` reads it. The observed side
is what `keel inspect` collects, through the same collector and the same
probes, so there is one code path for reading a machine and a spec
written by inspect diffs clean against the machine it was read from.

It is read only: nothing is written to the system, to the spec or
anywhere else. Secrets are never read, on either side, and the secret
files the spec names are not required to exist: the spec is validated
with `check_secret_files=False`, so the structure of every secret
reference is checked (exactly one backend, a path that is a string) but
not the file behind it. A secret is a reference, and the machine being
compared may not hold the value; a spec fresh from `keel inspect` never
does.

```
keel diff
keel diff --spec /etc/keel/instance.yaml --format json
keel diff --root /mnt/old-appliance --spec old.yaml
```

| Option | Meaning |
| --- | --- |
| `--spec FILE` | The declared side. Default: `$KEEL_SPEC`, else `/etc/keel/instance.yaml`. An absent file is a no-op that exits 0, like every other command |
| `--root DIR` | The observed side. Default `/`, the live system. Any other directory is an offline root: a mounted container filesystem, or the tree `keel assemble` produced |
| `--format text` | One line per field, in spec order, then a summary line. The default |
| `--format json` | One JSON document with the same content, for a calling program such as confconsole |

## Exit codes

| Code | Name | When |
| --- | --- | --- |
| 0 | `OK` | Every declared field that inspect can observe has the same value on the machine |
| 2 | `SPEC_UNREADABLE` | The spec cannot be read or is not valid YAML |
| 3 | `SPEC_INVALID` | The spec fails validation; every error is printed, nothing is inspected. A secret file that does not exist is not such an error for `diff` (see above); a malformed secret reference is |
| 13 | `INSPECT_INCOMPLETE` | No drift, but at least one declared field could not be observed; the line says why, in inspect's words |
| 14 | `DRIFT_FOUND` | At least one declared field has a different value on the machine |

Precedence: the spec is checked first, so 2 and 3 are returned before
anything is inspected. Then drift wins over unknown fields: a report with
drifted and unknown fields exits 14, because the drift is what the
operator acts on, and the unknown fields are listed in the same output.
Only when nothing drifted does an unknown declared field make the code
13. Fields the spec does not declare never change the code.

## The four verdicts

Every field of the declared spec that inspect can observe gets one line:

| Status | Meaning | Exit code |
| --- | --- | --- |
| `same` | The declared and observed values are equal after normalisation | unchanged |
| `drift` | The values differ, or the spec declares a value and the machine has none where inspect looked | 14 |
| `unknown` | inspect could not infer the field; the line carries inspect's reason, for example `/etc/hostname file is empty` or `permission denied (root only)` | 13 |
| `not declared` | The machine has a value the spec is silent about; listed so the operator sees it, never counted as drift. An overlay the chain gained after the spec was last applied says the default it takes, `not declared (default: disabled, observed disabled)`, and is drift when the machine is off it ([docs/spec.md](spec.md), "An overlay an upgrade adds to the chain") | unchanged |

A fifth line describes what is deliberately not compared: `not compared`,
with the reason. It covers a whole section whose values leave no trace,
and the settings of a feature the spec turns off.

```
instance.hostname: same (blog)
instance.fqdn: drift (declared blog.example.org, observed shop.example.org)
network.managed_by: same (file)
network.interfaces.eth0.ipv6.method: same (static)
network.interfaces.eth0.ipv6.address: same (2001:db8:1::10/64)
network.interfaces.eth0.ipv6.gateway: same (fe80::1)
network.interfaces.eth0.ipv4.method: not declared (observed dhcp)
network.nameservers: same (2001:db8:1::53, 2001:db8:1::54)
tls.acme.enabled: same (true)
tls.acme.challenge: same (dns-01)
tls.acme.domains: same (blog.example.org)
secrets: not compared (values are never read, on either side)
hub.api_key: same (skip)
security.alerts: same (admin@example.org)
security.updates_at_first_boot: not compared (a first boot input: 95secupdates installs the pending security updates once, and the appliance's update schedule, which is what the machine shows, is the same whichever value was used)
locale.timezone: same (Europe/Lisbon)
diff: 12 same, 1 drift, 0 unknown, 1 not declared, 2 not compared; drift found
```

## What is compared, and against what

The sections inspect observes are compared: `instance`, `network`, `tls`,
`security`, `hub`, `users`, `locale`, `database` and `monitor`. Each is flattened to the dotted
leaf paths the inspect report uses, so `network.interfaces.eth0.ipv6`
becomes one line per `method`, `address` and `gateway`, and a list
(`network.nameservers`, `tls.acme.domains`, `users.<name>.authorized_keys`)
is one leaf compared as a sequence, in order, except `users.<name>.groups`,
which is a membership and compares as a set. The sources of every observed
value are in [docs/inspect.md](inspect.md).

A field inspect wrote is compared as it stands, even when inspect also
noted something about that field it could not express (a `v4tunnel`
stanza next to a `dhcp` one, a loopback resolver next to real ones). That
is what makes the round trip hold. A field inspect could not infer at all
is `unknown`, never `drift`, and `network.managed_by` is unknown whenever
the interfaces are, because inspect derives one from the other. On a
container, a declared `managed_by: file` against an observed `host` is `not
compared`, with a reason that says to change the line to `host`: `keel
inspect` before keel#238 wrote `file` there, and that is not drift on a node
that upgraded.

Normalisation, so that spelling is not drift: keywords (`security.alerts`,
`security.updates_at_first_boot`, `hub.api_key`) and domain names (`hostname`, `fqdn`,
`tls.acme.domains`) compare case insensitively and without a trailing dot;
addresses, gateways and nameservers compare in canonical form
(`2001:DB8:0001::10/64` equals `2001:db8:1::10/64`); booleans compare as
booleans; the thresholds under `monitor.checks` compare as numbers, so
`2.0` equals `2`. Everything else compares as a stripped string.

The WireGuard overlay (`network.overlay.wireguard`, docs/spec.md) is
compared peer by peer: each peer is known by its public key, so a line
is `network.overlay.wireguard.peers.<key>.endpoint`, the order of the
list means nothing, and a peer on one side only is its own lines rather
than a shifted list. `allowed_ips` compare as a set of prefixes, an
endpoint in canonical form (`[2001:DB8:0::20]:51820` equals
`[2001:db8::20]:51820`), and an undeclared `interface` and `listen_port`
as the defaults apply renders (`wg0`, 51820). `private_key` is a secret
reference and is not compared.

Not compared, each with its reason in the output when the spec declares
it:

| Section | Why |
| --- | --- |
| `secrets` | Values are never read, on either side. A `hub.api_key` given as a secret reference is not compared for the same reason |
| `app` | `inithooks.conf` is root only and consumed at first boot, so `app` values leave no trace to compare against; inspect's `app.domain` falls back to the fqdn, which would be a false drift |
| `first_login_wizard`, `preseed` | Render time switches with no trace on the running machine |
| `tls.acme.agree_tos` | Consent the spec gives apply to register a Let's Encrypt account; the machine keeps a record of the account, not of the consent |
| `security.updates_at_first_boot` | A first boot input: the `95secupdates` hook installs the pending security updates once and leaves nothing behind, and the cron-apt schedule the machine does show is shipped with the image whichever value was used. inspect writes the field from that schedule so the spec it produces is applicable, and says in the report that it is a proxy ([docs/inspect.md](inspect.md)) |
| `monitor.notify` | The channels: a webhook or ntfy topic URL can be a credential, so diff neither compares them nor repeats their values, not even as `declared` in its JSON. apply writes them to `/etc/keel/monitor.json`, root only, for `keel notify`. `monitor.enabled` and the checks are compared, read back from `/etc/monit/conf.d/keel.conf` at the cycle monit runs at; like `tls.acme`, the checks are not compared while `monitor.enabled` is false or absent |

`version` is a property of the file, not of the machine, and is not
listed.

### A feature the spec turns off

`tls.acme.enabled: false` with `challenge` and `domains` below it is a
valid and useful spec: the operator has prepared the certificate
configuration and has not turned it on yet, because the name has no DNS
record, or the machine is not reachable, or the proxy in front still
terminates TLS. Those settings describe nothing the machine is supposed
to carry, so comparing them reported drift on a spec that was correct:

```
tls.acme.challenge: drift (declared http-01, observed nothing)
tls.acme.domains: drift (declared forum2.keellinux.org, observed nothing)
```

Diff now compares the switch and nothing else it governs:

```
tls.acme.enabled: same (false)
tls.acme.challenge: not compared (tls.acme is off in the spec (enabled is false), so what it governs is not compared; it takes effect when enabled becomes true)
tls.acme.domains: not compared (tls.acme is off in the spec (enabled is false), so what it governs is not compared; it takes effect when enabled becomes true)
```

The switch itself is always compared, so a machine that has ACME running
behind the spec's back is still drift. `enabled` absent counts as off,
the same way `apply` reads it. The alternative, a schema that refuses
`domains` while ACME is disabled, was rejected: it would force the
operator to write the domains and turn the feature on in the same edit,
which is exactly the change that should be reviewable on its own.

### A field the system phase converges

`instance.fqdn` is the first field `apply` writes and `diff` reads back
(`--system`, `--system-only`, [docs/apply.md](apply.md)). It stays an
ordinary compared field, with the ordinary verdicts, and it is deliberately
not in the table above.

What makes a boot end at exit 0 is that something writes the field, not
that `diff` stopped asking. The hook `10keel-system` runs the system phase
after `09hostname`, so `/etc/hosts` carries the declared name before the
first `diff` an operator ever runs, and the round trip closes without
anybody running `apply` by hand.

Excusing the field from the comparison would have cost the one signal that
the converge happened. `not compared` would read the same on an appliance
that applied its description, on an image too old to carry the hook, and on
a machine where somebody edited `/etc/hosts` afterwards. The rule for that
table is about the machine and not about who writes the value: a field is
`not compared` when the machine keeps no trace of it (`secrets`, `app`,
`preseed`, `security.updates_at_first_boot`) or when the spec turns off the
feature that governs it. A converged field leaves exactly the trace `apply`
wrote, and `apply` asks the reader `inspect` uses before writing it
(`keel.inspect.hostname.fqdn_in_hosts`), so the two sides cannot disagree
about spelling or placement: `same` is reachable and stays.

| On the machine | diff reports | Exit |
| --- | --- | --- |
| The boot ran the hook, or an operator ran `apply --system` | `same` | 0 |
| The value was changed afterwards, in the file or in the spec | `drift` | 14 |
| No trace at all: an image with no hook, and `apply` never run, or an entry another `/etc/hosts` line answers before | `unknown`, and the reason names what writes the field | 13 |

The third row is what an operator meets on an image that predates the hook,
so the reason says so rather than only listing what was checked. It is also
what a shadowed entry reports: the observed side reads `/etc/hosts` the way
a resolver does, from the first line that carries the name, so a file whose
fully qualified entry stands behind a `127.0.1.1 blog` line is not reported
as `same` while `hostname -f` answers `blog`
([docs/inspect.md](inspect.md)).

```
instance.fqdn: unknown (declared blog.example.org; not inferred: /etc/hosts has no fully qualified name for blog; hostname -f not run: the root is not the live system; the system phase of apply writes it (spec apply --system-only))
```

The loop is a test: `tests/test_apply_system_cli.py`, `TestBootThenDiff`,
puts a fixture tree in the state `09hostname` leaves, diffs it (`unknown`,
exit 13, with that reason), runs the system phase, and diffs again
(`same`, exit 0), then checks that editing the file behind the spec is
`drift` and not an excused field.

## The appliance sections

Handbook decision 0041 (docs/spec.md, "appliance, installation and
overlays"). `appliance.name` is compared with the one installed
appliance manifest no other is built on, as inspect reads it. The rest
is compared with the machine directly, by the code apply uses, and
listed after every other section:

| Line | Declared | Observed |
| --- | --- | --- |
| `appliance` | nothing: the spec names no appliance | the installed appliance, a `not declared` line and a warning, not drift: keel converges no overlay, no Monit file and no firewall on this node; `keel spec complete` writes the sections (docs/spec.md, handbook decision 0106). No line on a machine with no appliance manifest |
| `overlays.<name>` | `enabled` or `disabled` | from systemd (`is-enabled`, `is-active`; under `--root`, the `.wants` links): `enabled` when every unit of the overlay is enabled and runs, `disabled` when none is enabled and none runs or starts, and otherwise each unit's state, which is drift. A unit runs when `is-active` says `active` (or `reloading`, `refreshing`): `activating` is not running, since a unit in a restart loop (`Restart=` after a failure) says it between two starts (keel#456), and neither is `failed` |
| `overlays.<name>.hooks` | the overlay's state, with its state hooks run | on the live system, for an overlay with state hooks (docs/apply.md, "State hooks"): the record apply writes in `/var/lib/keel/overlays/<name>` after every hook passed. `same` when it says the declared state and the digest of the hooks as they are now, which is when apply runs nothing; otherwise drift, with why: no record (the hooks never passed: a unit of the overlay that did not start skips them), another state recorded, or the hooks changed since they last ran. The line names the hooks and says that `keel spec apply --system` runs them. A package upgrade that changes a hook makes the digest stale until the next apply: that is true drift, since the new hook has not run. A hook that is not safe to run as root is drift too, and apply refuses its step. Not compared under `--root`, where apply runs no hook |
| `derived.monit` | the Monit file apply renders from the manifests and the spec | `/etc/keel/monit/keel-manifest.conf`, compared whole: absent, or a file that differs (a hand edit, or an overlay turned on or off behind the spec), is drift |
| `derived.monit.included` | `monitor.enabled` | whether `/etc/monit/conf.d/keel-manifest.conf` is keel's link to that file |
| `derived.firewall` | the ruleset that an apply a person runs (`keel spec apply --system`) writes, in the state it writes: diff asks apply's own decision (`keel.system.firewall.foretell`, keel#318), rule B included, and keeps what keel's file says of SSH on IPv4 (decision 0098, answer 6: the close of IPv4 22 is the act of a person, not a field of the spec, keel#328); with `state: off`, nothing | `/etc/keel/firewall/keel-manifest.nft`, compared whole: a node where no apply ran since keel 0.23.99 is drift; with `off`, keel's file still there is drift. Unknown when the ports sshd listens on cannot be determined, and on the live system when rule B must look at the sockets and diff does not run as root (ss shows the process of each socket to root only) |
| `derived.firewall.state` | the state that apply writes, and why | not compared: in apply's words, why that apply writes `enforce` or `report` (the spec, keel's file or record, rule B and the sockets it found, or that no socket is seen under `--root`), and, where it writes enforce, that keel mesh writes report until then, since keel mesh never begins enforcement. Where that apply changes no rule (a guard of its plan refuses: a file at the path keel did not write, no `nft`; or a network change waits for `keel network confirm`), it says so and the reason, and names no socket. With `off`, a warning that no inbound rule of keel's protects the node |
| `derived.firewall.listeners` | the sockets that apply closes, or that enforce would close | on the live system, not compared: the lines of apply's plan for each socket of `ss -Hlnptu` on an address that is not a loopback, and not on the overlay's interface, whose port the ruleset does not open, with the unit of its process; in report, what enforce would close |
| `derived.firewall.legacy` | nothing | not compared: a warning where TurnKey's `/etc/iptables/rules.v4` or `rules.v6` is there, since `iptables-persistent` would load them and they have no WireGuard port |
| `derived.crowdsec.whitelist` | the whitelist apply writes: the access /64 of `network.access.address` and the mesh /64 of `network.overlay.wireguard.address` (keel#330, keel#303) | `/etc/crowdsec/parsers/s02-enrich/keel-whitelist.yaml`, compared whole: missing, another content, keel's file with no prefix declared, or a file keel did not write. No line where CrowdSec is not on the node (no `/etc/crowdsec`), or where nothing is declared and keel wrote nothing |
| `derived.fail2ban.ignoreip` | the `ignoreip` apply writes: every `[DEFAULT] ignoreip` entry of fail2ban's other files in its order (else the loopback) and the access /64 (keel#330); a jail's own `ignoreip` is not compared | `/etc/fail2ban/jail.d/keel-ignoreip.local`, compared whole, as the line above; no line where fail2ban is not on the node (no `/etc/fail2ban`) |
| `firewall.allow` | each item | not compared: a warning for an item that opens a database port (3306, 5432, 6379) with no `from` |
| `network.overlay.wireguard.peers.<key>.handshake` | a handshake within 180 s | on the live system, `wg show <interface> latest-handshakes`: a peer with none since the interface came up is drift, and so is a peer the interface does not hold, and one whose last handshake is older than 180 s (keel#140: WireGuard does a new handshake every 2 minutes while packets flow, so the member does not answer and is unreachable); a recent one is `same`, with its age (keel#117). Not compared under `--root` |
| `network.overlay.wireguard.peers.<key>.persistent_keepalive` | the spec's, else 25, which keel renders for every peer | the peer's `PersistentKeepalive` in the file; a file written before keel rendered it is drift until apply writes it again |
| `network.overlay.wireguard.mtu` | the MTU the interface's file sets | on the live system, the MTU `ip link show` gives for the interface (keel#139): another one is drift, which `keel network mtu` or `keel spec apply --system` sets live with no restart. Not compared under `--root`, nor for a file with no `MTU` line |
| `derived.firewall.loaded` | the digest of that ruleset | on the live system, the digest in the comment of the `inet keel` table the kernel holds (`nft list table inet keel`), so a table flushed or edited by hand is drift; not compared under `--root` |

Not compared: `installation`, chosen once and recorded nowhere on the
machine; an overlay that runs no unit (the installer, WireGuard, and
Coraza, whose state hook apply runs, docs/apply.md), which has nothing
in systemd to say whether it is on (Coraza's hooks still get their
`overlays.coraza.hooks` line); and the include while
the spec has no `monitor` section, which apply leaves as it is.

```
overlays.crowdsec: drift (declared enabled, observed crowdsec.service enabled and active, crowdsec-firewall-bouncer.service disabled and inactive)
overlays.anubis: drift (declared enabled, observed anubis@keel.service enabled and activating)
overlays.anubis.hooks: drift (declared enabled, observed no record at /var/lib/keel/overlays/anubis: the hooks never passed; keel spec apply --system runs the hooks: /usr/lib/keel/overlays/anubis/state.d/50keel-web)
derived.monit: drift (declared the file apply renders from the manifests, observed a file that differs from it)
```

## The database section

Compared like every other observed section, with three rules of its own.

### A declared replica against an observed primary is never corrected

Demoting a primary destroys data: everything written to it since the replica
last agreed with it is gone, and no amount of care in the code can get it back.
So this drift, and its mirror image, carry a warning on the line and are stated
here as a rule of the project and not of one function:

```
database.server.role: drift (declared replica, observed primary; never correct this automatically: the machine is a primary and demoting one destroys the data written to it since the replica last agreed. Demotion is an operator action)
database.server.role: drift (declared primary, observed replica; never correct this automatically: promoting a replica splits the pair into two writable servers unless the old primary is known to be gone. Promotion is an operator action)
```

**No command in this project may change the role of a database server to make
this line go away.** `keel diff` writes nothing anywhere, which is what makes
saying so cheap today; the rule is written down because the phase that *does*
configure replication comes next (decision 0013, phase 3), and the convergence
it brings must leave promotion and demotion where they belong, which is with
the operator. The most common way to meet this drift is a promotion that
already happened, after a primary failed: the machine is right and the
description is out of date, and editing the description is the correction.

The `note` is carried in the JSON document as well, so a caller such as
confconsole shows the warning without reproducing it.

### A field the declared role has no use for is not compared

A standalone may carry the authorizations it will need as a primary, and a
primary may carry the endpoint it would replicate from after a demotion. Both
are a change prepared before it is made, the same case as a certificate
configuration behind `tls.acme.enabled: false`, and the machine is not supposed
to carry either meanwhile:

```
database.server.role: same (standalone)
database.server.replication.allowed_from: not compared (the declared role is standalone, so this field describes nothing; it is compared when the role is primary)
```

The role itself is always compared, so a machine that became a primary behind
the description's back is still drift.

Where the declared role and the observed role disagree, the role line carries
the drift and the field it governs is `unknown`, with `inspect`'s reason naming
the role the machine is actually in. One fact produces one drift line.

### Origins and addresses compare as sets, and a name is never resolved

`database.server.listen` and `database.server.replication.allowed_from` are
sets: order carries no meaning, and `2001:0DB8:1::/64` equals `2001:db8:1::/64`.

**A prefix and the host pattern MariaDB holds for it are one origin.**
`2804:710:d0:5::/64` and `2804:710:d0:5:%` authorize the same range, and the
second is the only spelling that engine has for it ([docs/spec.md](spec.md)).
So an origin is compared as the prefix it names, counting a group aligned
pattern out at sixteen bits a group. Without that, the form docs/spec.md tells
an operator to prefer would report drift on every MariaDB primary, which would
make the preferred form unusable. A pattern that stops inside a group, or that
names a wider range than the description asked for, is drift as before.

A name in `allowed_from` is compared as a name, lower cased and without a
trailing dot, and **is never resolved**. An authorization that names a host and
a server that holds an address are two different things. MariaDB resolves the
`Host` of a grant and `pg_hba` reverse resolves the client address, both fail
quietly, and a diff that resolved the declared name before comparing would
report `same` for an authorization that matches nothing at all
([docs/spec.md](spec.md)).

### On a pair, the role is information and the fallback is drift

With `appliance.vip` declared and a claim known (decisions 0020, 0049),
the role line is `not compared` with the reason: the VIP makes this node
the primary or the replica, the server is what it is, and the declared
role is the installation's. `database.server.read_only` is then compared
against the VIP's role, not the server's. `database.server.semi_sync` is
compared on the primary: `on` with at least one replica acknowledging is
the same, `on` with no replica connected is drift (the setting is on but
every write goes through without waiting, keel#107), `off` is drift with
the note that the primary fell back to asynchronous replication (decision
0031), and on the replica it is not compared.
`database.server.diverged` is drift on an old primary that
came back holding transactions the new primary lacks, naming them
([docs/replication.md](replication.md)).

```
database.server.role: not compared (declared primary; the role is runtime state on a paired node ...: the VIP makes this node the replica, ...)
database.server.read_only: same (true)
database.server.semi_sync: drift (declared on, observed off (0 replica(s) acknowledging, 41 commits acknowledged, 3 not); the primary commits without the replica's acknowledgement ...)
```

### read_only follows the role the server has

`database.server.read_only` is no field of the description: a replica is read
only and a primary or a standalone is writable. When the description declares
a role and `inspect` read the variable (MariaDB), diff adds one line after the
database section, comparing `read_only` with the **observed** role, as decision
0020 has everything that depends on the role follow the role the machine
holds. A replica promoted by hand is compared as the writable server it now
is, and the role line alone says the description disagrees.

```
database.server.read_only: same (true)
database.server.read_only: drift (declared true, observed false; the server is a replica and takes writes of its own, which its primary does not have: the first row both write stops replication. keel spec apply turns read_only on)
```

A server that names no `read_only` makes the line `unknown`.

### The rest of the section

| Field | Compared against |
| --- | --- |
| `database.server.engine` | the server binary that is installed |
| `database.server.role` | what the server says it is |
| `database.server.listen` | the sockets the machine holds open on that server's port, less keel's access relay sockets (keel#332) |
| `database.server.replication.primary.*` | the primary the server says it replicates from, when the declared role is `replica` |
| `database.server.replication.allowed_from` | the origins the server holds an authorization for, when the declared role is `primary` |
| `database.server.replication.secret`, `database.client.primary.secret` | not compared: a reference whose value is never read, on either side |
| `database.client.engine`, `database.client.primary.*` | the application's own configuration |
| `database.client.replicas` | `unknown`: no application configuration `inspect` reads expresses a read endpoint ([docs/inspect.md](inspect.md)) |

A machine where the server is installed and could not be asked reports the
whole of `database.server` as `unknown`, with the reason naming the engine, the
binary and the command that failed, so an offline root and a stopped service
are never read as drift. A machine with no database server at all reports
nothing, so a description that declares one **is** drift against it, which is
the true statement: there is no server there.

## The access network

`network.access` (decision 0098) is compared with what apply renders,
not with what inspect reads: `network.access.file` (keel's file under
`/etc/keel/access`), `network.access.relays.<unit>` (each database relay
unit, and one keel wrote that the spec no longer has), and on the live
system `network.access.unit` (`keel-access@<interface>` enabled and up)
and `network.access.peers.<name>` (each computer held with its `/128`).
A peer the interface holds and the spec does not declare is drift,
`network.access.peers.<public key>`: someone who can reach the access
ports, which apply removes. A spec without the section, with keel's
interface still there, is drift on `network.access`. The peers are read
from `wg show <interface> allowed-ips`, never from `dump`, which holds
the node's private key.

## JSON

`--format json` prints one document to stdout:

```json
{
  "spec": "/etc/keel/instance.yaml",
  "root": "/",
  "fields": [
    {
      "field": "instance.hostname",
      "section": "instance",
      "status": "same",
      "declared": "blog",
      "observed": "blog",
      "reason": "",
      "note": ""
    },
    {
      "field": "security.alerts",
      "section": "security",
      "status": "unknown",
      "declared": "admin@example.org",
      "observed": null,
      "reason": "/etc/aliases permission denied (root only)",
      "note": ""
    }
  ],
  "counts": {"same": 1, "drift": 0, "unknown": 1, "not_declared": 0, "not_compared": 0},
  "drift": false,
  "incomplete": true,
  "exit_code": 13
}
```

`declared` and `observed` are the values as the spec and inspect hold
them (a string, a boolean, a list), `null` when absent. `note` is the
warning a drift line carries where acting on it the wrong way round would
destroy something; it is empty everywhere else. `exit_code` is the
code the command returns, so a caller shows the right message without
reproducing the precedence rule. From Python, confconsole calls the same
function the CLI does:

```python
from keel import diff, spec

comparison = diff.diff_root(spec.load("/etc/keel/instance.yaml"))
for field in comparison.fields:
    show(field.line())
code = comparison.code
```

## Inspect, then diff

`keel inspect --output FILE` followed by `keel diff --spec FILE` on the
same machine exits 0 with no drift and no unknown field, and does so on
a machine where the secret files the spec names have never been created.
A spec fresh from inspect declares every secret as a placeholder:

```
$ keel inspect --root /mnt/old-appliance --output old.yaml --report old.txt
$ grep -A1 root_password old.yaml
  root_password:
    file: /etc/keel/secrets/root_password
$ ls /etc/keel/secrets/root_password
ls: cannot access '/etc/keel/secrets/root_password': No such file or directory
$ keel diff --spec old.yaml --root /mnt/old-appliance
instance.hostname: same (blog)
instance.fqdn: same (blog.example.org)
network.managed_by: same (file)
network.interfaces.eth0.ipv6.method: same (static)
network.interfaces.eth0.ipv6.address: same (2001:db8:1::10/64)
network.interfaces.eth0.ipv6.gateway: same (fe80::1)
...
secrets: not compared (values are never read, on either side)
hub.api_key: same (skip)
...
diff: 22 same, 0 drift, 0 unknown, 0 not declared, 2 not compared; no drift
$ echo $?
0
```

`diff` does not require those files because it never compares their
values, so their absence is not drift and cannot be an error. `spec
apply`, which does read them, still refuses to run until they exist with
the right owner and mode, and `keel spec validate` still reports each
missing file unless it is given `--no-secret-files`
([docs/spec.md](spec.md)). That remains the intended reminder from
[docs/inspect.md](inspect.md); `diff` is simply not the command that
delivers it.

Whatever the tree, the round trip exits 0, or 13 when a field the spec
declares cannot be observed on the machine (a value the operator added by
hand to a spec inspect wrote from a tree with no `/etc/hostname`, say).
It never exits 3 because of a secret file.

## Tests

`tests/test_appliance_cli.py` covers the appliance sections: the states
and the derived file after every apply of CrowdSec disabled, enabled and
disabled, a unit turned off by hand, a hand edit of the file, and the
include. `tests/test_diff_database.py` covers the database section: the role, the
warning on the drift that must never be corrected, the fields another role
has no use for, and the set comparison that never resolves a name.
`tests/test_diff.py` covers the model and the comparison as pure
functions, one test per branch, and each observable section with a spec
that matches the `turnkey` fixture and one that drifts on that section.
`tests/test_diff_cli.py` covers the exit codes, their precedence, the
JSON document, the no-write guarantee, a missing secret file being no
error while a malformed reference still is, and the round trip: every
fixture tree under `tests/fixtures/inspect/` inspected into a spec and
diffed against itself reports no drift, no unknown field and exits 0,
with the secret placeholders pointing at files that do not exist.
