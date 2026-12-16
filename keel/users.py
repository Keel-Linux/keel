# Copyright (c) 2026 KeelLinux maintainers
"""The system users keel's unprivileged units run as (keel#455)

keel's postinst makes each one (adduser --system --group
--no-create-home --home /nonexistent), and the units keel writes or
starts name it with User=. No unit uses DynamicUser: on an Incus host
with kernel 6.1 and AppArmor, systemd cannot lock the socket pair that
holds a dynamic user's UID, and the unit fails with 217/USER.

One user for each function, so a process of one function cannot signal
or read the processes of another. The processes of one function share
their user: keel.mesh.bridge keeps them apart (not dumpable, no
process_vm_readv or process_vm_writev, a helper of uid 0 alone):

- RELAY: the database relays of network.access (systemd-socket-proxyd);
  they hold no secret;
- INVITE: the listeners of an invite, keel-mesh-listen@<id> and
  keel-access-listen@<id>, which face the internet and hold the
  invite's TLS key;
- MEMBERS: the listener of the mesh members' channel,
  keel-mesh-members-listen, which holds no key;
- VIP: the VIP's controller, keel-vip-control, which holds etcd's
  client key.
"""

RELAY = "_keel-relay"
INVITE = "_keel-invite"
MEMBERS = "_keel-members"
VIP = "_keel-vip"
SYSTEM_USERS = (RELAY, INVITE, MEMBERS, VIP)
