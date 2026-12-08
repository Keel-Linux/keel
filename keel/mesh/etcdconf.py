# Copyright (c) 2026 KeelLinux maintainers
"""etcd's configuration, rendered from the cluster; pure

trixie's etcd.service reads `/etc/default/etcd` as its environment
(`EnvironmentFile=-/etc/default/%p`), so keel writes the whole file from
the cluster in /var/lib/keel/etcd (keel.mesh.etcdstate) and this node's
overlay address: peers on the overlay address, clients on the overlay
address and on ::1, never a wildcard address; TLS for both, the client
certificate required of both, TLS 1.3 at least (0048, second round,
point 3), and the root's CRL checked against every certificate a peer
or a client presents (keel.mesh.etcdca); the JSON gateway off, since
keel asks etcd over gRPC with etcdctl, the only way etcd takes a client
certificate's CN as its user (keel#83, keel.mesh.etcdclient), and a
gateway would let any client act as the member's own certificate;
/health and /metrics on a plain listener on ::1 for Monit; and the
timeouts of the design case (0050).

The timeouts, from etcd's tuning guide: the heartbeat interval "around
the round-trip time between members", the election timeout "at least
10 times the round-trip time". The design case is 250 ms ±25 ms with
2% loss. A heartbeat of 300 ms covers the round trip and its jitter.
Peer traffic is a TCP stream, so a lost segment holds it for one
retransmission timeout (200 ms at least, plus the round trip), and
losses back to back double it: 0050's bench, at 3 s, still re-elected
under loss. 5 s is about 17 heartbeats and 20 round trips, room for
three successive retransmission timeouts; a dead leader is seen in 5 to
10 s (the timeout is randomised in [T, 2T)), which beside DNS's one to
five minutes (0020) costs nothing. Pre-vote stays on, etcd 3.5's
default, so a member back from a partition does not depose the leader.

etcd sends raft's messages over long-lived TCP connections to each
peer (keel#167). A connection that loses its segments in a cut doubles
its retransmission timeout each time, up to the kernel's 120 s. etcd
goes on writing to such a connection and does not see an error, so its
messages wait for the next retransmission, also after the heal: in the
netns harness a survivor's votes waited up to 40 s and no leader came,
and on real nodes etcd had no leader for 111 s. A sysctl file sets
`net.ipv4.tcp_retries2` to 5 (the kernel's default is 15, about 15
minutes): the kernel ends such a connection after about 14 s of
retransmissions, etcd sees the error and dials again. The setting holds
for IPv6 too and for every TCP connection of the node, whose other
users (the database pairs' replication) dial again as well. At the
design case's 2% loss, 6 losses of one segment in a row come once in
10^10 segments, so a working connection is not ended.

A systemd drop-in orders etcd after the overlay's interface, restarts
it on failure, lets it wait for its quorum as long as it takes
(TimeoutStartSec=infinity: it reports ready only with a quorum, and a
member killed while it waits helps nothing), and gives it systemd's
sandbox: it runs as the etcd user the Debian unit names, writes
/var/lib/etcd alone, and holds no capability.
"""

from keel.mesh.etcdstate import (
    LOOPBACK,
    Cluster,
    client_url,
    name,
    peer_url,
)

ENVIRONMENT = "etc/default/etcd"
DROP_IN = "etc/systemd/system/etcd.service.d/keel.conf"
TLS_DIR = "etc/etcd/keel"
MEMBER_CERT = f"{TLS_DIR}/member.crt"
MEMBER_KEY = f"{TLS_DIR}/member.key"
TRUSTED = f"{TLS_DIR}/ca.crt"
CRL = f"{TLS_DIR}/crl.pem"
# /health and /metrics alone, plain, on the loopback: what Monit asks
# (Keel-Linux/common, packages/etcd), since the client port wants TLS
# and a client certificate
METRICS = "http://[::1]:2381"
# The JSON gateway, for Patroni alone (decision 0101): Patroni speaks only
# to it. It is on a listener of its own, so the client port keeps gRPC
# alone, and it keeps the client certificate required and the CRL.
# etcd refuses a gateway request whose client certificate carries a
# common name ("CommonName of client sending a request against gateway
# will be ignored", tested on etcd 3.5.16): no member's certificate acts
# through it, and a request is some user's only by its password's token.
# Patroni's user holds the keys of its cluster alone.
GATEWAY_PORT = 2378


def gateway_url(address: str) -> str:
    return f"https://[{address}]:{GATEWAY_PORT}"
DATA_DIR = "/var/lib/etcd/default"
SYSCTL = "etc/sysctl.d/90-keel-etcd.conf"
TCP_RETRIES2 = "net.ipv4.tcp_retries2"
TCP_RETRIES2_LIVE = "proc/sys/net/ipv4/tcp_retries2"
TCP_RETRIES = 5
HEARTBEAT_MS = 300
ELECTION_MS = 5000
HEADER = ("# Written by keel from /var/lib/keel/etcd (handbook decisions"
          " 0025, 0048);\n# keel spec apply rewrites it.\n")


def environment(address: str, cluster: Cluster, crl: bool = True,
                gateway: bool = False) -> str:
    """/etc/default/etcd for the member at `address` of `cluster`; with
    `crl`, the root's CRL checked against every peer and client; with
    `gateway`, the JSON gateway on a listener of its own for Patroni
    (GATEWAY_PORT, decision 0101)"""
    initial = ",".join(f"{name(one)}={peer_url(one)}"
                       for one in cluster.addresses())
    values = (
        ("ETCD_NAME", name(address)),
        ("ETCD_DATA_DIR", DATA_DIR),
        ("ETCD_LISTEN_PEER_URLS", peer_url(address)),
        ("ETCD_INITIAL_ADVERTISE_PEER_URLS", peer_url(address)),
        ("ETCD_LISTEN_CLIENT_URLS",
         f"{client_url(address)},{client_url(LOOPBACK)}"),
        ("ETCD_ADVERTISE_CLIENT_URLS", client_url(address)),
        ("ETCD_INITIAL_CLUSTER", initial),
        ("ETCD_INITIAL_CLUSTER_STATE", cluster.state),
        ("ETCD_INITIAL_CLUSTER_TOKEN", cluster.token),
        ("ETCD_HEARTBEAT_INTERVAL", str(HEARTBEAT_MS)),
        ("ETCD_ELECTION_TIMEOUT", str(ELECTION_MS)),
        ("ETCD_CERT_FILE", f"/{MEMBER_CERT}"),
        ("ETCD_KEY_FILE", f"/{MEMBER_KEY}"),
        ("ETCD_TRUSTED_CA_FILE", f"/{TRUSTED}"),
        ("ETCD_CLIENT_CERT_AUTH", "true"),
        ("ETCD_PEER_CERT_FILE", f"/{MEMBER_CERT}"),
        ("ETCD_PEER_KEY_FILE", f"/{MEMBER_KEY}"),
        ("ETCD_PEER_TRUSTED_CA_FILE", f"/{TRUSTED}"),
        ("ETCD_PEER_CLIENT_CERT_AUTH", "true"),
        ("ETCD_TLS_MIN_VERSION", "TLS1.3"),
        ("ETCD_ENABLE_GRPC_GATEWAY", "true" if gateway else "false"),
        ("ETCD_LISTEN_METRICS_URLS", METRICS),
    ) + ((("ETCD_LISTEN_CLIENT_HTTP_URLS",
           f"{gateway_url(address)},{gateway_url(LOOPBACK)}"),)
         if gateway else ()) + ((("ETCD_CLIENT_CRL_FILE", f"/{CRL}"),
          ("ETCD_PEER_CRL_FILE", f"/{CRL}")) if crl else ())
    return HEADER + "".join(f"{key}={value}\n" for key, value in values)


def sysctl() -> str:
    """The sysctl file: the kernel ends a TCP connection after
    TCP_RETRIES retransmissions, so etcd dials a stalled peer again"""
    return HEADER + ("# A peer connection of etcd that a cut stalled ends"
                     " after about 14 s,\n# and etcd dials again"
                     " (Keel-Linux/keel#167).\n"
                     f"{TCP_RETRIES2} = {TCP_RETRIES}\n")


def drop_in(iface: str) -> str:
    """The drop-in for etcd.service: after `iface`, and sandboxed"""
    return HEADER + f"""[Unit]
After=wg-quick@{iface}.service

[Service]
Restart=on-failure
RestartSec=5s
TimeoutStartSec=infinity
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ReadWritePaths=/var/lib/etcd
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
"""
