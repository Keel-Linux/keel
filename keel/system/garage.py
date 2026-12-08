# Copyright (c) 2026 KeelLinux maintainers
"""What keel renders for Garage, and the node keys (decision 0103)

The files have the settings of the real test of 2026-12-07:

- /etc/garage.toml: 3 copies (one per zone), consistent reads and
  writes (quorum 2 of 3), SQLite with fsync of the metadata and of the
  data, RPC and S3 on the mesh address of the node (never the VIP that
  the holder also carries on wg0), the admin API on [::1]:3903, and
  the RPC secret read from a copy that only the garage user can read
  (Garage refuses a secret file that another user can read);
- /etc/nginx/conf.d/keel-garage-endpoint.conf: the local endpoint of an
  application on 127.0.0.1:3909, the Garage of the node first and the
  Garage of each peer as a backup, with the Host header unchanged so
  the signature of a request stays valid, and Coraza off.

Node keys. Garage reads its identity from <metadata_dir>/node_key: 64
bytes, the libsodium form of an Ed25519 secret key (the 32-byte seed,
then the 32-byte public key), and node_key.pub (the public key). keel
derives the seed of each node from the shared RPC secret and the mesh
address of the node:

    seed = HMAC-SHA256(key = the 32 bytes of the RPC secret,
                       msg = "keel garage node key v1" NUL address)

with the address in its compressed form. Thus each node computes the
node id of each peer, and `bootstrap_peers` names them with no exchange.
The public key comes from openssl, a dependency of keel: the seed goes
on its standard input, never in an argument.
"""

import hashlib
import hmac
import ipaddress
import subprocess

OVERLAY = "garage"
USER = "garage"
UNIT = "garage.service"
CONFIG = "etc/garage.toml"
ENDPOINT = "etc/nginx/conf.d/keel-garage-endpoint.conf"
NGINX_DIR = "etc/nginx/conf.d"
HOME = "var/lib/garage"
META = f"{HOME}/meta"
DATA = f"{HOME}/data"
NODE_KEY = f"{META}/node_key"
NODE_PUB = f"{META}/node_key.pub"
SECRET_COPY = f"{HOME}/rpc_secret"
RPC_PORT = 3901
S3_PORT = 3900
ADMIN_ADDRESS = "[::1]:3903"
ENDPOINT_LISTEN = "127.0.0.1:3909"
REGION = "garage"
KEY_CONTEXT = b"keel garage node key v1\0"
SEED_BYTES = 32
# the DER of an Ed25519 private key (PKCS#8) before the 32 seed bytes,
# and of a public key (SubjectPublicKeyInfo) before the 32 key bytes
PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
OPENSSL_TIMEOUT = 30
UPSTREAM = "keel_garage"
HEADER = ("# Written by keel spec apply --system from the object_store"
          " section of the\n# spec (decision 0103). keel writes it again at"
          " each apply: change the spec.\n")


class GarageKeyError(Exception):
    """openssl could not give the public key of a node"""


def compressed(address: str) -> str:
    return ipaddress.IPv6Address(address).compressed


def node_seed(secret: bytes, address: str) -> bytes:
    """The Ed25519 seed of the node at `address` (version 1)"""
    return hmac.new(secret, KEY_CONTEXT + compressed(address).encode(),
                    hashlib.sha256).digest()


def public_key(seed: bytes) -> bytes:
    """The Ed25519 public key of `seed`; raises GarageKeyError"""
    try:
        done = subprocess.run(
            ["openssl", "pkey", "-inform", "DER", "-pubout", "-outform",
             "DER"], input=PKCS8_PREFIX + seed, capture_output=True,
            check=False, timeout=OPENSSL_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise GarageKeyError(f"openssl could not be run: {e}") from None
    if done.returncode != 0 or not done.stdout.startswith(SPKI_PREFIX):
        raise GarageKeyError(
            "openssl gave no Ed25519 public key: "
            f"{done.stderr.decode(errors='replace')[-200:]}")
    return done.stdout[len(SPKI_PREFIX):]


def node_key(seed: bytes) -> bytes:
    """The content of node_key: the seed, then the public key"""
    return seed + public_key(seed)


def bootstrap_peer(node_id: str, address: str) -> str:
    return f"{node_id}@[{compressed(address)}]:{RPC_PORT}"


def render_config(own: str, peers: tuple[tuple[str, str], ...]) -> str:
    """/etc/garage.toml; `peers` are (address, node id in hex)"""
    at = f"[{compressed(own)}]"
    bootstrap = "".join(f'  "{bootstrap_peer(node_id, address)}",\n'
                        for address, node_id in peers)
    return (
        HEADER
        + f'metadata_dir = "/{META}"\n'
        f'data_dir = "/{DATA}"\n'
        'db_engine = "sqlite"\n'
        "metadata_fsync = true\n"
        "data_fsync = true\n"
        "\n"
        "replication_factor = 3\n"
        'consistency_mode = "consistent"\n'
        "\n"
        f'rpc_bind_addr = "{at}:{RPC_PORT}"\n'
        f'rpc_public_addr = "{at}:{RPC_PORT}"\n'
        f'rpc_secret_file = "/{SECRET_COPY}"\n'
        "bootstrap_peers = [\n"
        f"{bootstrap}"
        "]\n"
        "\n"
        "[s3_api]\n"
        f's3_region = "{REGION}"\n'
        f'api_bind_addr = "{at}:{S3_PORT}"\n'
        "\n"
        "[admin]\n"
        f'api_bind_addr = "{ADMIN_ADDRESS}"\n'
    )


def render_endpoint(own: str, peers: tuple[str, ...]) -> str:
    """The Nginx server of the local endpoint"""
    backups = "".join(f"    server [{compressed(address)}]:{S3_PORT}"
                      " backup;\n" for address in peers)
    return (
        HEADER
        + f"upstream {UPSTREAM} {{\n"
        f"    server [{compressed(own)}]:{S3_PORT} max_fails=1"
        " fail_timeout=5s;\n"
        f"{backups}"
        "    keepalive 16;\n"
        "}\n"
        "\n"
        "server {\n"
        f"    listen {ENDPOINT_LISTEN};\n"
        "    coraza off;\n"
        "    client_max_body_size 0;\n"
        "\n"
        "    location / {\n"
        f"        proxy_pass http://{UPSTREAM};\n"
        "        proxy_set_header Host $http_host;\n"
        "        proxy_http_version 1.1;\n"
        '        proxy_set_header Connection "";\n'
        "        proxy_next_upstream error timeout http_502 http_503"
        " http_504;\n"
        "        proxy_next_upstream_tries 3;\n"
        "    }\n"
        "}\n"
    )
