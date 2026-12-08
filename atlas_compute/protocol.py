"""Wire rules shared by the node and the validator.

Requests use the standard Bittensor signed-request format (btauth/1): the
caller signs with its hotkey and names the node's hotkey as receiver.

Responses are signed too, so a caller knows an answer came from the miner it
asked and not from something in between. The node signs
    atlas-resp/1 \\n <request nonce> \\n <sha256 of the response body>
with its hotkey and returns the signature in X-Atlas-Signature.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass

from bittensor_core import Keypair

AGENT_VERSION = "0.1.0"
RESPONSE_HEADER = "X-Atlas-Signature"
NONCE_HEADER = "X-Bittensor-Nonce"

INSTANCE_ID = re.compile(r"^[a-z0-9]{8,32}$")
PROFILES = ("closed", "open")
MAX_ALLOW_RULES = 64
SSH_KEY = re.compile(r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)) [A-Za-z0-9+/=]{40,1024}( [\w@.+-]{1,64})?$")


def response_payload(request_nonce: str, body: bytes) -> bytes:
    return f"atlas-resp/1\n{request_nonce}\n{hashlib.sha256(body).hexdigest()}".encode()


def sign_response(keypair: Keypair, request_nonce: str, body: bytes) -> str:
    return "0x" + keypair.sign(response_payload(request_nonce, body)).hex()


def verify_response(hotkey_ss58: str, request_nonce: str, body: bytes, signature: str | None) -> bool:
    if not signature or not signature.startswith("0x"):
        return False
    try:
        return bool(Keypair(ss58_address=hotkey_ss58).verify(response_payload(request_nonce, body), bytes.fromhex(signature[2:])))
    except Exception:
        return False


@dataclass(frozen=True)
class AllowRule:
    """One destination a closed instance may reach: an IPv4 network and an
    optional TCP port. Without a port every protocol to that network passes."""

    network: str  # canonical CIDR, e.g. "203.0.113.7/32"
    port: int = 0

    def __str__(self) -> str:
        host = self.network.removesuffix("/32")
        return f"{host}:{self.port}" if self.port else host


def parse_allow(text: str) -> AllowRule:
    """Accepts "203.0.113.7", "203.0.113.0/24", "203.0.113.7:443" and
    "203.0.113.0/24:443". Host names are refused: a closed instance has no DNS."""
    if not isinstance(text, str) or len(text) > 64:
        raise ValueError("bad allow rule")
    host, port = text, 0
    if text.count(":") == 1:
        host, raw_port = text.split(":")
        if not raw_port.isdigit() or not 1 <= int(raw_port) <= 65535:
            raise ValueError(f"bad port in allow rule {text!r}")
        port = int(raw_port)
    try:
        network = ipaddress.IPv4Network(host, strict=False)
    except ValueError as error:
        raise ValueError(f"bad address in allow rule {text!r}") from error
    if network.prefixlen < 8:
        raise ValueError(f"allow rule {text!r} is wider than /8")
    return AllowRule(str(network), port)
