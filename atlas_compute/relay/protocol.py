"""Version 1 relay frames; see docs/relay.md."""
from __future__ import annotations

import base64
import json
import math
import re

MAX_BODY = 1 << 20
MAX_REPLY = 4 << 20
MAX_FRAME = 4 * ((MAX_REPLY + 2) // 3) + 16384
MAX_REQUEST_FRAME = 4 * ((MAX_BODY + 2) // 3) + 16384
MAX_HANDSHAKE = 4096
MAX_INFLIGHT = 320  # a capacity test sends one request per unit at once (up to 256), plus control traffic
MAX_TIMEOUT = 300.0
TIMEOUT_HEADER = "X-Atlas-Timeout"
HEARTBEAT = 20.0


def auth_payload(challenge: str, timestamp: int, audience: str) -> bytes:
    # Length delimiters prevent ambiguity even in an arbitrary audience string.
    return f"atlas-relay/1\n{challenge}\n{timestamp}\n{len(audience.encode())}:".encode() + audience.encode()


def encode_body(body: bytes) -> str:
    return base64.b64encode(body).decode("ascii")


def decode_body(value, limit: int) -> bytes:
    if not isinstance(value, str) or len(value) > 4 * ((limit + 2) // 3):
        raise ValueError("body too large or malformed")
    body = base64.b64decode(value, validate=True)
    if len(body) > limit:
        raise ValueError("body too large")
    return body


def headers(value, *, reply=False) -> dict[str, str]:
    if not isinstance(value, dict) or len(value) > 32:
        raise ValueError("bad headers")
    result = {}
    for key, val in value.items():
        if (not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,128}", key)
                or not isinstance(val, str) or len(val) > 4096 or any(ord(c) < 32 or ord(c) > 126 for c in val)):
            raise ValueError("bad header")
        allowed = key.lower() in ("content-type", "x-atlas-signature") if reply else (
            key.lower() == "content-type" or key.lower().startswith("x-bittensor-"))
        if not allowed or key.lower() in {k.lower() for k in result}:
            raise ValueError("unexpected or duplicate header")
        result[key] = val
    if sum(len(k) + len(v) for k, v in result.items()) > 8192:
        raise ValueError("headers too large")
    return result


def request_target(method, path) -> None:
    if not isinstance(method, str) or not re.fullmatch(r"[A-Z]{1,32}", method):
        raise ValueError("bad method")
    if (not isinstance(path, str) or not path.startswith("/") or path.startswith("//")
            or len(path) > 8192 or "#" in path or any(ord(c) <= 32 or ord(c) > 126 for c in path)):
        raise ValueError("bad request target")


def timeout_seconds(value) -> float:
    if isinstance(value, bool):
        raise ValueError("bad timeout")
    try:
        seconds = float(value)
    except (TypeError, OverflowError) as error:
        raise ValueError("bad timeout") from error
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError("bad timeout")
    return min(seconds, MAX_TIMEOUT)


def load_frame(text: str):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def invalid_constant(value):
        raise ValueError("non-finite JSON number")

    return json.loads(text, object_pairs_hook=unique, parse_constant=invalid_constant)


def is_hex(value, length):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{%d}" % length, value) is not None
