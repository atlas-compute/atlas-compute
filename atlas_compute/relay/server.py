"""Separate public WebSocket and private caller applications."""
from __future__ import annotations

import asyncio
import contextlib
import secrets
import time
from dataclasses import dataclass, field

from aiohttp import web, WSMsgType
from bittensor_core import Keypair, ss58_decode

from ..admission import ApprovedMiners
from .protocol import (HEARTBEAT, MAX_BODY, MAX_FRAME, MAX_HANDSHAKE, MAX_INFLIGHT,
                       MAX_REPLY, MAX_TIMEOUT, TIMEOUT_HEADER, auth_payload,
                       decode_body, encode_body, headers, is_hex, load_frame, request_target, timeout_seconds)


@dataclass(eq=False)
class Connection:
    ws: web.WebSocketResponse
    connected_since: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    pending: dict = field(default_factory=dict)
    ready: bool = True

    def fail(self):
        for future in self.pending.values():
            if not future.done():
                future.set_exception(ConnectionError("node disconnected"))


class Relay:
    def __init__(self, audience: str, miners_file=None, *, max_handshakes=64,
                 handshake_timeout=10.0, reload_interval=5.0):
        if not audience or len(audience.encode()) > 1024:
            raise ValueError("audience must be 1..1024 bytes")
        self.audience = audience
        self.miners = ApprovedMiners(miners_file)
        self.connections: dict[str, Connection] = {}
        self.max_handshakes, self.handshake_timeout = max_handshakes, handshake_timeout
        self.reload_interval = reload_interval
        self.handshakes = 0
        self.sockets = set()

    async def connect(self, request):
        if self.handshakes >= self.max_handshakes:
            raise web.HTTPServiceUnavailable(text="too many handshakes")
        self.handshakes += 1
        ws = web.WebSocketResponse(max_msg_size=MAX_FRAME, heartbeat=HEARTBEAT, compress=False)
        connection = None
        hotkey = None
        try:
            await ws.prepare(request)
            self.sockets.add(ws)
            challenge = secrets.token_hex(32)
            try:
                await ws.send_json({"type": "challenge", "challenge": challenge, "audience": self.audience})
                message = await asyncio.wait_for(ws.receive(), self.handshake_timeout)
                if message.type != WSMsgType.TEXT or len(message.data.encode()) > MAX_HANDSHAKE:
                    raise ValueError("expected authentication")
                data = load_frame(message.data)
                if not isinstance(data, dict) or set(data) != {"type", "hotkey", "timestamp", "signature"} or data["type"] != "auth":
                    raise ValueError("bad authentication")
                hotkey, timestamp, signature = data["hotkey"], data["timestamp"], data["signature"]
                if not isinstance(hotkey, str) or len(ss58_decode(hotkey)) != 32:
                    raise ValueError("bad hotkey")
                if type(timestamp) is not int or not 0 <= timestamp <= 2**63 - 1 or abs(time.time() - timestamp) > 30:
                    raise ValueError("stale authentication")
                if not is_hex(signature, 128):
                    raise ValueError("bad signature")
                if not Keypair(ss58_address=hotkey).verify(auth_payload(challenge, timestamp, self.audience), bytes.fromhex(signature)):
                    raise ValueError("bad signature")
                self.miners.reload()
                if not self.miners.allows(hotkey):
                    raise ValueError("not approved")
            except (ValueError, TypeError, KeyError, asyncio.TimeoutError, RecursionError):
                await ws.close(code=1008, message=b"authentication rejected")
                return ws
            finally:
                self.handshakes -= 1
            connection = Connection(ws, ready=False)
            old = self.connections.get(hotkey)
            self.connections[hotkey] = connection
            if old:
                old.fail()
                await old.ws.close(code=1000, message=b"replaced")
            await ws.send_json({"type": "ready"})
            connection.ready = True
            async for message in ws:
                if message.type != WSMsgType.TEXT:
                    break
                try:
                    data = load_frame(message.data)
                    if not isinstance(data, dict):
                        raise ValueError("bad frame")
                    connection.last_seen = time.time()
                    if data == {"type": "pong"}:
                        continue
                    if data.get("type") != "reply" or set(data) != {"type", "id", "status", "headers", "body"}:
                        raise ValueError("bad reply")
                    if not is_hex(data["id"], 32):
                        raise ValueError("bad id")
                    if type(data["status"]) is not int or not 200 <= data["status"] <= 599:
                        raise ValueError("bad status")
                    result = (data["status"], headers(data["headers"], reply=True), decode_body(data["body"], MAX_REPLY))
                    future = connection.pending.get(data["id"])
                    if future is not None and not future.done():
                        future.set_result(result)
                except (ValueError, TypeError, KeyError, RecursionError):
                    await ws.close(code=1008, message=b"invalid reply")
                    break
        finally:
            if not ws.prepared:
                self.handshakes -= 1
            self.sockets.discard(ws)
            if connection:
                connection.fail()
                if self.connections.get(hotkey) is connection:
                    del self.connections[hotkey]
        return ws

    async def forward(self, request):
        hotkey = request.match_info["hotkey"]
        connection = self.connections.get(hotkey)
        if connection is None or not connection.ready or connection.ws.closed or not self.miners.allows(hotkey):
            raise web.HTTPBadGateway(text="node is not connected")
        if len(connection.pending) >= MAX_INFLIGHT:
            raise web.HTTPServiceUnavailable(text="node request limit reached")
        # Reserve before reading the body so slow uploads also consume a slot.
        ident = secrets.token_hex(16)
        future = asyncio.get_running_loop().create_future()
        connection.pending[ident] = future
        try:
            try:
                timeout = timeout_seconds(request.headers.get(TIMEOUT_HEADER, MAX_TIMEOUT))
                prefix = f"/v1/nodes/{hotkey}"
                if not request.raw_path.startswith(prefix + "/"):
                    raise ValueError("bad node prefix")
                path = request.raw_path[len(prefix):]
                request_target(request.method, path)
                forwarded = headers({k: v for k, v in request.headers.items()
                                     if k.lower().startswith("x-bittensor-") or k.lower() == "content-type"})
            except (ValueError, TypeError):
                raise web.HTTPBadRequest(text="invalid relay request") from None
            async def exchange():
                body = await request.read()
                if len(body) > MAX_BODY:
                    raise web.HTTPRequestEntityTooLarge(max_size=MAX_BODY, actual_size=len(body))
                await connection.ws.send_json({"type": "request", "id": ident, "method": request.method,
                                               "path": path, "headers": forwarded, "body": encode_body(body), "timeout": timeout})
                status, response_headers, body = await future
                return web.Response(status=status, headers=response_headers, body=body)
            return await asyncio.wait_for(exchange(), timeout)
        except asyncio.TimeoutError:
            raise web.HTTPGatewayTimeout(text="node request timed out") from None
        except (ConnectionError, RuntimeError):
            raise web.HTTPBadGateway(text="node disconnected") from None
        finally:
            connection.pending.pop(ident, None)
            if future.done() and not future.cancelled():
                future.exception()  # a disconnect may race a failed upload
            future.cancel()

    async def nodes(self, request):
        return web.json_response([{"hotkey": hotkey, "connected_since": c.connected_since, "last_seen": c.last_seen}
                                  for hotkey, c in self.connections.items() if c.ready and not c.ws.closed and self.miners.allows(hotkey)])

    async def maintain(self):
        last_ping = 0.0
        while True:
            await asyncio.sleep(self.reload_interval)
            self.miners.reload()
            now = time.time()
            for hotkey, connection in list(self.connections.items()):
                if not connection.ready:
                    continue
                # One broken socket must not stop expiry and pings for the others.
                with contextlib.suppress(Exception):
                    if not self.miners.allows(hotkey) or now - connection.last_seen > 3 * HEARTBEAT:
                        connection.fail()
                        await connection.ws.close(code=1008, message=b"connection expired")
                    elif now - last_ping >= HEARTBEAT:
                        await connection.ws.send_json({"type": "ping"})
            if now - last_ping >= HEARTBEAT:
                last_ping = now

    async def lifecycle(self, app):
        task = asyncio.create_task(self.maintain())
        yield
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    async def close(self, app):
        for connection in list(self.connections.values()):
            connection.fail()
        await asyncio.gather(*(ws.close(code=1001) for ws in list(self.sockets)), return_exceptions=True)

    def node_app(self):
        app = web.Application()
        app.router.add_get("/v1/connect", self.connect)
        app.cleanup_ctx.append(self.lifecycle)
        app.on_shutdown.append(self.close)
        return app

    def caller_app(self):
        app = web.Application(client_max_size=MAX_BODY + 1)
        app.router.add_get("/v1/nodes", self.nodes)
        app.router.add_route("*", "/v1/nodes/{hotkey}/{path:.*}", self.forward)
        return app
