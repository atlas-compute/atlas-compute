"""Node-owned outbound connection and loopback dispatch into its existing app."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import logging
import random
import time
from urllib.parse import urlsplit

import aiohttp
from aiohttp import web, WSMsgType
from yarl import URL

from .protocol import (HEARTBEAT, MAX_BODY, MAX_INFLIGHT, MAX_REPLY, MAX_REQUEST_FRAME,
                       auth_payload, decode_body, encode_body, headers, is_hex, load_frame, request_target, timeout_seconds)

log = logging.getLogger(__name__)


class RelayClient:
    def __init__(self, keypair, url: str, local_url: str, audience: str | None = None):
        parsed = urlsplit(url)
        if parsed.scheme not in ("ws", "wss") or not parsed.hostname or parsed.path != "/v1/connect" or parsed.query or parsed.fragment or parsed.username:
            raise ValueError("relay URL must be ws(s)://<relay>/v1/connect")
        if parsed.scheme == "ws" and parsed.hostname not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError("public relay connections require wss")
        self.keypair, self.url, self.local_url = keypair, url, local_url.rstrip("/")
        self.audience = audience if audience is not None else ("https" if parsed.scheme == "wss" else "http") + "://" + parsed.netloc
        self.ready = asyncio.Event()
        self.ws = None

    async def dispatch(self, session, ws, frame):
        try:
            async with session.request(frame["method"], URL(self.local_url + frame["path"], encoded=True),
                                       headers=frame["headers"], data=frame["body"], allow_redirects=False,
                                       timeout=aiohttp.ClientTimeout(total=frame["timeout"])) as response:
                body = bytearray()
                async for chunk in response.content.iter_chunked(65536):
                    body.extend(chunk)
                    if len(body) > MAX_REPLY:
                        raise ValueError("reply too large")
                selected = {k: v for k, v in response.headers.items() if k.lower() in ("x-atlas-signature", "content-type")}
                await ws.send_json({"type": "reply", "id": frame["id"], "status": response.status,
                                    "headers": headers(selected, reply=True), "body": encode_body(body)})
        except asyncio.TimeoutError:
            # The relay expires this request independently; other calls continue.
            return
        except (aiohttp.ClientError, ValueError, ConnectionError):
            # Never invent a signed node answer. Closing fails outstanding callers.
            await ws.close(code=1011, message=b"dispatch failed")

    async def connect_once(self, session):
        tasks = set()
        ids = set()
        try:
            async with session.ws_connect(self.url, heartbeat=HEARTBEAT, compress=0,
                                          max_msg_size=MAX_REQUEST_FRAME) as ws:
                self.ws = ws
                challenge = await asyncio.wait_for(ws.receive_json(loads=load_frame), 10)
                if (not isinstance(challenge, dict) or set(challenge) != {"type", "challenge", "audience"}
                        or challenge["type"] != "challenge" or challenge["audience"] != self.audience
                        or not is_hex(challenge["challenge"], 64)):
                    raise ValueError("unexpected relay challenge")
                timestamp = int(time.time())
                signature = self.keypair.sign(auth_payload(challenge["challenge"], timestamp, self.audience)).hex()
                await ws.send_json({"type": "auth", "hotkey": self.keypair.ss58_address, "timestamp": timestamp, "signature": signature})
                if await asyncio.wait_for(ws.receive_json(loads=load_frame), 10) != {"type": "ready"}:
                    raise ValueError("relay did not accept authentication")
                self.ready.set()
                async for message in ws:
                    if message.type != WSMsgType.TEXT:
                        break
                    frame = load_frame(message.data)
                    if frame == {"type": "ping"}:
                        await ws.send_json({"type": "pong"})
                        continue
                    if not isinstance(frame, dict) or set(frame) != {"type", "id", "method", "path", "headers", "body", "timeout"} or frame["type"] != "request":
                        raise ValueError("bad request frame")
                    ident = frame["id"]
                    if not is_hex(ident, 32) or ident in ids or len(tasks) >= MAX_INFLIGHT:
                        raise ValueError("request limit or bad id")
                    request_target(frame["method"], frame["path"])
                    frame["headers"] = headers(frame["headers"])
                    frame["body"] = decode_body(frame["body"], MAX_BODY)
                    frame["timeout"] = timeout_seconds(frame["timeout"])
                    ids.add(ident)
                    task = asyncio.create_task(self.dispatch(session, ws, frame))
                    tasks.add(task)

                    def finished(done, request_id=ident):
                        tasks.discard(done)
                        ids.discard(request_id)
                        if not done.cancelled() and done.exception():
                            # No exception text: it may contain request data.
                            log.warning("relay dispatch failed")

                    task.add_done_callback(finished)
        finally:
            self.ready.clear()
            self.ws = None
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def run(self):
        delay = 1.0
        async with aiohttp.ClientSession(auto_decompress=False, trust_env=False, connector=aiohttp.TCPConnector(limit=0),
                                         timeout=aiohttp.ClientTimeout(total=30, sock_connect=10),
                                         skip_auto_headers={"Content-Type", "User-Agent"}) as session:
            while True:
                started = time.monotonic()
                try:
                    await self.connect_once(session)
                except Exception as error:  # noqa: BLE001 - whatever ends a connection, the node must reconnect
                    log.warning("relay connection ended (%s); reconnecting", type(error).__name__)
                else:
                    log.warning("relay connection closed; reconnecting")
                if time.monotonic() - started >= 60:
                    delay = 1.0
                await asyncio.sleep(random.uniform(delay / 2, delay))
                delay = min(delay * 2, 60.0)


@asynccontextmanager
async def serve_node(app: web.Application, keypair, url: str, audience=None):
    """Run one application/nonce store, with a private ephemeral loopback site.

    Callers may add an explicitly requested direct TCPSite to the yielded runner.
    No caller-controlled host or forwarded address is used for local dispatch.
    """
    RelayClient(keypair, url, "http://127.0.0.1", audience)  # validate before startup
    runner = web.AppRunner(app, access_log=None, auto_decompress=False)
    task = None
    try:
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", 0).start()
        port = runner.addresses[0][1]
        client = RelayClient(keypair, url, f"http://127.0.0.1:{port}", audience)
        task = asyncio.create_task(client.run())
        yield runner
    finally:
        if task:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        await runner.cleanup()
