import asyncio
import json
import time

import aiohttp
import bittensor as bt
import pytest
from aiohttp import web, WSMsgType
from aiohttp.test_utils import TestServer
from yarl import URL

from atlas_compute.gateway import Gateway, RelayDiscovery
from atlas_compute.node.runtime import StateOnlyRuntime
from atlas_compute.node.server import Node, NodeConfig
from atlas_compute.protocol import NONCE_HEADER, RESPONSE_HEADER, verify_response
from atlas_compute.relay.client import RelayClient, serve_node
from atlas_compute.relay.protocol import (MAX_BODY, MAX_FRAME, MAX_INFLIGHT, MAX_REPLY, TIMEOUT_HEADER,
                                         auth_payload, encode_body)
from atlas_compute.relay.server import Relay
from atlas_compute.validator.chain import Neuron
from atlas_compute.validator.client import NodeClient
from atlas_compute.validator.validator import Settings, Validator
from conftest import GATEWAY, MINER, STRANGER, VALIDATOR
from test_validator import FakeChain

AUDIENCE = "https://relay.example"


async def eventually(predicate):
    for _ in range(300):
        if predicate():
            return
        await asyncio.sleep(.01)
    raise AssertionError("condition did not become true")


@pytest.fixture
async def relay(tmp_path):
    miners = tmp_path / "approved.json"
    miners.write_text(json.dumps([MINER.ss58_address]))
    relay = Relay(AUDIENCE, miners, reload_interval=.02, handshake_timeout=.2)
    public = TestServer(relay.node_app())
    private = TestServer(relay.caller_app())
    await public.start_server()
    await private.start_server()
    relay.public = str(public.make_url(""))
    relay.url = str(private.make_url(""))
    relay.ws_url = relay.public.replace("http:", "ws:") + "/v1/connect"
    relay.base = relay.url + "/v1/nodes/" + MINER.ss58_address
    yield relay
    await public.close()
    await private.close()


@pytest.fixture
async def connected(relay, node, session):
    client = RelayClient(MINER, relay.ws_url, node.url, AUDIENCE)
    task = asyncio.create_task(client.connect_once(session))
    await asyncio.wait_for(client.ready.wait(), 2)
    yield client
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


async def authenticate(session, relay, key=MINER, *, timestamp=None, sign_audience=AUDIENCE, signature=None):
    ws = await session.ws_connect(relay.ws_url, max_msg_size=MAX_FRAME)
    challenge = await ws.receive_json()
    timestamp = int(time.time()) if timestamp is None else timestamp
    auth = {"type": "auth", "hotkey": key.ss58_address, "timestamp": timestamp,
            "signature": signature or key.sign(auth_payload(challenge["challenge"], timestamp, sign_audience)).hex()}
    await ws.send_json(auth)
    return ws, auth


async def next_request(ws):
    while True:
        frame = await ws.receive_json()
        if frame == {"type": "ping"}:
            await ws.send_json({"type": "pong"})
        else:
            assert frame["type"] == "request"
            return frame


async def test_end_to_end_and_concurrency(relay, connected, session):
    client = NodeClient(session, VALIDATOR, relay.base, MINER.ss58_address)
    replies = await asyncio.gather(*(client.call("GET", "/v1/inventory") for _ in range(16)))
    assert all(r.status == 200 and r.data["units_total"] == 4 for r in replies)
    assert not relay.connections[MINER.ss58_address].pending
    response = await session.get(relay.url + "/v1/nodes")
    listing = await response.json()
    assert listing[0]["hotkey"] == MINER.ss58_address
    assert listing[0]["last_seen"] >= listing[0]["connected_since"]


async def test_exact_path_query_body_and_shared_nonce_store(relay, connected, node, session):
    path = "/v1/inventory?escaped=%2F%2b&space=a%20b&repeated=1&repeated=2"
    body = b' { "keep": "spacing" } '
    signed = bt.http_auth.sign(VALIDATOR, method="GET", path=path, body=body, receiver_ss58=MINER.ss58_address)
    signed["Content-Type"] = "application/json; charset=utf-8"
    async with session.get(URL(relay.base + path, encoded=True), data=body, headers=signed) as response:
        raw = await response.read()
        assert response.status == 200
        assert verify_response(MINER.ss58_address, signed[NONCE_HEADER], raw, response.headers[RESPONSE_HEADER])
    # The same nonce is rejected over both transports, even after reconnect.
    for base in (relay.base, node.url):
        async with session.get(URL(base + path, encoded=True), data=body, headers=signed) as response:
            assert response.status == 401
    await connected.ws.close()
    replacement = RelayClient(MINER, relay.ws_url, node.url, AUDIENCE)
    task = asyncio.create_task(replacement.connect_once(session))
    try:
        await asyncio.wait_for(replacement.ready.wait(), 2)
        async with session.get(URL(relay.base + path, encoded=True), data=body, headers=signed) as response:
            assert response.status == 401
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


async def test_tampered_request_and_wrong_receiver_rejected(relay, connected, session):
    for receiver, body in ((STRANGER.ss58_address, b""), (MINER.ss58_address, b"altered")):
        signed = bt.http_auth.sign(VALIDATOR, method="GET", path="/v1/inventory", body=b"", receiver_ss58=receiver)
        async with session.get(relay.base + "/v1/inventory", data=body, headers=signed) as response:
            assert response.status == 401


async def test_not_connected_and_listener_separation(relay, session):
    async with session.get(relay.base + "/v1/inventory") as response:
        assert response.status == 502
    for path in ("/v1/nodes", "/v1/nodes/" + MINER.ss58_address + "/v1/inventory"):
        async with session.get(relay.public + path) as response:
            assert response.status == 404
    async with session.get(relay.url + "/v1/connect") as response:
        assert response.status == 404


async def test_timeout_and_late_reply(relay, session):
    ws, _ = await authenticate(session, relay)
    assert await ws.receive_json() == {"type": "ready"}
    request = asyncio.create_task(session.get(relay.base + "/v1/inventory", headers={TIMEOUT_HEADER: ".05"}))
    frame = await next_request(ws)
    assert frame["timeout"] == .05
    response = await request
    assert response.status == 504
    await response.read()
    await ws.send_json({"type": "reply", "id": frame["id"], "status": 200, "headers": {}, "body": ""})
    await asyncio.sleep(.02)
    assert not relay.connections[MINER.ss58_address].pending
    await ws.close()


@pytest.mark.parametrize("value", ["nan", "inf", "-1", "0", "invalid"])
async def test_invalid_timeout(relay, connected, session, value):
    async with session.get(relay.base + "/v1/inventory", headers={TIMEOUT_HEADER: value}) as response:
        assert response.status == 400


async def test_timeout_is_capped(relay, session):
    ws, _ = await authenticate(session, relay)
    await ws.receive_json()
    request = asyncio.create_task(session.get(relay.base + "/v1/inventory", headers={TIMEOUT_HEADER: "9999"}))
    frame = await next_request(ws)
    assert frame["timeout"] == 300
    await ws.close()
    response = await request
    assert response.status == 502
    await response.read()


async def test_request_body_limit(relay, connected, session):
    async with session.post(relay.base + "/v1/instances", data=b"x" * (MAX_BODY + 1)) as response:
        assert response.status == 413
    # Exactly 1 MiB is transported (the unsigned node request then fails auth).
    async with session.post(relay.base + "/v1/instances", data=b"x" * MAX_BODY) as response:
        assert response.status in (401, 413)  # node's existing aiohttp boundary is exclusive


async def test_reply_limit_and_status_preservation(relay, session):
    ws, _ = await authenticate(session, relay)
    await ws.receive_json()
    for size, expected in ((MAX_REPLY, 409), (MAX_REPLY + 1, 502)):
        request = asyncio.create_task(session.post(relay.base + "/v1/instances"))
        frame = await next_request(ws)
        body = b"z" * size
        await ws.send_json({"type": "reply", "id": frame["id"], "status": 409,
                            "headers": {RESPONSE_HEADER: "unaltered"}, "body": encode_body(body)})
        response = await request
        assert response.status == expected
        if size == MAX_REPLY:
            assert await response.read() == body
            assert response.headers[RESPONSE_HEADER] == "unaltered"
        else:
            await response.read()
    await ws.close()


async def test_node_rejects_oversize_local_reply(relay, session):
    app = web.Application()
    app.router.add_get("/large", lambda request: web.Response(body=b"z" * (MAX_REPLY + 1)))
    async with TestServer(app) as local:
        client = RelayClient(MINER, relay.ws_url, str(local.make_url("")), AUDIENCE)
        task = asyncio.create_task(client.connect_once(session))
        try:
            await asyncio.wait_for(client.ready.wait(), 2)
            async with session.get(relay.base + "/large") as response:
                assert response.status == 502
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


@pytest.mark.parametrize("kind", ["bad", "stale", "future", "audience", "unapproved"])
async def test_handshake_rejected(relay, session, kind):
    kwargs = {"signature": "00" * 64} if kind == "bad" else (
        {"timestamp": int(time.time()) - 60} if kind == "stale" else
        {"timestamp": int(time.time()) + 60} if kind == "future" else
        {"sign_audience": "https://another.example"} if kind == "audience" else {"key": STRANGER})
    ws, _ = await authenticate(session, relay, **kwargs)
    message = await ws.receive()
    assert message.type == WSMsgType.CLOSE and message.data == 1008
    assert not relay.connections
    await ws.close()


async def test_handshake_replay_rejected(relay, session):
    ws, auth = await authenticate(session, relay)
    assert await ws.receive_json() == {"type": "ready"}
    await ws.close()
    ws = await session.ws_connect(relay.ws_url)
    await ws.receive_json()
    await ws.send_json(auth)
    assert (await ws.receive()).type == WSMsgType.CLOSE
    await ws.close()


@pytest.mark.parametrize("frame", [[], {}, {"type": "auth"}, "not-json", {"type": "auth", "hotkey": [], "timestamp": 0, "signature": 3}])
async def test_malformed_handshake(relay, session, frame):
    ws = await session.ws_connect(relay.ws_url)
    await ws.receive_json()
    await ws.send_str(frame if isinstance(frame, str) else json.dumps(frame))
    assert (await ws.receive()).type == WSMsgType.CLOSE
    await ws.close()
    assert not relay.connections


async def test_pending_handshakes_bounded_and_expire(relay, session):
    relay.max_handshakes = 1
    ws = await session.ws_connect(relay.ws_url)
    await ws.receive_json()
    with pytest.raises(aiohttp.WSServerHandshakeError) as error:
        await session.ws_connect(relay.ws_url)
    assert error.value.status == 503
    assert (await ws.receive()).type == WSMsgType.CLOSE
    await eventually(lambda: relay.handshakes == 0)
    await ws.close()


async def test_replacement_fails_old_requests_and_keeps_new_connection(relay, session):
    old, _ = await authenticate(session, relay)
    await old.receive_json()
    request = asyncio.create_task(session.get(relay.base + "/v1/inventory"))
    await next_request(old)
    new, _ = await authenticate(session, relay)
    # Drain the old socket so its close handshake completes promptly.
    assert (await old.receive()).type == WSMsgType.CLOSE
    await old.close()
    assert await new.receive_json() == {"type": "ready"}
    response = await request
    assert response.status == 502
    await response.read()
    assert len(relay.connections) == 1
    assert not relay.connections[MINER.ss58_address].ws.closed
    await new.close()


async def test_node_reconnects(relay, node):
    client = RelayClient(MINER, relay.ws_url, node.url, AUDIENCE)
    task = asyncio.create_task(client.run())
    try:
        await asyncio.wait_for(client.ready.wait(), 2)
        old = relay.connections[MINER.ss58_address]
        await old.ws.close()
        await eventually(lambda: relay.connections.get(MINER.ss58_address) not in (None, old))
        async with aiohttp.ClientSession() as session:
            reply = await NodeClient(session, VALIDATOR, relay.base, MINER.ss58_address).call("GET", "/v1/inventory")
            assert reply.status == 200
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


async def test_approval_reload_drops_connected_node(relay, connected, session):
    relay.miners.path.write_text("broken")
    await asyncio.sleep(.04)
    assert MINER.ss58_address in relay.connections
    relay.miners.path.write_text("[]")
    await eventually(lambda: MINER.ss58_address not in relay.connections)
    async with session.get(relay.base + "/v1/inventory") as response:
        assert response.status == 502
    ws, _ = await authenticate(session, relay)
    assert (await ws.receive()).type == WSMsgType.CLOSE
    await ws.close()


async def test_inflight_limit(relay, session):
    # More requests at once than aiohttp's default connection limit allows.
    session = aiohttp.ClientSession(connector=aiohttp.TCPConnector(limit=0))
    ws, _ = await authenticate(session, relay)
    await ws.receive_json()
    requests = [asyncio.create_task(session.get(relay.base + "/v1/inventory")) for _ in range(MAX_INFLIGHT)]
    try:
        for _ in requests:
            await next_request(ws)
        async with session.get(relay.base + "/v1/inventory") as response:
            assert response.status == 503
    finally:
        await ws.close()
        for response in await asyncio.gather(*requests):
            assert response.status == 502
            await response.read()
        await session.close()


async def test_private_loopback_dispatch_application(relay, tmp_path, session):
    node = Node(NodeConfig(hotkey=MINER, validators={VALIDATOR.ss58_address}, gateways=set(), units=2,
                           runtime=StateOnlyRuntime(), state_dir=tmp_path / "private-node", replay_guard=0))
    app = node.app()
    async with serve_node(app, MINER, relay.ws_url, AUDIENCE):
        await eventually(lambda: MINER.ss58_address in relay.connections)
        result = await NodeClient(session, VALIDATOR, relay.base, MINER.ss58_address).call("GET", "/v1/inventory")
        assert result.status == 200 and result.data["units_total"] == 2


async def test_gateway_relay_discovery_and_approval(relay, connected, tmp_path):
    discovery = RelayDiscovery(relay.url)
    nodes = await discovery.nodes()
    assert [(n.hotkey, n.url) for n in nodes] == [(MINER.ss58_address, relay.base)]
    gateway = Gateway(GATEWAY, discovery, tmp_path / "gateway", miners_file=relay.miners.path)
    listing = await gateway.nodes()
    assert listing[0]["approved"] is True
    relay.miners.path.write_text("[]")
    # Gateway reloads immediately, independent of relay's periodic reload.
    listing = await gateway.nodes()
    assert not listing or listing[0]["approved"] is False


async def test_validator_relay_targets_require_registration_and_approval(relay, connected, tmp_path, session):
    neurons = [Neuron(1, MINER.ss58_address, None, False), Neuron(2, STRANGER.ss58_address, "127.0.0.1:1", False)]
    validator = Validator(FakeChain(neurons), VALIDATOR, Settings(state_dir=tmp_path / "validator",
                          relay_url=relay.url, miners_file=relay.miners.path, samples_per_round=0))
    assert validator.targets(neurons) == neurons[:1]
    assert validator.targets([]) == []  # connected but absent from chain is not a target
    assert (await validator._client(session, neurons[0]).call("GET", "/v1/inventory")).status == 200
    await connected.ws.close()
    await eventually(lambda: MINER.ss58_address not in relay.connections)
    assert validator.targets(neurons) == neurons[:1]  # unreachable must still be measured
    await validator.probe_round(neurons)
    assert validator.probes and not any(validator.probes[-1]["checks"].values())


@pytest.mark.parametrize("url", ["http://relay.example/v1/connect", "ws://relay.example/v1/connect", "wss://relay.example/other"])
def test_node_relay_url_validation(url):
    with pytest.raises(ValueError):
        RelayClient(MINER, url, "http://127.0.0.1:1")


async def test_local_timeout_does_not_close_other_calls(relay, session):
    async def slow(request):
        await asyncio.sleep(.2)
        return web.Response(body=b"late")

    async def fast(request):
        return web.Response(body=b"ok")

    app = web.Application()
    app.router.add_get("/slow", slow)
    app.router.add_get("/fast", fast)
    async with TestServer(app) as local:
        client = RelayClient(MINER, relay.ws_url, str(local.make_url("")), AUDIENCE)
        task = asyncio.create_task(client.connect_once(session))
        try:
            await asyncio.wait_for(client.ready.wait(), 2)
            async with session.get(relay.base + "/slow", headers={TIMEOUT_HEADER: ".02"}) as response:
                assert response.status == 504
            await asyncio.sleep(.03)
            async with session.get(relay.base + "/fast") as response:
                assert response.status == 200 and await response.read() == b"ok"
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
