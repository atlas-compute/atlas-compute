"""Protocol and handler tests that do not need a TCP listener."""
import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import bittensor as bt
import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from atlas_compute.node.runtime import StateOnlyRuntime
from atlas_compute.node.server import Node, NodeConfig
from atlas_compute.protocol import NONCE_HEADER, RESPONSE_HEADER, verify_response
from atlas_compute.relay.protocol import (MAX_BODY, MAX_REPLY, auth_payload, decode_body,
                                         encode_body, headers, load_frame, request_target, timeout_seconds)
from atlas_compute.relay.server import Connection, Relay
from conftest import MINER, VALIDATOR


@pytest.mark.parametrize("limit", [MAX_BODY, MAX_REPLY])
def test_body_limits_and_invalid_base64(limit):
    body = b"z" * limit
    assert decode_body(encode_body(body), limit) == body
    for value in (encode_body(body + b"z"), "not base64!", None, [], "é"):
        with pytest.raises(ValueError):
            decode_body(value, limit)


@pytest.mark.parametrize("raw", ['{"type":"auth","type":"reply"}', '{"n":NaN}', '{"n":Infinity}'])
def test_ambiguous_json_rejected(raw):
    with pytest.raises(ValueError):
        load_frame(raw)


@pytest.mark.parametrize("value", [True, float("nan"), float("inf"), 0, -1, 10**400, None])
def test_invalid_timeout_values(value):
    with pytest.raises(ValueError):
        timeout_seconds(value)


def test_relay_cannot_inject_headers_or_request_targets():
    for value in ({"Host": "elsewhere"}, {"X-Bittensor-Nonce": "a\r\nb"},
                  {"Content-Type": "x", "content-type": "y"}):
        with pytest.raises(ValueError):
            headers(value)
    for path in ("http://elsewhere/", "//elsewhere/", "/x\r\nInjected: yes", "/x#fragment"):
        with pytest.raises(ValueError):
            request_target("GET", path)


def test_authentication_domain_and_audience_binding():
    challenge = "00" * 32
    payload = auth_payload(challenge, 100, "https://relay.example")
    signature = MINER.sign(payload)
    assert MINER.verify(payload, signature)
    for changed in (auth_payload(challenge, 101, "https://relay.example"),
                    auth_payload(challenge, 100, "https://another.example"),
                    auth_payload("11" * 32, 100, "https://relay.example")):
        assert not MINER.verify(changed, signature)


async def test_forward_preserves_signed_bytes_and_node_rejects_replay(tmp_path):
    node = Node(NodeConfig(hotkey=MINER, validators={VALIDATOR.ss58_address}, gateways=set(), units=2,
                          runtime=StateOnlyRuntime(), state_dir=tmp_path / "node", replay_guard=0))
    relay = Relay("https://relay.example")
    connection = Connection(SimpleNamespace(closed=False))
    relay.connections[MINER.ss58_address] = connection
    path = "/v1/inventory?escaped=%2F&space=a%20b"
    body = b' {"unaltered": true} '
    signed = bt.http_auth.sign(VALIDATOR, method="GET", path=path, body=body, receiver_ss58=MINER.ss58_address)
    signed["Content-Type"] = "application/json"
    signed["X-Forwarded-For"] = "must not reach node"
    outcomes = []

    async def deliver(frame):
        assert frame["path"] == path and frame["method"] == "GET"
        assert "X-Forwarded-For" not in frame["headers"]
        assert frame["headers"]["Content-Type"] == signed["Content-Type"]
        request = make_mocked_request(frame["method"], frame["path"], headers=frame["headers"])
        request._read_bytes = decode_body(frame["body"], MAX_BODY)
        assert request._read_bytes == body
        try:
            reply = await node.inventory(request)
        except web.HTTPException as error:
            reply = error
        outcomes.append(reply.status)
        connection.pending[frame["id"]].set_result((reply.status, dict(reply.headers), reply.body))

    connection.ws.send_json = deliver
    for _ in range(2):
        request = make_mocked_request("GET", "/v1/nodes/" + MINER.ss58_address + path, headers=signed)
        request._read_bytes = body
        request.match_info["hotkey"] = MINER.ss58_address
        response = await relay.forward(request)
        if response.status == 200:
            assert verify_response(MINER.ss58_address, signed[NONCE_HEADER], response.body, response.headers[RESPONSE_HEADER])
    assert outcomes == [200, 401]
    assert not connection.pending


async def test_forward_times_out_and_cleans_pending_state():
    relay = Relay("https://relay.example")
    socket = SimpleNamespace(closed=False, send_json=AsyncMock())
    connection = Connection(socket)
    relay.connections[MINER.ss58_address] = connection
    request = make_mocked_request("GET", "/v1/nodes/" + MINER.ss58_address + "/v1/inventory",
                                  headers={"X-Atlas-Timeout": ".001"})
    request._read_bytes = b""
    request.match_info["hotkey"] = MINER.ss58_address
    with pytest.raises(web.HTTPGatewayTimeout):
        await relay.forward(request)
    assert not connection.pending


async def test_dead_connection_is_dropped(tmp_path):
    relay = Relay("https://relay.example", reload_interval=.001)
    socket = SimpleNamespace(closed=False, close=AsyncMock(), send_json=AsyncMock())
    connection = Connection(socket, last_seen=0)
    relay.connections[MINER.ss58_address] = connection
    task = asyncio.create_task(relay.maintain())
    try:
        for _ in range(20):
            if socket.close.called:
                break
            await asyncio.sleep(.001)
        socket.close.assert_awaited()
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


def test_cli_relay_flags_preserve_direct_defaults(monkeypatch):
    import atlas_compute.cli as cli
    captured = []
    monkeypatch.setattr(cli, "_node_run", lambda args: captured.append(args))
    from atlas_compute import network
    cli.node_main(["run", "--wallet", "miner"])
    assert captured[-1].relay == network.RELAY and captured[-1].host is None
    cli.node_main(["run", "--wallet", "miner", "--relay", ""])
    assert captured[-1].relay == "" and captured[-1].host is None  # direct mode
    cli.node_main(["run", "--wallet", "miner", "--relay", "wss://relay.example/v1/connect"])
    assert not captured[-1].direct_http and captured[-1].host is None
    cli.node_main(["run", "--wallet", "miner", "--relay", "wss://relay.example/v1/connect", "--direct-http"])
    assert captured[-1].direct_http and captured[-1].host is None
    monkeypatch.setattr(cli, "_validator_run", lambda args: captured.append(args))
    cli.validator_main(["run", "--wallet", "validator", "--relay-url", "http://127.0.0.1:8093"])
    assert captured[-1].relay_url == "http://127.0.0.1:8093"
    monkeypatch.setattr(cli, "_validator_once", lambda args: captured.append(args))
    for command in ("probe", "fill"):
        cli.validator_main([command, "--wallet", "validator", "--url", "http://127.0.0.1:8093/v1/nodes/" + MINER.ss58_address,
                            "--miner", MINER.ss58_address])
        assert captured[-1].url.endswith(MINER.ss58_address)


def test_validator_relay_targets_and_weights_keep_admission(tmp_path):
    from atlas_compute.validator.chain import Neuron
    from atlas_compute.validator.validator import Settings, Validator
    from conftest import STRANGER
    from test_validator import FakeChain, measured_validator

    path = tmp_path / "approved.json"
    path.write_text(json.dumps([MINER.ss58_address]))
    neurons = [Neuron(1, MINER.ss58_address, None, False), Neuron(2, STRANGER.ss58_address, None, False)]
    validator = Validator(FakeChain(neurons), VALIDATOR, Settings(state_dir=tmp_path / "targets", miners_file=path,
                          relay_url="http://127.0.0.1:8093"))
    assert validator.targets(neurons) == neurons[:1]
    assert validator.targets([]) == []
    client = validator._client(None, neurons[0])
    assert client.base_url == "http://127.0.0.1:8093/v1/nodes/" + MINER.ss58_address
    validator.settings.relay_url = None
    assert validator.targets(neurons) == []
    measured, _ = measured_validator(tmp_path, miners_file=path)
    before = measured.weights()
    measured.settings.relay_url = "http://127.0.0.1:8093"
    assert measured.weights() == before


async def test_node_keeps_reconnecting_after_unexpected_errors(monkeypatch):
    import asyncio
    from atlas_compute.relay import client as module
    from conftest import MINER

    relay = module.RelayClient(MINER, "ws://127.0.0.1:1/v1/connect", "http://127.0.0.1:2")
    attempts = []

    async def boom(session):
        attempts.append(1)
        if len(attempts) >= 3:
            raise asyncio.CancelledError
        raise ConnectionResetError("reset")

    async def no_sleep(_):
        return None

    monkeypatch.setattr(relay, "connect_once", boom)
    monkeypatch.setattr(module.asyncio, "sleep", no_sleep)
    try:
        await relay.run()
    except asyncio.CancelledError:
        pass
    assert len(attempts) == 3
