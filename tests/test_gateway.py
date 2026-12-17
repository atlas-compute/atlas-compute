import asyncio
import json
import sys
import time
from contextlib import AsyncExitStack

import pytest
from aiohttp.test_utils import TestServer
from bittensor_core import Keypair

from atlas_compute.gateway import ChainDiscovery, Gateway, GatewayError, StaticDiscovery
from atlas_compute.node.server import Node, NodeConfig
from atlas_compute.validator.chain import Neuron, Snapshot
from atlas_compute.validator.client import NodeError

from conftest import GATEWAY, MINER, OTHER_GATEWAY, STRANGER, LocalRuntime, client_for

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIzLRrCmnXhQ52u/hBIPjtBH6olD9CWWLy1rqPCNeUdz tenant"


@pytest.fixture
async def cluster(tmp_path):
    async with AsyncExitStack() as stack:
        async def make(units=4):
            key = Keypair.create_from_uri(f"//Node{len(nodes)}")
            config = NodeConfig(key, set(), {GATEWAY.ss58_address, OTHER_GATEWAY.ss58_address}, units,
                                runtime=LocalRuntime(), state_dir=tmp_path / f"node{len(nodes)}", replay_guard=0,
                                public_host="203.0.113.1")
            node = Node(config)
            server = await stack.enter_async_context(TestServer(node.app()))
            node.url = str(server.make_url("")).rstrip("/")
            nodes.append(node)
            return node

        nodes = []
        yield make


def gateway_for(tmp_path, nodes, keypair=GATEWAY, **kwargs):
    path = tmp_path / "nodes.json"
    path.write_text(json.dumps([{"hotkey": node.config.hotkey.ss58_address, "url": node.url} for node in nodes]))
    return Gateway(keypair, StaticDiscovery(path), tmp_path / "gateway", poll_interval=0.01, ready_timeout=3,
                   request_timeout=1, **kwargs)


async def test_placement_best_fit_and_hotkey_tie(cluster, tmp_path):
    large, first, second = await cluster(8), await cluster(3), await cluster(3)
    gateway = gateway_for(tmp_path, [large, second, first])
    order = await gateway.create("best-fit", "M", [KEY])
    assert order["hotkey"] == min(first.config.hotkey.ss58_address, second.config.hotkey.ss58_address)
    assert order["state"] == "running" and order["ssh_host"] == "203.0.113.1" and order["ssh_port"] == 42000
    instance = next(node.instances[order["instance_id"]] for node in (first, second) if order["instance_id"] in node.instances)
    assert instance.profile == "open" and instance.kind == "order" and instance.expires == 0


async def test_placement_uses_disk_and_scores(cluster, tmp_path):
    small, large = await cluster(2), await cluster(4)
    small.config.runtime.storage_headroom_gib = lambda specs: 49.0
    gateway = gateway_for(tmp_path, [small, large])
    assert (await gateway.create("disk-fit", "M", [KEY]))["hotkey"] == large.config.hotkey.ss58_address
    small.config.runtime.storage_headroom_gib = lambda specs: 100.0
    gateway.scores = {small.config.hotkey.ss58_address: 0.1, large.config.hotkey.ss58_address: 0.8}
    gateway.score_threshold = 0.5
    assert (await gateway.create("score-fit", "M", [KEY]))["hotkey"] == large.config.hotkey.ss58_address


@pytest.mark.parametrize("older", [False, True])
async def test_full_falls_back_to_next_candidate(cluster, tmp_path, monkeypatch, older):
    small, large = await cluster(2), await cluster(4)
    small.config.runtime.storage_headroom_gib = lambda specs: 100.0
    reply = small.reply

    def stale_inventory(request, data, status=200):
        if request.path == "/v1/inventory":
            if older:
                data.pop("disk_available_gib")
            small.config.runtime.storage_headroom_gib = lambda specs: 10.0
        return reply(request, data, status)

    monkeypatch.setattr(small, "reply", stale_inventory)
    gateway = gateway_for(tmp_path, [small, large])
    order = await gateway.create("fallback", "M", [KEY])
    assert order["hotkey"] == large.config.hotkey.ss58_address
    assert not small.instances and large.stats["orders_total"] == 1


async def test_create_idempotent_across_instances_and_after_destroy(node, tmp_path):
    gateway = gateway_for(tmp_path, [node])
    order = await gateway.create("repeat", "M", [KEY])
    again = gateway_for(tmp_path, [node])
    assert (await again.create("repeat", "M", [KEY])) == order
    with pytest.raises(ValueError, match="different parameters"):
        await again.create("repeat", "S", [KEY])
    await gateway.destroy("repeat")
    result = await again.create("repeat", "M", [KEY])
    assert result["state"] == "destroyed" and result["destruction"]["complete"]
    assert node.stats["orders_total"] == 1


async def test_create_recovers_crash_after_node_acceptance(node, tmp_path, monkeypatch):
    gateway = gateway_for(tmp_path, [node])
    call = gateway._call

    async def crash(session, address, method, path, payload=None):
        reply = await call(session, address, method, path, payload)
        if method == "POST" and path == "/v1/instances":
            raise RuntimeError("crash before recording acceptance")
        return reply

    monkeypatch.setattr(gateway, "_call", crash)
    with pytest.raises(RuntimeError, match="crash"):
        await gateway.create("crashed", "M", [KEY])
    pending = (await gateway.list())[0]
    assert not pending["accepted"] and pending["hotkey"] == MINER.ss58_address
    again = gateway_for(tmp_path, [node])
    assert (await again.create("crashed", "M", [KEY]))["instance_id"] == gateway.instance_id("crashed")
    assert node.stats["orders_total"] == 1 and len(node.config.runtime.launches) == 1


async def test_uncertain_create_never_moves_to_another_node(cluster, tmp_path, monkeypatch):
    small, large = await cluster(2), await cluster(4)
    gateway = gateway_for(tmp_path, [small, large])
    call = gateway._call

    async def lost_answer(session, address, method, path, payload=None):
        result = await call(session, address, method, path, payload)
        if method == "POST":
            raise NodeError("answer lost")
        return result

    monkeypatch.setattr(gateway, "_call", lost_answer)
    with pytest.raises(NodeError):
        await gateway.create("uncertain", "M", [KEY])
    assert not large.instances and small.stats["orders_total"] == 1
    original = small.reply

    def unavailable(request, data, status=200):
        return original(request, {"error": "unavailable"}, 503)

    monkeypatch.setattr(small, "reply", unavailable)
    with pytest.raises(GatewayError, match="503"):
        await gateway_for(tmp_path, [large]).create("uncertain", "M", [KEY])
    assert not large.instances


async def test_concurrent_creates_share_one_placement(node, tmp_path):
    first, second = gateway_for(tmp_path, [node]), gateway_for(tmp_path, [node])
    orders = await asyncio.gather(first.create("concurrent", "M", [KEY]), second.create("concurrent", "M", [KEY]))
    assert orders[0]["instance_id"] == orders[1]["instance_id"]
    assert node.stats["orders_total"] == 1


async def test_concurrent_cli_processes(node, tmp_path):
    gateway_for(tmp_path, [node])
    script = ("from bittensor_core import Keypair; import atlas_compute.gateway_cli as cli; "
              "cli._hotkey = lambda args: Keypair.create_from_uri('//Gateway'); cli.gateway_main()")
    arguments = [sys.executable, "-c", script, "create", "--wallet", "gateway", "--nodes-file", str(tmp_path / "nodes.json"),
                 "--state-dir", str(tmp_path / "gateway"), "--order", "processes", "--tier", "M", "--ssh-key", KEY, "--json"]
    processes = [await asyncio.create_subprocess_exec(*arguments, stdout=asyncio.subprocess.PIPE,
                                                     stderr=asyncio.subprocess.PIPE) for _ in range(2)]
    results = await asyncio.gather(*(process.communicate() for process in processes))
    for process, (stdout, stderr) in zip(processes, results):
        assert process.returncode == 0, stderr.decode()
        assert json.loads(stdout)["state"] == "running"
    assert node.stats["orders_total"] == 1


async def test_ownership_in_shared_database_and_on_node(node, session, tmp_path):
    first = gateway_for(tmp_path, [node])
    order = await first.create("private-order", "M", [KEY])
    second = gateway_for(tmp_path, [node], OTHER_GATEWAY)
    assert await second.list() == []
    for method in (second.show, second.destroy):
        with pytest.raises(KeyError):
            await method("private-order")
    client = client_for(session, node, OTHER_GATEWAY)
    for method in ("GET", "DELETE"):
        assert (await client.call(method, f"/v1/instances/{order['instance_id']}")).status == 404
    assert node.instances[order["instance_id"]].state == "running"


async def test_lifecycle_and_destruction_record(node, tmp_path):
    gateway = gateway_for(tmp_path, [node])
    order = await gateway.create("lifecycle", "M", [KEY])
    assert (await gateway.pause("lifecycle"))["state"] == "paused"
    assert (await gateway.resume("lifecycle"))["state"] == "running"
    instance = node.instances[order["instance_id"]]
    instance.restarts = 3
    node.config.runtime.running.discard(instance.instance_id)
    await node.reap()
    assert (await gateway.reconcile())[0]["state"] == "stopped"
    assert (await gateway.start("lifecycle"))["state"] == "running"
    node.config.runtime.stuck = True
    assert (await gateway.destroy("lifecycle"))["state"] == "destroying"
    node.config.runtime.stuck = False
    await node.reap()
    record = (await gateway.show("lifecycle"))["destruction"]
    assert record["complete"]
    del node.instances[instance.instance_id]
    shown = await gateway.show("lifecycle")
    assert shown["state"] == "destroyed" and shown["destruction"] == record


async def test_lease_epoch_retry_and_no_ttl_extension(node, tmp_path, monkeypatch):
    gateway = gateway_for(tmp_path, [node])
    order = await gateway.create("lease", "S", [KEY])
    await gateway.pause("lease")
    renewed = await gateway.renew_lease("lease")
    assert renewed["lease_epoch"] == 2 and renewed["lease_pending"] == 2
    assert (await gateway.renew_lease("lease"))["lease_epoch"] == 2

    async def delivered(*args, **kwargs):
        return 0, b"", b""

    monkeypatch.setattr(node.config.runtime, "exec", delivered)
    await gateway.resume("lease")
    assert (await gateway.renew_lease("lease"))["lease_pending"] is None
    assert (await gateway.renew_lease("lease"))["lease_epoch"] == 3
    assert node.instances[order["instance_id"]].expires == 0
    with pytest.raises(ValueError, match="increase"):
        await gateway.renew_lease("lease", 2)


async def test_reconcile_marks_missing_without_recreating(node, tmp_path):
    gateway = gateway_for(tmp_path, [node])
    order = await gateway.create("lost", "M", [KEY])
    del node.instances[order["instance_id"]]
    assert (await gateway.reconcile())[0]["state"] == "gone"
    assert (await gateway.create("lost", "M", [KEY]))["state"] == "gone"
    assert order["instance_id"] in node.config.runtime.running
    assert node.stats["orders_total"] == 1


async def test_usage_counts_only_confirmed_running_orders(node, tmp_path):
    gateway = gateway_for(tmp_path, [node])
    await gateway.create("medium", "M", [KEY])
    await gateway.create("small", "S", [KEY])
    other = gateway_for(tmp_path, [node], OTHER_GATEWAY)
    await other.create("other", "S", [KEY])
    out = tmp_path / "usage.json"
    assert await gateway.usage(out) == {MINER.ss58_address: 3}
    await gateway.pause("small")
    assert await gateway.usage(out) == {MINER.ss58_address: 2}
    assert json.loads(out.read_text()) == {MINER.ss58_address: 2}
    await gateway.destroy("medium")
    assert await gateway.usage(out) == {}
    assert not list(tmp_path.glob(".usage.json.*"))


async def test_static_discovery_skips_unreachable_and_unauthorized(node, tmp_path):
    gateway = gateway_for(tmp_path, [node])
    path = tmp_path / "nodes.json"
    entries = json.loads(path.read_text())
    entries.insert(0, {"hotkey": STRANGER.ss58_address, "url": "http://127.0.0.1:1"})
    path.write_text(json.dumps(entries))
    assert [entry["hotkey"] for entry in await gateway.nodes()] == [MINER.ss58_address]
    node.config.gateways.discard(GATEWAY.ss58_address)
    assert await gateway.nodes() == []


async def test_chain_discovery_reuses_snapshot():
    class Chain:
        def snapshot(self):
            return Snapshot(1, "owner", [Neuron(0, "miner", "203.0.113.1:8091", False), Neuron(1, "empty", None, False)])

    nodes = await ChainDiscovery(Chain()).nodes()
    assert [(node.hotkey, node.url) for node in nodes] == [("miner", "http://203.0.113.1:8091")]


async def test_old_uncertain_intent_is_not_recreated(node, tmp_path, monkeypatch):
    gateway = gateway_for(tmp_path, [node])
    call = gateway._call

    async def unavailable(session, address, method, path, payload=None):
        if method == "POST":
            raise NodeError("connection lost")
        return await call(session, address, method, path, payload)

    monkeypatch.setattr(gateway, "_call", unavailable)
    with pytest.raises(NodeError):
        await gateway.create("old-intent", "S", [KEY])
    async with gateway.state.locked():
        order = gateway.state.get("old-intent")
        order["attempted_at"] = time.time() - 86401
        gateway.state.save(order)
    monkeypatch.setattr(gateway, "_call", call)
    with pytest.raises(GatewayError, match="record retention"):
        await gateway.create("old-intent", "S", [KEY])
    assert not node.instances


async def test_usage_excludes_unreachable_nodes_and_keeps_last_state(node, tmp_path):
    gateway = gateway_for(tmp_path, [node])
    order = await gateway.create("unreachable", "S", [KEY])
    node.config.gateways.discard(GATEWAY.ss58_address)
    assert await gateway.usage(tmp_path / "usage.json") == {}
    saved = (await gateway.list())[0]
    assert saved["state"] == "running" and not saved["reachable"] and saved["error"]
    assert node.instances[order["instance_id"]].state == "running"


@pytest.mark.parametrize("field,value", [("disk_available_gib", None), ("disk_available_gib", "40"),
                                        ("disk_available_gib", float("nan")), ("images", None), ("profiles", 1)])
async def test_malformed_inventory_is_skipped(node, tmp_path, monkeypatch, field, value):
    reply = node.reply

    def malformed(request, data, status=200):
        if request.path == "/v1/inventory":
            data[field] = value
        return reply(request, data, status)

    monkeypatch.setattr(node, "reply", malformed)
    assert await gateway_for(tmp_path, [node]).nodes() == []


async def test_run_reconciles_renews_and_exports(node, tmp_path, monkeypatch):
    gateway = gateway_for(tmp_path, [node])
    await gateway.create("loop", "S", [KEY])

    async def delivered(*args, **kwargs):
        return 0, b"", b""

    monkeypatch.setattr(node.config.runtime, "exec", delivered)
    exported = asyncio.Event()
    usage = gateway.usage

    async def export(out):
        result = await usage(out)
        exported.set()
        return result

    monkeypatch.setattr(gateway, "usage", export)
    task = asyncio.create_task(gateway.run(tmp_path / "usage.json", interval=60))
    try:
        await asyncio.wait_for(exported.wait(), 3)
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert json.loads((tmp_path / "usage.json").read_text()) == {MINER.ss58_address: 1}
    # The loop publishes usage but leaves the lease epoch alone.
    assert (await gateway.list())[0]["lease_epoch"] == 1


async def test_usage_cannot_overwrite_state(node, tmp_path):
    gateway = gateway_for(tmp_path, [node])
    order = await gateway.create("protected", "S", [KEY])
    with pytest.raises(ValueError, match="database"):
        await gateway.usage(tmp_path / "gateway" / "gateway.sqlite3")
    assert (await gateway.list())[0] == order


@pytest.mark.parametrize("tier,keys", [("XL", [KEY]), ("S", ["bad-key"]), ("S", []), ("S", [KEY + "\ncommand"])])
async def test_bad_input_rejected_before_discovery(tmp_path, tier, keys):
    class NoDiscovery:
        async def nodes(self):
            raise AssertionError("invalid request contacted discovery")

    gateway = Gateway(GATEWAY, NoDiscovery(), tmp_path)
    with pytest.raises(ValueError):
        await gateway.create("invalid", tier, keys)
    assert not (tmp_path / "gateway.sqlite3").exists()


async def test_placement_skips_unapproved_best_fit_and_reloads(cluster, tmp_path):
    small, large = await cluster(2), await cluster(4)
    path = tmp_path / "miners.json"
    path.write_text(json.dumps({"miners": [large.config.hotkey.ss58_address]}))
    gateway = gateway_for(tmp_path, [small, large], miners_file=path)
    nodes = {entry["hotkey"]: entry for entry in await gateway.nodes()}
    denied = nodes[small.config.hotkey.ss58_address]
    assert denied["approved"] is False and denied["placeable"] is False and denied["admission"] == "not approved"
    assert "inventory" not in denied
    assert nodes[large.config.hotkey.ss58_address]["approved"] is True
    assert (await gateway.create("approved", "M", [KEY]))["hotkey"] == large.config.hotkey.ss58_address
    assert not small.instances
    path.write_text(json.dumps([small.config.hotkey.ss58_address]))
    assert (await gateway.create("newly-approved", "S", [KEY]))["hotkey"] == small.config.hotkey.ss58_address
    path.write_text("[]")
    with pytest.raises(GatewayError, match="no eligible node"):
        await gateway.create("no-approval", "S", [KEY])


async def test_delisted_orders_remain_manageable(node, tmp_path):
    path = tmp_path / "miners.json"
    path.write_text(json.dumps([MINER.ss58_address]))
    gateway = gateway_for(tmp_path, [node], miners_file=path)
    order = await gateway.create("existing", "S", [KEY])
    path.write_text("[]")
    # A new CLI process still manages orders by their recorded node address.
    gateway = gateway_for(tmp_path, [], miners_file=path)
    assert (await gateway.show("existing"))["state"] == "running"
    assert (await gateway.pause("existing"))["state"] == "paused"
    assert (await gateway.renew_lease("existing"))["lease_epoch"] == 2
    assert (await gateway.resume("existing"))["state"] == "running"
    instance = node.instances[order["instance_id"]]
    instance.restarts = 3
    node.config.runtime.running.discard(instance.instance_id)
    await node.reap()
    assert (await gateway.reconcile())[0]["state"] == "stopped"
    assert (await gateway.start("existing"))["state"] == "running"
    assert (await gateway.create("existing", "S", [KEY]))["instance_id"] == order["instance_id"]
    assert await gateway.usage(tmp_path / "usage.json") == {MINER.ss58_address: 1}
    assert (await gateway.destroy("existing"))["destruction"]["complete"]
    assert node.stats["orders_total"] == 1


@pytest.mark.parametrize("accepted", [False, True])
async def test_uncertain_create_on_delisted_node_only_recovers_existing(node, tmp_path, monkeypatch, accepted):
    path = tmp_path / "miners.json"
    path.write_text(json.dumps([MINER.ss58_address]))
    gateway = gateway_for(tmp_path, [node], miners_file=path)
    call = gateway._call

    async def lost(session, address, method, route, payload=None):
        if method == "POST":
            if accepted:
                await call(session, address, method, route, payload)
            raise NodeError("connection lost")
        return await call(session, address, method, route, payload)

    monkeypatch.setattr(gateway, "_call", lost)
    with pytest.raises(NodeError):
        await gateway.create("uncertain", "S", [KEY])
    path.write_text("[]")
    again = gateway_for(tmp_path, [node], miners_file=path)
    if accepted:
        assert (await again.create("uncertain", "S", [KEY]))["state"] == "running"
    else:
        with pytest.raises(GatewayError, match="not approved for new orders"):
            await again.create("uncertain", "S", [KEY])
    assert node.stats["orders_total"] == int(accepted)


async def test_removal_during_placement_prevents_create(node, tmp_path, monkeypatch):
    path = tmp_path / "miners.json"
    path.write_text(json.dumps([MINER.ss58_address]))
    gateway = gateway_for(tmp_path, [node], miners_file=path)
    call = gateway._call

    async def delist(session, address, method, route, payload=None):
        reply = await call(session, address, method, route, payload)
        if route.startswith("/v1/instances/") and method == "GET":
            path.write_text("[]")
        return reply

    monkeypatch.setattr(gateway, "_call", delist)
    with pytest.raises(GatewayError, match="not approved"):
        await gateway.create("removed", "S", [KEY])
    assert not node.instances


async def test_gateway_run_reloads_and_logs_each_invalid_cycle(node, tmp_path, monkeypatch, caplog):
    path = tmp_path / "miners.json"
    path.write_text(json.dumps([MINER.ss58_address]))
    gateway = gateway_for(tmp_path, [node], miners_file=path)
    await gateway.create("existing", "S", [KEY])
    changes = iter(["[]", "invalid", "invalid", json.dumps([MINER.ss58_address])])
    observed = []
    usage = gateway.usage

    async def export(out):
        observed.append(gateway.miners.allows(MINER.ss58_address))
        return await usage(out)

    async def cycle(seconds):
        contents = next(changes, None)
        if contents is None:
            raise asyncio.CancelledError
        path.write_text(contents)

    monkeypatch.setattr(gateway, "usage", export)
    monkeypatch.setattr(asyncio, "sleep", cycle)
    with pytest.raises(asyncio.CancelledError):
        await gateway.run(tmp_path / "usage.json")
    assert observed == [True, False, False, False, True]
    assert sum("keeping the last good" in r.message for r in caplog.records) == 2
    assert json.loads((tmp_path / "usage.json").read_text()) == {MINER.ss58_address: 1}
    assert (await gateway.show("existing"))["state"] == "running"


async def test_gateway_invalid_reload_does_not_open_placement(node, tmp_path, caplog):
    path = tmp_path / "miners.json"
    path.write_text("[]")
    gateway = gateway_for(tmp_path, [node], miners_file=path)
    path.unlink()
    for order in ("first", "second"):
        with pytest.raises(GatewayError, match="no eligible node"):
            await gateway.create(order, "S", [KEY])
    assert sum("keeping the last good" in r.message for r in caplog.records) == 2
    assert not node.instances
    path.write_text(json.dumps([MINER.ss58_address]))
    assert (await gateway.create("first", "S", [KEY]))["state"] == "running"


@pytest.mark.parametrize("compact", [False, True])
async def test_nodes_cli_marks_unapproved_nodes(node, tmp_path, compact):
    gateway_for(tmp_path, [node])
    path = tmp_path / "miners.json"
    path.write_text("[]")
    script = ("from bittensor_core import Keypair; import atlas_compute.gateway_cli as cli; "
              "cli._hotkey = lambda args: Keypair.create_from_uri('//Gateway'); cli.gateway_main()")
    args = [sys.executable, "-c", script, "nodes", "--wallet", "gateway", "--nodes-file", str(tmp_path / "nodes.json"),
            "--state-dir", str(tmp_path / "gateway"), "--miners-file", str(path)]
    if compact:
        args.append("--json")
    process = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    stdout, stderr = await process.communicate()
    assert process.returncode == 0, stderr.decode()
    assert b"not approved" in stdout
    listing = json.loads(stdout)
    assert listing[0]["hotkey"] == MINER.ss58_address
    assert listing[0]["approved"] is False and listing[0]["placeable"] is False
