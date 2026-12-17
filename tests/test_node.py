import asyncio
import json
import time

import aiohttp

from atlas_compute.node.server import Node, NodeConfig

from conftest import GATEWAY, MINER, OTHER_GATEWAY, OTHER_VALIDATOR, STRANGER, VALIDATOR, client_for, wait_state

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIzLRrCmnXhQ52u/hBIPjtBH6olD9CWWLy1rqPCNeUdz tenant"


async def test_unsigned_and_unknown_callers_are_refused(node, session):
    async with session.get(node.url + "/v1/inventory") as response:
        assert response.status == 401
    try:
        await client_for(session, node, STRANGER).call("GET", "/v1/inventory")
        raise AssertionError("a stranger got a signed answer")
    except Exception as error:
        assert "badly signed" in str(error)
    assert node.stats["requests_refused_total"] == 2


async def test_request_for_another_node_is_refused(node, session):
    client = client_for(session, node, VALIDATOR)
    client.miner_hotkey = STRANGER.ss58_address
    try:
        await client.call("GET", "/v1/inventory")
        raise AssertionError("accepted a request addressed to someone else")
    except Exception as error:
        assert "badly signed" in str(error)


async def test_inventory(node, session):
    reply = await client_for(session, node, VALIDATOR).call("GET", "/v1/inventory")
    assert reply.status == 200
    assert reply.data["units_total"] == 4 and reply.data["units_orders"] == 0
    assert reply.data["hotkey"] == MINER.ss58_address
    assert set(reply.data["tiers"]) == {"S", "M", "L"}


async def test_probe_is_closed_short_and_keyless(node, session):
    validator = client_for(session, node, VALIDATOR)
    reply = await validator.call("POST", "/v1/instances", {"instance_id": "probe0000001", "profile": "open", "ssh_keys": [KEY], "ttl_seconds": 99999})
    assert reply.status == 201 and reply.data["kind"] == "probe" and reply.data["profile"] == "closed"
    instance = node.instances["probe0000001"]
    assert instance.ssh_keys == [] and instance.ssh_port == 0
    assert 0 < instance.expires - time.time() <= 1800  # PROBE_TTL
    await wait_state(validator, "probe0000001", "running")


async def test_validators_cannot_touch_each_others_probes_or_orders(node, session):
    validator, other, gateway = (client_for(session, node, k) for k in (VALIDATOR, OTHER_VALIDATOR, GATEWAY))
    await validator.call("POST", "/v1/instances", {"instance_id": "probe0000001"})
    await gateway.call("POST", "/v1/instances", {"instance_id": "order0000001", "ssh_keys": [KEY]})
    await wait_state(gateway, "order0000001", "running")
    for path in ("/v1/instances/probe0000001", "/v1/instances/order0000001"):
        assert (await other.call("GET", path)).status == 404
        assert (await other.call("DELETE", path)).status == 404
        assert (await other.call("POST", path + "/exec", {"command": "id"})).status == 404
    assert (await gateway.call("GET", "/v1/instances/probe0000001")).status == 404
    assert (await validator.call("POST", "/v1/instances/order0000001/lease", {"lease_epoch": 5})).status == 403
    assert (await validator.call("POST", "/v1/instances/order0000001/pause")).status == 403
    assert node.instances["order0000001"].state == "running"


async def test_bad_requests(node, session):
    gateway = client_for(session, node, GATEWAY)
    for payload in ({"instance_id": "UPPER000"}, {"instance_id": "short"}, {"instance_id": "okokokok", "tier": "XL"},
                    {"instance_id": "okokokok", "allow": ["example.com"]}, {"instance_id": "okokokok", "ssh_keys": ["ssh-ed25519 AAAA\ncommand"]},
                    {"instance_id": "okokokok", "profile": "wide"}, {"instance_id": "okokokok", "image": "nope"}, {}):
        assert (await gateway.call("POST", "/v1/instances", payload)).status == 400, payload
    assert not node.instances


async def test_create_is_idempotent_per_owner(node, session):
    validator, other = client_for(session, node, VALIDATOR), client_for(session, node, OTHER_VALIDATOR)
    assert (await validator.call("POST", "/v1/instances", {"instance_id": "probe0000001"})).status == 201
    assert (await validator.call("POST", "/v1/instances", {"instance_id": "probe0000001"})).status == 200
    assert (await other.call("POST", "/v1/instances", {"instance_id": "probe0000001"})).status == 409
    assert node.capacity()["units_probes"] == 1


async def test_capacity_is_enforced_and_orders_evict_probes(node, session):
    validator, gateway = client_for(session, node, VALIDATOR), client_for(session, node, GATEWAY)
    for index in range(4):
        assert (await validator.call("POST", "/v1/instances", {"instance_id": f"probe000000{index}"})).status == 201
    assert (await validator.call("POST", "/v1/instances", {"instance_id": "probe0000009"})).status == 409
    reply = await gateway.call("POST", "/v1/instances", {"instance_id": "order0000001", "tier": "M", "ssh_keys": [KEY]})
    assert reply.status == 201
    assert node.capacity() == {"units_total": 4, "units_orders": 2, "units_probes": 2}
    evicted = [i for i in node.instances.values() if i.error == "evicted for a tenant order"]
    assert len(evicted) == 2 and all(i.state == "destroyed" for i in evicted)
    assert (await gateway.call("POST", "/v1/instances", {"instance_id": "order0000002", "tier": "L"})).status == 409
    slots = [i.slot for i in node.held()]
    assert len(slots) == len(set(slots))


async def test_exec_and_destroy(node, session):
    validator = client_for(session, node, VALIDATOR)
    await validator.call("POST", "/v1/instances", {"instance_id": "probe0000001"})
    await wait_state(validator, "probe0000001", "running")
    reply = await validator.call("POST", "/v1/instances/probe0000001/exec", {"command": "cat; echo err >&2; exit 3", "stdin_b64": "aGk="})
    assert reply.status == 200 and reply.data["exit_code"] == 3
    assert reply.data["stdout_b64"] == "aGk=" and reply.data["stderr_b64"] == "ZXJyCg=="
    assert (await validator.call("POST", "/v1/instances/probe0000001/exec", {"command": ""})).status == 400
    deleted = await validator.call("DELETE", "/v1/instances/probe0000001")
    assert deleted.data["state"] == "destroyed"
    assert deleted.data["destruction"] == {"process_gone": True, "disk_removed": True, "link_removed": True, "rules_removed": True, "complete": True}
    assert (await validator.call("POST", "/v1/instances/probe0000001/exec", {"command": "id"})).status == 409
    assert (await validator.call("GET", "/v1/instances/probe0000001")).data["state"] == "destroyed"
    assert node.free_units() == 4


async def test_lease_epoch_only_increases(node, session):
    gateway = client_for(session, node, GATEWAY)
    await gateway.call("POST", "/v1/instances", {"instance_id": "order0000001", "lease_epoch": 7})
    await wait_state(gateway, "order0000001", "running")
    assert (await gateway.call("POST", "/v1/instances/order0000001/lease", {"lease_epoch": 7})).status == 409
    assert (await gateway.call("POST", "/v1/instances/order0000001/lease", {"lease_epoch": 3})).status == 409
    reply = await gateway.call("POST", "/v1/instances/order0000001/lease", {"lease_epoch": 8})
    assert reply.status == 200 and reply.data["lease_epoch"] == 8


async def test_pause_and_resume(node, session):
    gateway = client_for(session, node, GATEWAY)
    await gateway.call("POST", "/v1/instances", {"instance_id": "order0000001"})
    await wait_state(gateway, "order0000001", "running")
    assert (await gateway.call("POST", "/v1/instances/order0000001/resume")).status == 409
    assert (await gateway.call("POST", "/v1/instances/order0000001/pause")).data["state"] == "paused"
    assert (await gateway.call("POST", "/v1/instances/order0000001/exec", {"command": "id"})).status == 409
    assert (await gateway.call("POST", "/v1/instances/order0000001/resume")).data["state"] == "running"


async def test_open_order_gets_a_forwarded_port(node, session):
    gateway = client_for(session, node, GATEWAY)
    await gateway.call("POST", "/v1/instances", {"instance_id": "order0000001", "profile": "open", "ssh_keys": [KEY]})
    await gateway.call("POST", "/v1/instances", {"instance_id": "order0000002", "profile": "open", "ssh_keys": [KEY]})
    first = await wait_state(gateway, "order0000001", "running")
    second = await wait_state(gateway, "order0000002", "running")
    assert first.data["connection"]["port"] == 42000 and second.data["connection"]["port"] == 42001


async def test_expired_probes_are_reaped_and_stopped_orders_keep_their_disk(node, session):
    validator, gateway = client_for(session, node, VALIDATOR), client_for(session, node, GATEWAY)
    await validator.call("POST", "/v1/instances", {"instance_id": "probe0000001", "ttl_seconds": 1})
    await gateway.call("POST", "/v1/instances", {"instance_id": "order0000001"})
    await wait_state(gateway, "order0000001", "running")
    node.config.runtime.running.discard("order0000001")  # the machine process died
    await asyncio.sleep(1.1)
    await node.reap()
    assert node.instances["probe0000001"].error == "expired" and node.instances["probe0000001"].state == "destroyed"
    # The order was not destroyed: it is started again from the disk it had.
    await wait_state(gateway, "order0000001", "running")
    order = node.instances["order0000001"]
    assert order.destruction is None and order.restarts == 1
    assert node.config.runtime.launches == [("probe0000001", True), ("order0000001", True), ("order0000001", False)]
    assert node.capacity()["units_orders"] == 1


async def test_an_order_that_keeps_stopping_stays_stopped_until_started(node, session):
    gateway = client_for(session, node, GATEWAY)
    await gateway.call("POST", "/v1/instances", {"instance_id": "order0000001"})
    await wait_state(gateway, "order0000001", "running")
    for _ in range(4):
        node.config.runtime.running.discard("order0000001")
        await node.reap()
        await asyncio.sleep(0.05)
    assert (await gateway.call("GET", "/v1/instances/order0000001")).data["state"] == "stopped"
    assert node.capacity()["units_orders"] == 1  # still the tenant's
    assert (await gateway.call("POST", "/v1/instances/order0000001/start")).status == 202
    await wait_state(gateway, "order0000001", "running")


async def test_gateways_cannot_touch_each_others_orders(node, session):
    gateway, other = client_for(session, node, GATEWAY), client_for(session, node, OTHER_GATEWAY)
    await gateway.call("POST", "/v1/instances", {"instance_id": "order0000001", "ssh_keys": [KEY]})
    await wait_state(gateway, "order0000001", "running")
    path = "/v1/instances/order0000001"
    assert (await other.call("GET", path)).status == 404
    assert (await other.call("DELETE", path)).status == 404
    assert (await other.call("POST", path + "/exec", {"command": "id"})).status == 404
    for action in ("lease", "pause", "resume", "start"):
        assert (await other.call("POST", f"{path}/{action}", {"lease_epoch": 9})).status == 404
    assert node.instances["order0000001"].state == "running" and node.instances["order0000001"].lease_epoch == 0


async def test_unverified_destruction_keeps_resources_until_it_succeeds(node, session):
    validator = client_for(session, node, VALIDATOR)
    await validator.call("POST", "/v1/instances", {"instance_id": "probe0000001"})
    await wait_state(validator, "probe0000001", "running")
    node.config.runtime.stuck = True
    deleted = await validator.call("DELETE", "/v1/instances/probe0000001")
    assert deleted.data["state"] == "destroying" and deleted.data["destruction"]["complete"] is False
    assert node.free_units() == 3 and node.instances["probe0000001"].slot in {i.slot for i in node.held()}
    await node.reap()
    assert node.instances["probe0000001"].state == "destroying"
    node.config.runtime.stuck = False
    await node.reap()
    shown = await validator.call("GET", "/v1/instances/probe0000001")
    assert shown.data["state"] == "destroyed" and shown.data["destruction"]["complete"] is True
    assert node.free_units() == 4


async def test_concurrent_creates_of_one_id_launch_it_once(node, session):
    validator, gateway = client_for(session, node, VALIDATOR), client_for(session, node, GATEWAY)
    for index in range(4):
        await validator.call("POST", "/v1/instances", {"instance_id": f"probe000000{index}"})
    # Both requests have to wait for probes to be evicted.
    replies = await asyncio.gather(*(gateway.call("POST", "/v1/instances", {"instance_id": "order0000001", "tier": "M"}) for _ in range(2)))
    assert sorted(r.status for r in replies) in ([200, 201], [201, 409])
    await wait_state(gateway, "order0000001", "running")
    assert [name for name, _ in node.config.runtime.launches].count("order0000001") == 1
    assert node.capacity()["units_orders"] == 2


async def test_concurrent_lease_updates_leave_the_newest_in_the_instance(node, session):
    gateway = client_for(session, node, GATEWAY)
    await gateway.call("POST", "/v1/instances", {"instance_id": "order0000001", "lease_epoch": 1})
    await wait_state(gateway, "order0000001", "running")
    node.config.runtime.exec_delay = 0.05
    written = []
    original = node.config.runtime.exec

    async def recording(spec, command, stdin=b"", timeout=60.0):
        if "lease.json" in command:
            written.append(json.loads(stdin)["lease_epoch"])
            return 0, b"", b""
        return await original(spec, command, stdin, timeout)

    node.config.runtime.exec = recording
    await asyncio.gather(*(gateway.call("POST", "/v1/instances/order0000001/lease", {"lease_epoch": epoch}) for epoch in (3, 2, 5, 4)))
    order = node.instances["order0000001"]
    assert order.lease_epoch == 5 and order.lease_delivered == 5 and written[-1] == 5 and written == sorted(written)


async def test_undelivered_lease_is_retried_when_the_instance_resumes(node, session):
    gateway = client_for(session, node, GATEWAY)
    await gateway.call("POST", "/v1/instances", {"instance_id": "order0000001", "lease_epoch": 1})
    await wait_state(gateway, "order0000001", "running")
    await gateway.call("POST", "/v1/instances/order0000001/pause")
    reply = await gateway.call("POST", "/v1/instances/order0000001/lease", {"lease_epoch": 2})
    assert reply.status == 200 and reply.data["delivered"] is False
    # The same epoch may be sent again while it has not arrived.
    assert (await gateway.call("POST", "/v1/instances/order0000001/lease", {"lease_epoch": 2})).status == 200
    if node.config.runtime.lease_writable:
        await gateway.call("POST", "/v1/instances/order0000001/resume")
        assert node.instances["order0000001"].lease_delivered == 2


async def test_open_order_without_a_free_port_is_refused(node, session):
    node.config.ssh_ports = (42000, 42000)
    gateway = client_for(session, node, GATEWAY)
    assert (await gateway.call("POST", "/v1/instances", {"instance_id": "order0000001", "profile": "open", "ssh_keys": [KEY]})).status == 201
    refused = await gateway.call("POST", "/v1/instances", {"instance_id": "order0000002", "profile": "open", "ssh_keys": [KEY]})
    assert refused.status == 409 and refused.data["error"] == "no free SSH port" and "order0000002" not in node.instances


async def test_instances_are_admitted_only_with_disk_to_promise(node, session):
    node.config.runtime.storage_headroom_gib = lambda specs: 25.0  # an S disk is 20 GiB, 10 GiB are kept back
    reply = await client_for(session, node, VALIDATOR).call("POST", "/v1/instances", {"instance_id": "probe0000001"})
    assert reply.status == 409 and reply.data["error"] == "full"


async def test_requests_are_refused_right_after_a_start(node, session):
    node.config.replay_guard = 30.0
    async with session.get(node.url + "/v1/inventory") as response:
        assert response.status == 503


async def test_inventory_disk_available_excludes_commitments_and_reserve(node, session):
    node.config.runtime.storage_headroom_gib = lambda specs: 80.0 - sum({"S": 20, "M": 40, "L": 50}[s.tier] for s in specs)
    gateway = client_for(session, node, GATEWAY)
    assert (await gateway.call("GET", "/v1/inventory")).data["disk_available_gib"] == 70.0
    await gateway.call("POST", "/v1/instances", {"instance_id": "orderdisk001", "tier": "M"})
    await wait_state(gateway, "orderdisk001", "running")
    assert (await gateway.call("GET", "/v1/inventory")).data["disk_available_gib"] == 30.0
    reply = await gateway.call("POST", "/v1/instances", {"instance_id": "orderdisk002", "tier": "M"})
    assert reply.status == 409 and reply.data["error"] == "full"
    node.config.runtime.storage_headroom_gib = lambda specs: 5.0
    assert (await gateway.call("GET", "/v1/inventory")).data["disk_available_gib"] == 0.0


async def test_measure_is_for_validators_and_rate_limited(node, session):
    validator, gateway = client_for(session, node, VALIDATOR), client_for(session, node, GATEWAY)
    await gateway.call("POST", "/v1/instances", {"instance_id": "order0000001"})
    await wait_state(gateway, "order0000001", "running")
    assert (await gateway.call("POST", "/v1/instances/order0000001/measure", {})).status == 403
    assert (await validator.call("POST", "/v1/instances/order0000001/measure", {"egress_targets": [{"host": "example.com", "port": 80}]})).status == 400
    reply = await validator.call("POST", "/v1/instances/order0000001/measure", {"seed": "x"})
    assert reply.status in (200, 409)  # 409 where /opt/atlas/agent.py does not exist on the test machine
    assert (await validator.call("POST", "/v1/instances/order0000001/measure", {"seed": "x"})).status == 429


async def test_state_survives_a_restart(node, session, tmp_path):
    gateway = client_for(session, node, GATEWAY)
    await gateway.call("POST", "/v1/instances", {"instance_id": "order0000001", "lease_epoch": 4})
    await wait_state(gateway, "order0000001", "running")
    again = Node(NodeConfig(hotkey=MINER, validators=set(), gateways={GATEWAY.ss58_address}, units=4,
                            runtime=node.config.runtime, state_dir=node.config.state_dir))
    assert again.instances["order0000001"].state == "running" and again.instances["order0000001"].lease_epoch == 4
    assert again.capacity()["units_orders"] == 1


async def test_validators_report_to_the_node_and_status_shows_it(node, session, capsys):
    from atlas_compute import cli

    report = {"hotkey": MINER.ss58_address, "at": time.time(), "window_seconds": 86400, "qualified": False,
              "fully_rented": False, "violations": [],
              "requirements": [{"name": "quality", "value": 1.0, "need": 0.9, "ok": True},
                               {"name": "units", "value": 2, "need": 4, "ok": False}],
              "last_probe": {"at": time.time() - 60, "conclusive": True, "passed": 18, "total": 19, "failed": ["disk"], "violations": [], "note": ""},
              "last_capacity": {"at": time.time() - 3600, "units_confirmed": 2, "units_total": 4, "violations": [], "note": ""}}
    reply = await client_for(session, node, VALIDATOR).call("POST", "/v1/report", report)
    assert reply.status == 200 and reply.data == {"stored": True}

    # Only validators may report, and only about this node.
    refused = await client_for(session, node, GATEWAY).call("POST", "/v1/report", report)
    assert refused.status == 403
    wrong = await client_for(session, node, OTHER_VALIDATOR).call("POST", "/v1/report", {**report, "hotkey": STRANGER.ss58_address})
    assert wrong.status == 400
    stored = json.loads(node.reports_file.read_text())
    assert set(stored) == {VALIDATOR.ss58_address} and stored[VALIDATOR.ss58_address]["report"]["qualified"] is False

    node._write_status()
    cli.node_main(["status", "--state-dir", str(node.config.state_dir)])
    out = capsys.readouterr().out
    assert "NOT QUALIFIED" in out and "units confirmed" in out and "MISSING" in out
    assert "18/19 checks, failed: disk" in out and "2 of 4 unit(s) confirmed" in out


def test_status_without_a_report_says_so(tmp_path, capsys):
    from atlas_compute import cli

    (tmp_path / "status.json").write_text(json.dumps({"at": time.time(), "name": "main", "hotkey": MINER.ss58_address}))
    cli.node_main(["status", "--state-dir", str(tmp_path)])
    assert "no validator report yet" in capsys.readouterr().out
