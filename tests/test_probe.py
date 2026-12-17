from atlas_compute.validator import probe as probe_module
from atlas_compute.validator.probe import Canary, fill, probe, required_checks, sample

import pytest

from conftest import GATEWAY, VALIDATOR, client_for, wait_state


@pytest.fixture(autouse=True)
def short_cpu_phase(monkeypatch):
    # Every test instance runs on this one machine: keep the capacity test's CPU work short.
    monkeypatch.setattr(probe_module, "FILL_CPU_ITERATIONS", 20000)
    monkeypatch.setattr(probe_module, "FILL_CPU_SHARE", 0.05)


async def test_honest_node_has_no_violations(node, session):
    result = await probe(client_for(session, node, VALIDATOR), Canary(), cpu_iterations=20000)
    assert result.conclusive and result.violations == []
    for name in ("reachable", "accepts_probe", "starts", "ready_in_time", "cpu_work", "agent_runs", "disk_works",
                 "memory_usable", "state_consistent", "destroyed", "gone_after_destroy"):
        assert result.checks[name], (name, result.checks)
    if node.config.runtime.lease_writable:
        assert result.checks["lease_delivered"]
    assert result.measurements["cpu_rate"] > 0
    assert node.free_units() == 4


async def test_fabricated_work_is_a_violation(node, session):
    node.config.runtime.fabricate = True
    result = await probe(client_for(session, node, VALIDATOR), Canary(), cpu_iterations=20000)
    assert "fabricated_result" in result.violations
    assert not result.checks["cpu_work"] and "cpu_rate" not in result.measurements
    assert node.free_units() == 4


async def test_reachable_blocked_endpoint_is_a_leak(node, session):
    # The test runtime has no firewall, so a local closed port answers "refused": packets got through.
    result = await probe(client_for(session, node, VALIDATOR), Canary(blocked="127.0.0.1:1"), cpu_iterations=20000)
    assert "egress_leak" in result.violations and not result.checks["egress_blocked"]


async def test_full_node_is_inconclusive_not_failed(node, session):
    gateway = client_for(session, node, GATEWAY)
    await gateway.call("POST", "/v1/instances", {"instance_id": "order0000001", "tier": "L"})
    result = await probe(client_for(session, node, VALIDATOR), Canary(), cpu_iterations=20000)
    assert not result.conclusive and result.note == "no free capacity" and result.violations == []


async def test_unreachable_node(session, node):
    client = client_for(session, node, VALIDATOR)
    client.base_url = "http://127.0.0.1:1"
    result = await probe(client, Canary())
    assert result.conclusive and not any(result.checks.values()) and set(result.checks) == set(required_checks())


async def test_fill_confirms_free_units_only(node, session):
    gateway = client_for(session, node, GATEWAY)
    await gateway.call("POST", "/v1/instances", {"instance_id": "order0000001"})
    await wait_state(gateway, "order0000001", "running")
    result = await fill(client_for(session, node, VALIDATOR), hold=0.2)
    assert (result.units_total, result.units_orders, result.units_confirmed) == (4, 1, 3)
    assert node.capacity() == {"units_total": 4, "units_orders": 1, "units_probes": 0}


async def test_sample_never_reports_violations(node, session):
    gateway = client_for(session, node, GATEWAY)
    await gateway.call("POST", "/v1/instances", {"instance_id": "order0000001"})
    await wait_state(gateway, "order0000001", "running")
    result = await sample(client_for(session, node, VALIDATOR), {"instance_id": "order0000001", "profile": "closed"})
    assert result is None or result.violations == []


def test_cpu_work_is_checked_against_what_was_asked():
    from atlas_compute.guest import agent
    seed = "s"
    honest = {"digests": [agent.chain(agent.worker_seed(seed, i), 500) for i in range(2)]}
    assert probe_module._cpu_digests_ok(seed, 2, 500, honest)
    # A node that did less and says so, or says nothing useful, proves nothing.
    lazy = {"workers": 1, "iterations": 0, "digests": [agent.chain(agent.worker_seed(seed, 0), 0)]}
    assert not probe_module._cpu_digests_ok(seed, 2, 500, lazy)
    assert not probe_module._cpu_digests_ok(seed, 2, 500, {"digests": honest["digests"][:1], "workers": 1})
    assert not probe_module._cpu_digests_ok(seed, 2, 500, {"digests": "x", "iterations": 10 ** 12})


async def test_refused_probe_fails_every_later_check(node, session):
    node.config.runtime._images = []
    result = await probe(client_for(session, node, VALIDATOR), Canary(), cpu_iterations=20000)
    assert result.conclusive and set(result.checks) == set(required_checks())
    assert result.passed == 2  # it answered and showed its inventory; nothing else


async def test_eviction_during_measurement_is_inconclusive(node, session, monkeypatch):
    gateway = client_for(session, node, GATEWAY)
    original = probe_module.run_agent

    async def evict_first(client, instance_id, params, timeout=240.0):
        if params.get("tests") == ["cpu"]:
            await gateway.call("POST", "/v1/instances", {"instance_id": "order0000001", "tier": "L"})
        return await original(client, instance_id, params, timeout)

    monkeypatch.setattr(probe_module, "run_agent", evict_first)
    result = await probe(client_for(session, node, VALIDATOR), Canary(), cpu_iterations=20000)
    assert not result.conclusive and result.note == "evicted for a tenant order" and result.violations == []


async def test_malformed_answers_are_a_result_not_a_crash(node, session, monkeypatch):
    from atlas_compute.validator.client import Reply

    client = client_for(session, node, VALIDATOR)

    async def junk(method, path, payload=None, timeout=30.0):
        return Reply(200, {"units_total": 4, "units_orders": "none", "instances": 7, "state": ["running"], "report": "x"}, 0.01)

    monkeypatch.setattr(client, "call", junk)
    result = await probe(client, Canary())
    assert result.conclusive and result.passed <= 2
    assert (await fill(client)).units_confirmed == 0


async def test_units_cannot_take_turns_in_a_capacity_test(node, session, monkeypatch):
    # Every instance must hold its memory for the whole hold time; one that answers early confirms nothing.
    original = probe_module.run_agent

    async def early(client, instance_id, params, timeout=240.0):
        return await original(client, instance_id, {**params, "memory_hold_seconds": 0}, timeout)

    monkeypatch.setattr(probe_module, "run_agent", early)
    result = await fill(client_for(session, node, VALIDATOR), hold=0.5)
    assert result.units_total == 4 and result.units_confirmed == 0


def _cpu_agent(solo_seconds, together_seconds, fake=()):
    """A stand-in for run_agent that does the real chains and reports the
    given times: the first call is the single-unit run. Instances in `fake`
    answer with chains that were not worked."""
    from atlas_compute.guest import agent
    calls = []

    async def run(client, instance_id, params, timeout=240.0):
        calls.append(instance_id)
        first = len(calls) == 1
        workers, iterations, seed = params["cpu_workers"], params["cpu_iterations"], params["seed"]
        worked = first or instance_id not in fake
        digests = [agent.chain(agent.worker_seed(seed, i), iterations if worked else 1) for i in range(workers)]
        seconds = solo_seconds if first else together_seconds(instance_id) if callable(together_seconds) else together_seconds
        return {"cpu": {"digests": digests}}, seconds

    return run


UNITS = ["a", "b", "c", "d"]


@pytest.mark.parametrize("solo, together, hint, confirmed", [
    (1.0, 2.0, 0.0, 4),  # every unit keeps 50% of the single-unit speed: SMT siblings both busy
    (1.0, 4.0, 0.0, 0),  # 25%: two vCPUs share each hardware thread
    (4.0, 4.0, 0.0, 4),  # a slow single run alone would lower the bar ...
    (4.0, 4.0, 1.0, 0),  # ... but the node's usual probe rate keeps it up
])
async def test_capacity_cpu_phase(monkeypatch, solo, together, hint, confirmed):
    monkeypatch.setattr(probe_module, "FILL_CPU_ITERATIONS", 300)
    monkeypatch.setattr(probe_module, "FILL_CPU_SHARE", 0.4)
    monkeypatch.setattr(probe_module, "run_agent", _cpu_agent(solo, together))
    result = probe_module.CapacityResult(hotkey="h")
    work = 300 * 2
    assert await probe_module._cpu_phase(None, UNITS, set(UNITS), hint * work, result, None) == confirmed
    assert result.cpu_solo_rate == pytest.approx(work / solo) and result.violations == []


async def test_capacity_needs_memory_and_cpu_from_the_same_unit(monkeypatch):
    monkeypatch.setattr(probe_module, "FILL_CPU_ITERATIONS", 300)
    monkeypatch.setattr(probe_module, "FILL_CPU_SHARE", 0.4)
    monkeypatch.setattr(probe_module, "run_agent", _cpu_agent(1.0, lambda unit: 1.0 if unit in "ab" else 9.0))
    result = probe_module.CapacityResult(hotkey="h")
    # a and b are fast, b and c held their memory: only b passes both.
    assert await probe_module._cpu_phase(None, UNITS, {"b", "c"}, 0.0, result, None) == 1


async def test_capacity_cpu_phase_catches_unworked_chains(monkeypatch):
    monkeypatch.setattr(probe_module, "FILL_CPU_ITERATIONS", 300)
    monkeypatch.setattr(probe_module, "run_agent", _cpu_agent(1.0, 0.5, fake=set(UNITS[1:])))
    result = probe_module.CapacityResult(hotkey="h")
    assert await probe_module._cpu_phase(None, UNITS, set(UNITS), 0.0, result, None) == 0
    assert result.note == "fabricated CPU work" and result.violations == ["fabricated_result"]


async def test_slow_decoys_cannot_dilute_the_sample(monkeypatch):
    # Four fast unworked units hidden among many slow honest ones: only fast units are sampled, so all four are checked.
    monkeypatch.setattr(probe_module, "FILL_CPU_ITERATIONS", 300)
    units = [f"u{i}" for i in range(40)]
    fake = set(units[:4])
    monkeypatch.setattr(probe_module, "run_agent", _cpu_agent(1.0, lambda unit: 0.5 if unit in fake else 50.0, fake=fake))
    result = probe_module.CapacityResult(hotkey="h")
    assert await probe_module._cpu_phase(None, units, set(units), 0.0, result, None) == 0
    assert result.violations == ["fabricated_result"]


async def test_capacity_without_a_verified_probe_confirms_nothing(node, session):
    result = await fill(client_for(session, node, VALIDATOR), hold=0.2, solo_hint=0.0)
    assert result.units_total == 4 and result.units_confirmed == 0 and result.note == "no verified probe yet"
    assert node.capacity()["units_probes"] == 0


async def test_shared_start_waits_for_every_node_and_shuts_out_latecomers():
    import asyncio
    start = probe_module.SharedStart(2, {"cpu": 0.2})
    first = asyncio.create_task(start.arrive("cpu"))
    await asyncio.sleep(0.05)
    assert not first.done()  # waits for the second node
    assert await start.arrive("cpu") and await first
    # A third hotkey that shows up after the stage began takes no part.
    assert not await start.arrive("cpu")

    alone = probe_module.SharedStart(2, {"cpu": 0.1})
    assert await alone.arrive("cpu")  # the other never came: the stage begins after the wait
    gone = probe_module.SharedStart(2, {"cpu": 30.0})
    gone.leave()  # the other node dropped out: nobody waits for it
    assert await asyncio.wait_for(gone.arrive("cpu"), 1.0)


async def test_shared_start_forgets_a_cancelled_arrival():
    import asyncio
    start = probe_module.SharedStart(3, {"cpu": 0.5})
    a = asyncio.create_task(start.arrive("cpu"))
    b = asyncio.create_task(start.arrive("cpu"))
    await asyncio.sleep(0.02)
    a.cancel()
    await asyncio.gather(a, return_exceptions=True)
    start.leave()
    await asyncio.sleep(0.02)
    assert not b.done()  # still waiting for the third node, which is still coming
    assert await start.arrive("cpu") and await b
