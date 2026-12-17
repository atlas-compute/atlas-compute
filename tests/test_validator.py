import asyncio
import json

import pytest

from atlas_compute.validator.chain import Neuron, Snapshot, axon_address
from atlas_compute.validator.probe import CapacityResult, ProbeResult
from atlas_compute.validator.validator import Settings, Validator

from conftest import MINER, STRANGER, VALIDATOR

FAST = {"cpu_rate": 9_000_000.0, "disk_random_read_iops": 30_000.0}  # a host above the hardware floor


class FakeChain:
    def __init__(self, neurons):
        self.neurons, self.set = neurons, []

    def snapshot(self):
        return Snapshot(100, "owner-hotkey", self.neurons)

    def set_weights(self, weights):
        self.set.append(weights)


def test_axon_address():
    assert axon_address({"ip": 3405803783, "port": 8091, "ip_type": 4}) == "203.0.113.7:8091"
    assert axon_address({"ip": 0, "port": 0}) is None and axon_address(None) is None


async def test_round_then_weights(node, tmp_path, monkeypatch):
    import atlas_compute.validator.probe as probe_module
    from atlas_compute.validator.scoring import Params

    # The test machine runs every instance itself: short CPU work, and no hardware floor.
    monkeypatch.setattr(probe_module, "FILL_CPU_ITERATIONS", 20000)
    monkeypatch.setattr(probe_module, "FILL_CPU_SHARE", 0.05)
    axon = node.url.removeprefix("http://")
    neurons = [Neuron(0, "owner-hotkey", None, True), Neuron(1, VALIDATOR.ss58_address, "127.0.0.1:1", True), Neuron(2, MINER.ss58_address, axon, False)]
    chain = FakeChain(neurons)
    validator = Validator(chain, VALIDATOR, Settings(state_dir=tmp_path / "validator", samples_per_round=0, capacity_hold=0.2,
                                                     params=Params(min_cpu_share=0.0, min_disk_iops=0.0)))
    assert [n.uid for n in validator.targets(neurons)] == [2]

    weights, scores = validator.weights()
    assert weights == {0: 1.0} and scores == {2: 0.0}

    import atlas_compute.validator.validator as module
    original = module.probe
    module.probe = lambda client, canary: original(client, canary, cpu_iterations=20000)
    try:
        await validator.probe_round(neurons)
    finally:
        module.probe = original
    await validator.capacity_round(neurons)
    assert validator.capacity[MINER.ss58_address]["units_confirmed"] == 4

    weights, scores = validator.weights()
    assert scores[2] > 0 and weights == {2: 1.0}

    # Each node is told its own standing, and nothing about anyone else.
    assert set(validator.reports) == {MINER.ss58_address}
    await validator.send_reports()
    stored = json.loads(node.reports_file.read_text())[VALIDATOR.ss58_address]["report"]
    assert stored["hotkey"] == MINER.ss58_address and stored["qualified"] is True
    assert stored["last_capacity"]["units_confirmed"] == 4 and stored["last_probe"]["total"] > 0

    reloaded = Validator(chain, VALIDATOR, Settings(state_dir=tmp_path / "validator"))
    assert len(reloaded.probes) == 1 and reloaded.capacity == validator.capacity


def test_owner_uid_is_none_when_the_owner_is_not_registered():
    assert Snapshot(1, "owner-hotkey", [Neuron(0, "someone-else", None, False)]).owner_uid is None


def test_capacity_never_counts_the_same_units_twice():
    from atlas_compute.validator.validator import build_records
    ok = {"hotkey": "a", "at": 100.0, "checks": {"x": True}, "violations": [], "measurements": dict(FAST)}
    capacity = {"a": {"at": 100.0, "units_confirmed": 8, "units_total": 8}}
    record = build_records([(1, "a")], [ok], capacity, {"a": 8.0}, 1000.0, 200.0)[0]
    assert (record.capacity_units, record.usage_units) == (8.0, 8.0)


def test_unexplained_refusals_count_as_failed_probes():
    from atlas_compute.validator.validator import build_records
    ok = {"hotkey": "a", "at": 100.0, "checks": {"x": True}, "violations": [], "measurements": dict(FAST)}
    full = {"hotkey": "a", "at": 100.0, "conclusive": False, "checks": {}, "violations": [], "measurements": dict(FAST)}
    sample = {"hotkey": "a", "at": 100.0, "kind": "sample", "checks": {"x": False}, "violations": [], "measurements": dict(FAST)}
    args = ({}, 1000.0, 200.0)
    assert len(build_records([(1, "a")], [ok, full, sample], {}, *args)[0].probes) == 1
    assert len(build_records([(1, "a")], [ok, full, full, full], {}, *args)[0].probes) == 3
    assert len(build_records([(1, "a")], [ok, full, full, full], {}, {"a": 2.0}, 1000.0, 200.0)[0].probes) == 1


def measured_validator(tmp_path, **settings):
    neurons = [Neuron(0, "owner-hotkey", None, True), Neuron(1, MINER.ss58_address, "127.0.0.1:1", False),
               Neuron(2, STRANGER.ss58_address, "127.0.0.1:2", False), Neuron(3, VALIDATOR.ss58_address, "127.0.0.1:3", True)]
    validator = Validator(FakeChain(neurons), VALIDATOR, Settings(state_dir=tmp_path / "validator", **settings))
    for key in (MINER, STRANGER):
        validator.record(ProbeResult(hotkey=key.ss58_address, checks={"ok": True}, measurements=dict(FAST)))
        validator.record_capacity(CapacityResult(hotkey=key.ss58_address, units_confirmed=100, units_total=100))
    return validator, neurons


def test_approval_excludes_stored_measurements_and_usage(tmp_path):
    path = tmp_path / "miners.json"
    path.write_text(json.dumps([MINER.ss58_address]))
    validator, neurons = measured_validator(tmp_path, miners_file=path, usage=lambda: {STRANGER.ss58_address: 100})
    assert [n.uid for n in validator.targets(neurons)] == [1]
    weights, scores = validator.weights()
    assert weights == {1: 1.0} and scores == {0: 0.0, 1: 1.0, 2: 0.0, 3: 0.0}
    # Removal masks results on disk too, including after a restart.
    path.write_text("[]")
    assert validator.weights() == ({0: 1.0}, {0: 0.0, 1: 0.0, 2: 0.0, 3: 0.0})
    assert validator.targets(neurons) == []
    restarted = Validator(validator.chain, VALIDATOR, validator.settings)
    assert restarted.weights() == validator.weights()
    validator.chain.neurons = neurons[1:]
    assert validator.weights()[0] == {}
    path.write_text(json.dumps([STRANGER.ss58_address]))
    assert validator.weights()[0] == {2: 1.0}


async def test_rounds_reload_and_only_measure_approved_miners(tmp_path, monkeypatch, caplog):
    import atlas_compute.validator.validator as module

    path = tmp_path / "miners.json"
    path.write_text(json.dumps([MINER.ss58_address]))
    validator, neurons = measured_validator(tmp_path, miners_file=path, samples_per_round=0)
    probed, filled = [], []

    async def probe(client, canary):
        probed.append(client.miner_hotkey)
        return ProbeResult(client.miner_hotkey)

    async def fill(client, hold, solo_hint=0.0, start=None):
        filled.append(client.miner_hotkey)
        return CapacityResult(client.miner_hotkey)

    monkeypatch.setattr(module, "probe", probe)
    monkeypatch.setattr(module, "fill", fill)
    for contents, expected in ((json.dumps([MINER.ss58_address]), [MINER.ss58_address]),
                               ("[]", []), ("broken", []),
                               (json.dumps([STRANGER.ss58_address]), [STRANGER.ss58_address])):
        path.write_text(contents)
        probed.clear()
        filled.clear()
        await validator.probe_round(neurons)
        await validator.capacity_round(neurons)
        assert probed == filled == expected
    assert sum("keeping the last good" in r.message for r in caplog.records) == 2


async def test_weights_loop_reloads_and_retains_last_good_list(tmp_path, monkeypatch, caplog):
    path = tmp_path / "miners.json"
    path.write_text(json.dumps([MINER.ss58_address]))
    validator, _ = measured_validator(tmp_path, miners_file=path)
    changes = iter([json.dumps([MINER.ss58_address]), "[]", "broken", "broken", json.dumps([STRANGER.ss58_address])])

    async def cycle(seconds):
        contents = next(changes, None)
        if contents is None:
            raise asyncio.CancelledError
        path.write_text(contents)

    monkeypatch.setattr(asyncio, "sleep", cycle)
    with pytest.raises(asyncio.CancelledError):
        await validator.weights_loop()
    assert validator.chain.set == [{1: 1.0}, {0: 1.0}, {0: 1.0}, {0: 1.0}, {2: 1.0}]
    assert sum("keeping the last good" in r.message for r in caplog.records) == 2


def test_scores_cli_matches_approval_filtered_validator(tmp_path, capsys):
    from atlas_compute.cli import validator_main

    path = tmp_path / "miners.json"
    path.write_text(json.dumps([MINER.ss58_address]))
    validator, _ = measured_validator(tmp_path, miners_file=path)
    validator_main(["scores", "--state-dir", str(validator.settings.state_dir), "--miners-file", str(path)])
    rows = {line.split()[0]: line.split() for line in capsys.readouterr().out.splitlines()[1:]}
    expected = validator.weights()[1]
    assert float(rows[MINER.ss58_address][6]) == pytest.approx(expected[1])
    assert float(rows[STRANGER.ss58_address][6]) == expected[2] == 0.0
    assert rows[STRANGER.ss58_address][-2:] == ["not", "approved"]


def _entry(at, conclusive=True, ok=True, violations=()):
    return {"hotkey": "a", "at": at, "conclusive": conclusive, "checks": {"x": ok} if conclusive else {},
            "violations": list(violations), "measurements": dict(FAST)}


def _full_node(probes, paid=8.0, total=8, history=7 * 86400.0):
    from atlas_compute.validator import scoring
    from atlas_compute.validator.validator import build_records
    now = 10 * 86400.0
    capacity = {"a": {"at": now - 3600, "units_confirmed": 0, "units_total": total}}
    record = build_records([(1, "a")], probes, capacity, {"a": paid}, 86400.0, now, history=history)[0]
    return record, scoring.scores([record])[1]


def test_fully_rented_node_is_judged_on_its_earlier_probes():
    now = 10 * 86400.0
    earlier = [_entry(now - 3 * 86400 + i) for i in range(10)]
    full = [_entry(now - 3600 + i, conclusive=False) for i in range(5)]
    record, score = _full_node(earlier + full)
    assert record.fully_rented and len(record.probes) == 10 and score == 1.0
    # Without the history it has nothing to be judged on, as before.
    assert _full_node(full, history=0.0)[1] == 0.0


def test_fully_rented_needs_the_gateway_to_vouch_for_every_unit():
    now = 10 * 86400.0
    probes = [_entry(now - 3 * 86400)] + [_entry(now - 3600, conclusive=False)]
    record, score = _full_node(probes, paid=4.0, total=8)
    assert not record.fully_rented and score == 0.0


def test_fully_rented_window_failures_and_old_violations_still_count():
    now = 10 * 86400.0
    earlier = [_entry(now - 3 * 86400 + i) for i in range(9)]
    full = [_entry(now - 3600, conclusive=False)]
    assert _full_node(earlier + full + [_entry(now - 1800, ok=False)])[1] == 1.0  # 9 of 10 passed
    assert _full_node(earlier + full + [_entry(now - 1800, ok=False)] * 2)[1] == 0.0  # 9 of 11
    assert _full_node(earlier + [_entry(now - 2 * 86400, violations=["egress_leak"])] + full)[1] == 0.0
    assert _full_node(earlier + [_entry(now - 3600, conclusive=False, violations=["zombie_instance"])])[1] == 0.0


def test_probes_older_than_the_history_are_not_used():
    now = 10 * 86400.0
    record, score = _full_node([_entry(now - 8 * 86400)] + [_entry(now - 3600, conclusive=False)])
    assert record.probes == [] and score == 0.0


def test_validator_keeps_probes_for_the_history_window(tmp_path):
    import time
    validator, _ = measured_validator(tmp_path)
    old = {"hotkey": MINER.ss58_address, "kind": "probe", "at": time.time() - 3 * 86400, "checks": {"ok": True}, "violations": [], "measurements": dict(FAST)}
    validator.probes.append(old)
    validator.prune()
    assert old in validator.probes
    validator.probes.append({**old, "at": time.time() - 8 * 86400})
    validator.prune()
    assert all(entry["at"] > time.time() - 7 * 86400 - 60 for entry in validator.probes)


def test_current_failures_are_not_hidden_by_earlier_passes():
    now = 10 * 86400.0
    earlier = [_entry(now - 3 * 86400 + i) for i in range(288)]
    failed = [_entry(now - 3600 + i, ok=False) for i in range(31)]
    record, score = _full_node(earlier + failed + [_entry(now - 1800, conclusive=False)])
    assert record.fully_rented and score == 0.0
    # One or two timed-out probes while full are judged together with the history.
    assert _full_node(earlier + failed[:2] + [_entry(now - 1800, conclusive=False)])[1] == 1.0


def test_shrinking_the_reported_capacity_does_not_make_a_node_fully_rented(tmp_path):
    import time
    validator, _ = measured_validator(tmp_path)
    hotkey = MINER.ss58_address
    validator.record_capacity(CapacityResult(hotkey=hotkey, units_confirmed=8, units_total=8))
    validator.record_capacity(CapacityResult(hotkey=hotkey, units_confirmed=0, units_total=1))
    entry = validator.capacity[hotkey]
    assert entry["units_total"] == 1 and entry["units_peak"] == 100  # measured_validator recorded 100 first
    from atlas_compute.validator.validator import build_records
    now = time.time()
    probes = [{"hotkey": hotkey, "at": now - 2 * 86400, "checks": {"x": True}, "violations": [], "measurements": dict(FAST)},
              {"hotkey": hotkey, "at": now - 60, "conclusive": False, "checks": {}, "violations": [], "measurements": dict(FAST)}]
    record = build_records([(1, hotkey)], probes, validator.capacity, {hotkey: 1.0}, 86400.0, now, history=7 * 86400.0)[0]
    assert not record.fully_rented
    # A peak older than the history window no longer counts.
    validator.capacity[hotkey]["units_peak_at"] = now - 8 * 86400
    record = build_records([(1, hotkey)], probes, validator.capacity, {hotkey: 1.0}, 86400.0, now, history=7 * 86400.0)[0]
    assert record.fully_rented


def test_stale_usage_feed_counts_as_no_feed(tmp_path):
    import os
    import time
    from atlas_compute.cli import _usage
    path = tmp_path / "usage.json"
    path.write_text(json.dumps({"a": 4}))
    assert _usage(str(path)) == {"a": 4.0}
    old = time.time() - 4 * 3600
    os.utime(path, (old, old))
    assert _usage(str(path)) == {}


def test_fabricated_capacity_work_disqualifies():
    from atlas_compute.validator import scoring
    from atlas_compute.validator.validator import build_records
    ok = {"hotkey": "a", "at": 100.0, "checks": {"x": True}, "violations": [], "measurements": dict(FAST)}
    capacity = {"a": {"at": 100.0, "units_confirmed": 0, "units_total": 8, "violations": ["fabricated_result"]}}
    record = build_records([(1, "a")], [ok], capacity, {}, 1000.0, 200.0)[0]
    assert scoring.scores([record])[1] == 0.0 and scoring.violated(record.probes)


def test_capacity_violation_outlives_a_later_clean_test(tmp_path):
    import time
    from atlas_compute.validator import scoring
    validator, neurons = measured_validator(tmp_path)
    hotkey = MINER.ss58_address
    validator.record_capacity(CapacityResult(hotkey=hotkey, units_confirmed=0, units_total=8, violations=["fabricated_result"]))
    validator.record_capacity(CapacityResult(hotkey=hotkey, units_confirmed=8, units_total=8))
    scores = scoring.scores(validator.records(neurons))
    assert scores[1] == 0.0 and scores[2] == 1.0


def test_capacity_baseline_is_the_fastest_probe(tmp_path):
    validator, _ = measured_validator(tmp_path)
    hotkey = MINER.ss58_address
    for rate in (4_500_000.0, 4_500_000.0):
        validator.record(ProbeResult(hotkey=hotkey, checks={"ok": True}, measurements={"cpu_rate": rate}))
    assert validator.usual_cpu_rate(hotkey) == FAST["cpu_rate"]
    assert validator.usual_cpu_rate("unknown") == 0.0
