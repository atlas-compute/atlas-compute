import pytest

from atlas_compute.validator import scoring
from atlas_compute.validator.scoring import NodeRecord, Params

P = Params()


def probe(passed=10, failed=0, cpu=P.ref_cpu_rate, iops=P.ref_disk_iops, violations=()):
    checks = {f"ok{i}": True for i in range(passed)} | {f"bad{i}": False for i in range(failed)}
    return {"checks": checks, "violations": list(violations), "measurements": {"cpu_rate": cpu, "disk_random_read_iops": iops}}


def test_every_qualified_miner_gets_the_same_share():
    records = [NodeRecord(uid, [probe()], capacity_units=units) for uid, units in ((1, 4), (2, 8), (3, 100))]
    assert scoring.scores(records) == {1: 1.0, 2: 1.0, 3: 1.0}
    assert scoring.weights(scoring.scores(records), owner_uid=0) == {uid: pytest.approx(1 / 3) for uid in (1, 2, 3)}


def test_one_qualified_miner_takes_all_miner_weight():
    records = [NodeRecord(1, [probe()], 4), NodeRecord(2, [], 4)]
    assert scoring.weights(scoring.scores(records), owner_uid=0) == {1: pytest.approx(1.0)}


def test_ten_qualified_miners_get_ten_percent_each():
    records = [NodeRecord(uid, [probe()], 4) for uid in range(1, 11)]
    weights = scoring.weights(scoring.scores(records), owner_uid=0)
    assert weights == {uid: pytest.approx(0.1) for uid in range(1, 11)}


def test_quality_below_the_bar_does_not_qualify():
    assert scoring.scores([NodeRecord(1, [probe(passed=9, failed=1)], 4)])[1] == 1.0
    assert scoring.scores([NodeRecord(1, [probe(passed=8, failed=2)], 4)])[1] == 0.0
    assert scoring.scores([NodeRecord(1, [probe(passed=8, failed=2)], 4)], Params(min_quality=0.8))[1] == 1.0


def test_no_confirmed_capacity_does_not_qualify():
    assert scoring.scores([NodeRecord(1, [probe()], capacity_units=0)])[1] == 0.0
    assert scoring.scores([NodeRecord(1, [probe()], capacity_units=4, usage_units=4)])[1] == 1.0
    # Hosts smaller than four units are not accepted.
    assert scoring.scores([NodeRecord(1, [probe()], capacity_units=3)])[1] == 0.0


def test_violation_or_no_probe_scores_zero():
    result = scoring.scores([NodeRecord(1, [probe(), probe(violations=["egress_leak"])], 4, 4), NodeRecord(2, [], 4, 4)])
    assert result == {1: 0.0, 2: 0.0}


def test_speed_is_reported_but_does_not_change_the_share():
    fast = scoring.performance([probe(cpu=P.ref_cpu_rate * 1.3, iops=P.ref_disk_iops * 1.3)], P)
    slow = scoring.performance([probe(cpu=P.ref_cpu_rate * 0.7, iops=P.ref_disk_iops * 0.7)], P)
    assert fast == pytest.approx(1.3) and slow == pytest.approx(0.7)
    records = [NodeRecord(1, [probe(cpu=P.ref_cpu_rate * 1.3)], 4), NodeRecord(2, [probe(cpu=P.ref_cpu_rate * 0.7)], 4)]
    assert scoring.scores(records) == {1: 1.0, 2: 1.0}


def test_weights_normalize_and_skip_zero():
    weights = scoring.weights({1: 3.0, 2: 1.0, 3: 0.0}, owner_uid=0)
    assert weights == {1: pytest.approx(0.75), 2: pytest.approx(0.25)}


def test_no_earner_sends_everything_to_the_owner_uid():
    assert scoring.weights({1: 0.0, 2: 0.0}, owner_uid=7) == {7: 1.0}
    assert scoring.weights({}, owner_uid=7) == {7: 1.0}


def test_burn_share():
    weights = scoring.weights({1: 1.0, 2: 1.0}, owner_uid=0, params=Params(burn_share=0.5))
    assert weights == {0: pytest.approx(0.5), 1: pytest.approx(0.25), 2: pytest.approx(0.25)}
    assert sum(scoring.weights({1: 1.0}, owner_uid=0, params=Params(burn_share=1.0)).values()) == pytest.approx(1.0)


def test_owner_uid_never_earns_as_a_miner():
    assert scoring.weights({0: 5.0, 1: 1.0}, owner_uid=0) == {1: pytest.approx(1.0)}


def test_unregistered_owner_is_never_replaced_by_another_uid():
    assert scoring.weights({1: 0.0, 2: 0.0}, owner_uid=None) == {}
    assert scoring.weights({1: 1.0, 2: 3.0}, owner_uid=None, params=Params(burn_share=0.5)) == {1: pytest.approx(0.25), 2: pytest.approx(0.75)}


def test_odd_numbers_from_a_node_do_not_break_scoring():
    odd = {"checks": {"ok": True}, "violations": [], "measurements": {"cpu_rate": "fast", "disk_random_read_iops": float("nan")}}
    assert scoring.scores([NodeRecord(1, [odd], 4)])[1] == 0.0  # no usable speed: below the floor
    assert scoring.scores([NodeRecord(1, [odd, probe(), probe()], 4)])[1] == 1.0
    assert scoring.performance([odd], P) == P.performance_min


def test_hardware_floor():
    def score(cpu_share, iops):
        return scoring.scores([NodeRecord(1, [probe(cpu=P.ref_cpu_rate * cpu_share, iops=iops)], 4)])[1]

    assert score(0.3, 5_000) == 1.0
    assert score(0.29, 30_000) == 0.0  # CPU below 30% of the reference host
    assert score(1.0, 4_999) == 0.0  # disk below 5,000 random reads per second
    # CPU: the fastest verified probe shows the hardware, however busy tenants kept it at other times.
    busy = [probe(cpu=P.ref_cpu_rate * 0.2), probe(cpu=P.ref_cpu_rate * 0.2), probe()]
    assert scoring.scores([NodeRecord(1, busy, 4)])[1] == 1.0
    assert scoring.scores([NodeRecord(1, [probe(cpu=P.ref_cpu_rate * 0.25)], 4)], Params(min_cpu_share=0.25))[1] == 1.0


def test_missing_disk_rates_count_as_zero():
    probes = [probe(), probe(iops=0), probe(iops=float("nan"))]
    assert scoring.median_disk_iops(probes) == 0.0
    assert scoring.scores([NodeRecord(1, probes, 4)])[1] == 0.0


def test_report_agrees_with_the_verdict_and_names_what_is_missing():
    params = Params()
    good = NodeRecord(1, [probe()], 4)
    report = scoring.report(good, params)
    assert report["qualified"] is scoring.qualified(good, params) is True
    assert all(item["ok"] for item in report["requirements"])

    slow = NodeRecord(2, [probe(cpu=1_000_000.0)], 2)
    report = scoring.report(slow, params)
    assert report["qualified"] is scoring.qualified(slow, params) is False
    missing = {item["name"] for item in report["requirements"] if not item["ok"]}
    assert missing == {"cpu_rate", "units"}

    empty = scoring.report(NodeRecord(3), params)
    assert empty["qualified"] is False and {"probes", "quality"} <= {i["name"] for i in empty["requirements"] if not i["ok"]}
