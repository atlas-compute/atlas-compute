"""From probe results to weights. Pure functions: no network, no clock.

Every qualified miner gets the same share of miner weight: with ten
qualified miners each one gets 10%. A miner is qualified when, over the
window,

- it has probe results and none of them has a violation,
- the share of checks it passed (quality) is at least `min_quality`,
- its fastest verified CPU rate is at least `min_cpu_share` of the
  reference host's and its median random-read IOPS at least `min_disk_iops`,
- the last capacity test confirmed at least `min_units` units, rented
  units included.

A node whose units are all rented has no free unit for most probes. When
a probe of the window found no free unit and the gateway's settlement feed
shows tenants paying for all of the node's units, its conclusive probes
from the longer history window are scored together with the window's: the
same quality bar applies, and a violation in either disqualifies it. Once
the window has `min_recent` conclusive probes, they must also clear the bar
on their own.

Admission (the approved list) is applied before scoring: a hotkey that is
not approved has no probe results here and never qualifies.
"""

from __future__ import annotations

import math
import statistics
from dataclasses import dataclass, field

from ..tiers import MIN_HOST_UNITS


@dataclass(frozen=True)
class Params:
    min_quality: float = 0.9  # share of checks passed across the window
    min_units: float = float(MIN_HOST_UNITS)  # units confirmed by the capacity test, rented units included
    min_recent: int = 3  # fully rented: conclusive probes in the window from which they alone must clear min_quality
    ref_cpu_rate: float = 9_000_000.0  # hash-chain steps per second of the reference host (Ryzen 7 7700 class), both workers of an S instance
    ref_disk_iops: float = 30_000.0  # random 4 KiB reads per second of the reference host
    min_cpu_share: float = 0.3  # the fastest verified CPU rate must reach this share of ref_cpu_rate
    min_disk_iops: float = 5_000.0  # median random 4 KiB reads per second; spinning disks manage a few hundred
    cpu_weight: float = 0.7  # performance is reported by `atlas-validator scores`; it does not change the share
    performance_min: float = 0.5
    performance_max: float = 1.5
    burn_share: float = 0.0  # share of miner weight sent to the subnet owner's UID


@dataclass
class NodeRecord:
    uid: int
    probes: list[dict] = field(default_factory=list)  # ProbeResult.to_json() of the probes that count
    capacity_units: float = 0.0  # rented units plus confirmed free units
    usage_units: float = 0.0
    fully_rented: bool = False  # probes include conclusive ones from before the window
    recent: list[dict] = field(default_factory=list)  # fully rented: the window's own conclusive probes


def number(value) -> float:
    """A finite float, or 0.0 for anything else a node may have sent."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return 0.0
    return number if math.isfinite(number) else 0.0


def quality(probes: list[dict]) -> float:
    passed = sum(sum(bool(ok) for ok in probe["checks"].values()) for probe in probes)
    total = sum(len(probe["checks"]) for probe in probes)
    return passed / total if total else 0.0


def performance(probes: list[dict], params: Params) -> float:
    cpu = [number(p["measurements"].get("cpu_rate")) / params.ref_cpu_rate for p in probes]
    disk = [number(p["measurements"].get("disk_random_read_iops")) / params.ref_disk_iops for p in probes]
    cpu, disk = [value for value in cpu if value > 0], [value for value in disk if value > 0]
    if not cpu or not disk:
        return params.performance_min
    ratio = math.exp(params.cpu_weight * math.log(statistics.median(cpu)) + (1 - params.cpu_weight) * math.log(statistics.median(disk)))
    return min(params.performance_max, max(params.performance_min, ratio))


def best_cpu_rate(probes: list[dict]) -> float:
    """The fastest verified CPU rate. The work is recomputed and timed on the
    validator's clock, so it cannot be claimed faster than the hardware is;
    the best of the window shows the hardware, not how busy tenants kept it."""
    rates = [number(p["measurements"].get("cpu_rate")) for p in probes if isinstance(p.get("measurements"), dict)]
    return max(rates, default=0.0)


def median_disk_iops(probes: list[dict]) -> float:
    """Every probe that was scored counts; a missing or malformed rate is 0."""
    values = [number(p["measurements"].get("disk_random_read_iops")) if isinstance(p.get("measurements"), dict) else 0.0
              for p in probes if p.get("checks")]
    return statistics.median([max(value, 0.0) for value in values]) if values else 0.0


def fast_enough(probes: list[dict], params: Params) -> bool:
    """The hardware floor: CPU and disk speed as measured by the probes."""
    return best_cpu_rate(probes) >= params.min_cpu_share * params.ref_cpu_rate and median_disk_iops(probes) >= params.min_disk_iops


def violated(probes: list[dict]) -> bool:
    return any(probe.get("violations") for probe in probes)


def qualified(record: NodeRecord, params: Params) -> bool:
    if not record.probes or violated(record.probes) or record.capacity_units < params.min_units:
        return False
    if quality(record.probes) < params.min_quality or not fast_enough(record.probes, params):
        return False
    # Earlier passes must not hide failures now: once the window has a few
    # conclusive probes of its own, they must clear the bar by themselves.
    return len(record.recent) < params.min_recent or quality(record.recent) >= params.min_quality


def report(record: NodeRecord, params: Params) -> dict:
    """Where one miner stands against each requirement, with its own numbers
    only. `qualified` is the same verdict `qualified()` gives."""
    probes = record.probes
    found = sorted({str(v) for probe in probes for v in probe.get("violations") or []})
    quality_now, cpu, disk = quality(probes), best_cpu_rate(probes), median_disk_iops(probes)
    cpu_need = params.min_cpu_share * params.ref_cpu_rate
    requirements = [
        {"name": "probes", "value": len(probes), "need": 1, "ok": bool(probes)},
        {"name": "violations", "value": len(found), "need": 0, "ok": not found},
        {"name": "quality", "value": round(quality_now, 4), "need": params.min_quality, "ok": bool(probes) and quality_now >= params.min_quality},
        {"name": "cpu_rate", "value": round(cpu), "need": round(cpu_need), "ok": cpu >= cpu_need},
        {"name": "disk_iops", "value": round(disk), "need": round(params.min_disk_iops), "ok": disk >= params.min_disk_iops},
        {"name": "units", "value": round(record.capacity_units, 2), "need": params.min_units, "ok": record.capacity_units >= params.min_units},
    ]
    if record.fully_rented and len(record.recent) >= params.min_recent:
        recent = quality(record.recent)
        requirements.append({"name": "recent_quality", "value": round(recent, 4), "need": params.min_quality, "ok": recent >= params.min_quality})
    return {"qualified": qualified(record, params), "fully_rented": record.fully_rented, "violations": found, "requirements": requirements}


def scores(records: list[NodeRecord], params: Params = Params()) -> dict[int, float]:
    """1.0 for a qualified miner, 0.0 for any other."""
    return {record.uid: 1.0 if qualified(record, params) else 0.0 for record in records}


def weights(node_scores: dict[int, float], owner_uid: int | None, params: Params = Params()) -> dict[int, float]:
    """Normalized weights. When no node has earned anything, all weight goes
    to the owner's UID, whose miner emission is not paid out. Without a
    registered owner UID nothing is burned, and an empty result means there
    is nothing to submit."""
    earned = {uid: score for uid, score in node_scores.items() if score > 0 and uid != owner_uid and math.isfinite(score)}
    total = sum(earned.values())
    if owner_uid is None:
        return {uid: score / total for uid, score in earned.items()} if total > 0 else {}
    if total <= 0:
        return {owner_uid: 1.0}
    share = 1.0 - min(max(params.burn_share, 0.0), 1.0)
    result = {uid: share * score / total for uid, score in earned.items()}
    burned = 1.0 - sum(result.values())
    if burned > 1e-12:
        result[owner_uid] = burned
    return {uid: weight for uid, weight in result.items() if weight > 0}
