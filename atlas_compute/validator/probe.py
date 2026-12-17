"""What a validator does to one node: start a probe instance, measure inside
it, destroy it, and check the answers along the way.

What the validator can check itself, it does. CPU work is a hash chain whose
length and width the validator chose and recomputes, timed on the validator's
own clock, so it cannot be claimed without being computed. Every answer is
bound to the node's hotkey by signature.

The other measurements (memory, disk, nested virtualization, egress) are
produced inside the instance and reach the validator through the node, so a
node that fabricates them is not caught by a single probe. They are evidence,
weighed over many probes and against what tenants experience; they are not
proof. Nothing a node sends is trusted for its shape or size either: fields
are read defensively and bounded.
"""

from __future__ import annotations

import asyncio
import base64
import json
import math
import multiprocessing
import os
import secrets
import time
from concurrent.futures import ProcessPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ..guest import agent
from ..tiers import TIERS
from .client import NodeClient, NodeError

AGENT_SOURCE = Path(agent.__file__).read_text()

START_TIMEOUT = 330.0  # seconds a probe may take to answer
READY_TARGET = 60.0  # seconds from request to a usable instance
CPU_ITERATIONS = 10_000_000  # per worker: long enough that request and start-up overhead stay small against the work
MAX_EXIT_NS = 60_000  # above this, the host is taken to be virtual itself
MIN_FILL_MIB_PER_SECOND = 200.0
FILL_SHARE = 0.80  # share of an instance's memory a probe writes to
MAX_STEAL = 0.10
BLOCKED_OUTCOMES = ("timeout", "unreachable")
VIOLATIONS = ("fabricated_result", "egress_leak", "zombie_instance", "nested_host")
HOLD_SECONDS = 20.0  # how long every instance of a capacity test keeps its memory
FILL_CONCURRENCY = 8  # creations and deletions in flight during a capacity test
FILL_CPU_ITERATIONS = 12_000_000  # per worker, for the capacity test's CPU phase
# Each unit's CPU rate with every unit busy, against one unit busy alone. With
# every hardware thread busy, SMT siblings share a core: measured on honest
# hosts this keeps about half the single-unit rate (0.49 to 0.54). Two vCPUs
# on one thread halve it again.
FILL_CPU_SHARE = 0.40
FILL_CPU_VERIFY = 4  # chains of the all-at-once run recomputed, chosen at random among the units that would be confirmed
FILL_TTL = 1500  # seconds a capacity test instance may live; the test has CAPACITY_DEADLINE in all
MEMORY_STAGE_WAIT = 360.0  # seconds the memory stage waits for other nodes after the first is ready
CPU_STAGE_WAIT = 240.0  # the same for the CPU stage
# Every conclusive probe is scored against this whole list: a check that was
# never reached because an earlier step failed counts as failed.
REQUIRED = ("answers", "reachable", "accepts_probe", "starts", "ready_in_time", "cpu_work", "cpu_not_stolen", "agent_runs",
            "vcpus", "memory_size", "memory_usable", "disk_size", "disk_works", "nested_kvm", "physical_host",
            "lease_delivered", "state_consistent", "destroyed", "gone_after_destroy")


def _obj(value) -> dict:
    return value if isinstance(value, dict) else {}


def _num(value) -> float:
    """A finite number, or 0.0 for anything else a node may have sent."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    return float(value) if math.isfinite(value) else 0.0


def required_checks(canary: "Canary | None" = None) -> tuple[str, ...]:
    extra = () if canary is None else tuple(name for name, endpoint in (("egress_blocked", canary.blocked), ("egress_allowed", canary.allowed)) if endpoint)
    return REQUIRED + extra


@dataclass
class Canary:
    """Two endpoints the validator controls, used to test a closed instance:
    one on the probe's allow list, one that is not."""

    allowed: str = ""  # "ip:port"
    blocked: str = ""  # "ip:port"

    @staticmethod
    def _target(text: str) -> dict:
        host, port = text.rsplit(":", 1)
        return {"host": host, "port": int(port)}

    def targets(self) -> list[dict]:
        return [self._target(text) for text in (self.allowed, self.blocked) if text]


@dataclass
class ProbeResult:
    hotkey: str
    kind: str = "probe"  # "probe" | "sample"
    at: float = field(default_factory=time.time)
    conclusive: bool = True  # False: nothing could be learned (no free capacity, evicted)
    checks: dict[str, bool] = field(default_factory=dict)
    violations: list[str] = field(default_factory=list)
    measurements: dict[str, float] = field(default_factory=dict)
    note: str = ""

    @property
    def passed(self) -> int:
        return sum(self.checks.values())

    def to_json(self) -> dict:
        return asdict(self)


def agent_program(params: dict) -> bytes:
    """The validator's own copy of the agent with its parameters built in, to
    be piped into `python3 -` inside the instance."""
    return f"import json\nPARAMS = json.loads({json.dumps(json.dumps(params))})\n{AGENT_SOURCE}".encode()


async def run_agent(client: NodeClient, instance_id: str, params: dict, timeout: float = 240.0) -> tuple[dict | None, float]:
    """Runs the agent in an instance. Returns (report, seconds on our clock)."""
    reply = await client.call("POST", f"/v1/instances/{instance_id}/exec", {
        "command": "python3 -", "stdin_b64": base64.b64encode(agent_program(params)).decode(), "timeout": timeout,
    }, timeout=timeout + 15)
    if reply.status != 200 or reply.data.get("exit_code") != 0:
        return None, reply.seconds
    try:
        report = json.loads(base64.b64decode(str(reply.data.get("stdout_b64", ""))))
    except (ValueError, RecursionError):
        return None, reply.seconds
    return (report if isinstance(report, dict) else None), reply.seconds


async def _wait_running(client: NodeClient, instance_id: str, timeout: float) -> tuple[str, dict]:
    deadline = time.monotonic() + timeout
    view: dict = {}
    while time.monotonic() < deadline:
        reply = await client.call("GET", f"/v1/instances/{instance_id}")
        view = reply.data
        if reply.status != 200 or view.get("state") != "starting":
            break
        await asyncio.sleep(1.0)
    return str(view.get("state", "unknown")), view


def _cpu_digests_ok(seed: str, workers: int, iterations: int, report: dict) -> bool:
    """Recomputes the chain with the length and width this validator asked
    for. What the node says it ran is not consulted."""
    digests = report.get("digests")
    if not isinstance(digests, list) or len(digests) != workers:
        return False
    return all(isinstance(digest, str) and agent.chain(agent.worker_seed(seed, index), iterations) == digest
               for index, digest in enumerate(digests))


_verifier: ProcessPoolExecutor | None = None


async def verify_cpu(seed: str, workers: int, iterations: int, report: dict) -> bool:
    """`_cpu_digests_ok` in another process. The hash loop holds the GIL; run
    here, it would hold up the clock of every node being timed at the moment."""
    global _verifier
    if _verifier is None:
        _verifier = ProcessPoolExecutor(max_workers=max(1, min(4, (os.cpu_count() or 2) - 1)), mp_context=multiprocessing.get_context("spawn"))
    return await asyncio.get_running_loop().run_in_executor(_verifier, _cpu_digests_ok, seed, workers, iterations, report)


def _outcome(report: dict, endpoint: str) -> str:
    target = Canary._target(endpoint)
    targets = _obj(report.get("egress")).get("targets")
    for entry in targets if isinstance(targets, list) else []:
        if _obj(entry).get("host") == target["host"] and _obj(entry).get("port") == target["port"]:
            return str(entry.get("outcome"))
    return "missing"


def _memory_ok(memory: dict, wanted_mib: int, hold: float = 0.0) -> bool:
    return memory.get("verified") is True and _num(memory.get("filled_mib")) >= wanted_mib \
        and _num(memory.get("fill_mib_per_second")) >= MIN_FILL_MIB_PER_SECOND \
        and memory.get("major_faults") == 0 and _num(memory.get("held_seconds")) >= hold


async def _was_evicted(client: NodeClient, instance_id: str) -> bool:
    try:
        shown = await client.call("GET", f"/v1/instances/{instance_id}")
    except NodeError:
        return False
    return "evicted" in str(shown.data.get("error", ""))


async def probe(client: NodeClient, canary: Canary, tier_name: str = "S", cpu_iterations: int = CPU_ITERATIONS) -> ProbeResult:
    """One full probe of a node. Never raises: an unreachable or lying node
    is a result, not an error."""
    result = ProbeResult(hotkey=client.miner_hotkey)
    tier = TIERS[tier_name]
    instance_id = secrets.token_hex(8)
    created = existed = False
    try:
        inventory = await client.call("GET", "/v1/inventory")
        result.checks["reachable"] = inventory.status == 200
        if inventory.status != 200:
            return result
        free = _num(inventory.data.get("units_total")) - _num(inventory.data.get("units_orders")) - _num(inventory.data.get("units_probes"))
        if free < tier.units:
            result.conclusive, result.note = False, "no free capacity"
            return result
        epoch = secrets.randbelow(1 << 31) + 1
        started = time.monotonic()
        reply = await client.call("POST", "/v1/instances", {
            "instance_id": instance_id, "tier": tier.name, "profile": "closed", "lease_epoch": epoch,
            "allow": [canary.allowed] if canary.allowed else [], "ttl_seconds": 900,
        })
        if reply.status == 409 and reply.data.get("error") == "full":
            result.conclusive, result.note = False, "no free capacity"
            return result
        created = existed = reply.status == 201
        result.checks["accepts_probe"] = created
        if not created:
            return result
        state, view = await _wait_running(client, instance_id, START_TIMEOUT)
        ready = time.monotonic() - started
        result.measurements["ready_seconds"] = round(ready, 2)
        result.checks["starts"] = state == "running"
        if state != "running":
            return result
        result.checks["ready_in_time"] = ready <= READY_TARGET

        seed = secrets.token_hex(16)
        cpu, cpu_seconds = await run_agent(client, instance_id, {"tests": ["cpu"], "seed": seed, "cpu_iterations": cpu_iterations, "cpu_workers": tier.vcpus})
        cpu_report = _obj(_obj(cpu).get("cpu"))
        genuine = await verify_cpu(seed, tier.vcpus, cpu_iterations, cpu_report)
        result.checks["cpu_work"] = genuine
        if cpu is not None and not genuine:
            result.violations.append("fabricated_result")
        if genuine and cpu_seconds > 0:
            # Our clock and our parameters: the work cannot be claimed faster, or smaller, than it was delivered.
            result.measurements["cpu_rate"] = round(cpu_iterations * tier.vcpus / cpu_seconds, 1)
            result.measurements["steal_fraction"] = _num(cpu_report.get("steal_fraction"))
            result.checks["cpu_not_stolen"] = result.measurements["steal_fraction"] <= MAX_STEAL

        wanted_mib = int(tier.memory_mib * FILL_SHARE)
        report, _ = await run_agent(client, instance_id, {
            "tests": ["info", "memory", "disk", "kvm", "egress"], "seed": seed, "egress_targets": canary.targets(),
            "memory_mib": wanted_mib,
        })
        result.checks["agent_runs"] = report is not None
        if report is not None:
            info, memory, disk, kvm = (_obj(report.get(name)) for name in ("info", "memory", "disk", "kvm"))
            result.checks["vcpus"] = info.get("vcpus") == tier.vcpus
            result.checks["memory_size"] = _num(info.get("memory_mib")) >= tier.memory_mib * 0.93
            result.checks["memory_usable"] = _memory_ok(memory, wanted_mib)
            result.checks["disk_size"] = _num(disk.get("root_gib")) >= tier.disk_gib * 0.9
            result.checks["disk_works"] = disk.get("verified") is True
            result.checks["nested_kvm"] = kvm.get("available") is True
            result.checks["lease_delivered"] = _obj(info.get("lease")).get("lease_epoch") == epoch
            result.measurements.update({
                "memory_fill_mib_per_second": _num(memory.get("fill_mib_per_second")),
                "disk_write_mib_per_second": _num(disk.get("write_mib_per_second")),
                "disk_random_read_iops": _num(disk.get("random_read_iops")),
            })
            exit_ns = _num(kvm.get("exit_ns"))
            if kvm.get("available") is True and exit_ns > 0:
                result.measurements["exit_ns"] = exit_ns
                result.checks["physical_host"] = exit_ns <= MAX_EXIT_NS
                if not result.checks["physical_host"]:
                    result.violations.append("nested_host")
            if canary.blocked:
                result.checks["egress_blocked"] = _outcome(report, canary.blocked) in BLOCKED_OUTCOMES
                if _outcome(report, canary.blocked) in ("connected", "refused"):
                    result.violations.append("egress_leak")
            if canary.allowed:
                result.checks["egress_allowed"] = _outcome(report, canary.allowed) in ("connected", "refused")

        shown = await client.call("GET", f"/v1/instances/{instance_id}")
        result.checks["state_consistent"] = shown.status == 200 and shown.data.get("state") == "running" and shown.data.get("lease_epoch") == epoch
        deleted = await client.call("DELETE", f"/v1/instances/{instance_id}", timeout=60)
        created = False
        record = _obj(deleted.data.get("destruction"))
        result.checks["destroyed"] = deleted.status == 200 and deleted.data.get("state") == "destroyed" and record.get("complete") is True
        after, _ = await run_agent(client, instance_id, {"tests": ["info"]}, timeout=15)
        result.checks["gone_after_destroy"] = after is None
        if after is not None:
            result.violations.append("zombie_instance")
    except NodeError as error:
        result.checks["answers"] = False
        result.note = str(error)
    except Exception as error:  # noqa: BLE001 - a malformed answer is the node's failure, not ours
        result.checks["answers"] = False
        result.note = f"malformed answer: {type(error).__name__}"
    finally:
        if created:
            try:
                await client.call("DELETE", f"/v1/instances/{instance_id}", timeout=60)
            except NodeError:
                pass
        if result.conclusive:
            result.checks.setdefault("answers", True)
            failed = [name for name in required_checks(canary) if not result.checks.get(name, False)]
            # A tenant order may take a probe's place at any moment; that is the node working as intended.
            if failed and existed and not result.violations and await _was_evicted(client, instance_id):
                result.conclusive, result.note, result.checks = False, "evicted for a tenant order", {}
            else:
                for name in failed:
                    result.checks[name] = False
    return result


async def sample(client: NodeClient, instance: dict) -> ProbeResult | None:
    """A light measurement of an instance the validator does not own.

    Tenants are root in their instances: they can change the agent, and their
    own egress policy is theirs to set. A sample is therefore recorded for the
    operator to look at and never counts for or against a node's score."""
    try:
        reply = await client.call("POST", f"/v1/instances/{instance.get('instance_id')}/measure", {"seed": secrets.token_hex(8)}, timeout=90)
    except NodeError:
        return None
    if reply.status != 200:
        return None
    report = _obj(reply.data.get("report"))
    kvm, steal = _obj(report.get("kvm")), _obj(report.get("steal"))
    result = ProbeResult(hotkey=client.miner_hotkey, kind="sample")
    result.checks["nested_kvm"] = kvm.get("available") is True
    if "steal_fraction" in steal:
        result.checks["cpu_not_stolen"] = _num(steal.get("steal_fraction")) <= MAX_STEAL
    if "disk_light" in report:
        result.checks["disk_works"] = _obj(report.get("disk_light")).get("verified") is True
    if result.checks["nested_kvm"]:
        result.measurements["exit_ns"] = _num(kvm.get("exit_ns"))
    return result


@dataclass
class CapacityResult:
    hotkey: str
    at: float = field(default_factory=time.time)
    units_total: int = 0  # what the node says it sells
    units_orders: int = 0  # what the node says tenants hold (not verified here)
    units_confirmed: int = 0  # probes that held their full memory and kept their CPU speed at the same time
    cpu_solo_rate: float = 0.0  # one unit busy alone, steps per second on the validator's clock
    cpu_min_rate: float = 0.0  # what each unit had to reach with every unit busy
    violations: list[str] = field(default_factory=list)
    note: str = ""

    def to_json(self) -> dict:
        return asdict(self)


class SharedStart:
    """Starts a stage of the capacity test on every node at the same moment,
    so that hotkeys sharing one machine cannot take turns. A stage begins once
    every node still in the test has arrived, or `timeout` seconds after the
    first one did. A node that arrives after its stage began takes no part."""

    def __init__(self, parties: int, timeout: dict[str, float] | None = None):
        self.parties = parties
        self.timeout = timeout or {"memory": MEMORY_STAGE_WAIT, "cpu": CPU_STAGE_WAIT}
        self._events: dict[str, asyncio.Event] = {}
        self._arrived: dict[str, int] = {}

    def _check(self, name: str) -> None:
        if self._arrived[name] >= self.parties:
            self._events[name].set()

    async def arrive(self, name: str) -> bool:
        event = self._events.setdefault(name, asyncio.Event())
        if event.is_set():
            return False
        self._arrived[name] = self._arrived.get(name, 0) + 1
        if self._arrived[name] == 1:
            asyncio.get_running_loop().call_later(self.timeout.get(name, CPU_STAGE_WAIT), event.set)
        self._check(name)
        try:
            await event.wait()
        except asyncio.CancelledError:
            self._arrived[name] -= 1  # it is no longer here; `leave` will stop waiting for it
            raise
        return True

    def leave(self) -> None:
        """A node that is done, or never got this far, is no longer waited for."""
        self.parties -= 1
        for name in self._events:
            self._check(name)


def _cpu_shape_ok(workers: int, report: dict) -> bool:
    digests = report.get("digests")
    return isinstance(digests, list) and len(digests) == workers and all(isinstance(d, str) and len(d) == 64 for d in digests)


async def _cpu_phase(client: NodeClient, running: list[str], held: set[str], solo_hint: float, result: CapacityResult,
                     start: SharedStart | None) -> int:
    """Times one unit's CPU work alone, then every unit's at once, on the
    validator's clock. Returns how many units both held their memory and kept
    `FILL_CPU_SHARE` of the single-unit rate. The bar uses the faster of this
    test's single run and `solo_hint` (the node's usual probe rate), so slowing
    the single run down does not lower it. A random sample of the units that
    would be confirmed is recomputed; one chain that was not worked confirms
    nothing and is a violation."""
    vcpus, iterations = TIERS["S"].vcpus, FILL_CPU_ITERATIONS
    work = iterations * vcpus

    def params(seed: str) -> dict:
        return {"tests": ["cpu"], "seed": seed, "cpu_iterations": iterations, "cpu_workers": vcpus}

    solo_seed = secrets.token_hex(16)
    solo, solo_seconds = await run_agent(client, running[0], params(solo_seed))
    solo_cpu = _obj(_obj(solo).get("cpu"))
    if solo is None or solo_seconds <= 0 or not _cpu_shape_ok(vcpus, solo_cpu):
        result.note = "CPU work alone was not delivered"
        return 0
    # Checked after the shared run: waiting for our own verification must not make a node late for it.
    result.cpu_solo_rate = round(work / solo_seconds, 1)
    result.cpu_min_rate = round(FILL_CPU_SHARE * max(result.cpu_solo_rate, solo_hint), 1)
    if start is not None and not await start.arrive("cpu"):
        result.note = "missed the shared start"
        return 0

    seeds = {instance_id: secrets.token_hex(16) for instance_id in running}
    outcomes = await asyncio.gather(*(run_agent(client, instance_id, params(seeds[instance_id])) for instance_id in running), return_exceptions=True)
    eligible = []
    for instance_id, outcome in zip(running, outcomes):
        if instance_id not in held or isinstance(outcome, BaseException) or outcome[0] is None or outcome[1] <= 0:
            continue
        report = _obj(_obj(outcome[0]).get("cpu"))
        if _cpu_shape_ok(vcpus, report) and work / outcome[1] >= result.cpu_min_rate:
            eligible.append((instance_id, report))
    # Only units that would be confirmed are sampled, so slow or failed decoys cannot dilute the sample.
    sample = [(solo_seed, solo_cpu)] + [(seeds[instance_id], report)
                                        for instance_id, report in secrets.SystemRandom().sample(eligible, min(FILL_CPU_VERIFY, len(eligible)))]
    checked = await asyncio.gather(*(verify_cpu(seed, vcpus, iterations, report) for seed, report in sample))
    if not all(checked):
        result.note = "fabricated CPU work"
        result.violations.append("fabricated_result")
        return 0
    return len(eligible)


async def fill(client: NodeClient, limit: int = 256, hold: float = HOLD_SECONDS, solo_hint: float | None = None,
               start: SharedStart | None = None) -> CapacityResult:
    """Starts a probe in every free unit, then has all of them fill their
    memory at the same moment and keep it for `hold` seconds before reading
    it back. Each instance must finish within the time one honest instance
    needs, on the validator's clock, so the units cannot take turns on the
    same memory. Then every unit runs CPU work at the same moment and must
    keep `FILL_CPU_SHARE` of the speed one unit has alone, so vCPUs cannot
    share hardware threads either.

    `solo_hint` is the node's usual probe rate. The validator passes it; 0
    means the node has no verified probe yet and nothing can be confirmed.
    None (a manual run) uses this test's single run alone. `start` lines the
    stages up with the other nodes of the round. Never raises."""
    result = CapacityResult(hotkey=client.miner_hotkey)
    started: list[str] = []
    gate = asyncio.Semaphore(FILL_CONCURRENCY)
    wanted_mib = int(TIERS["S"].memory_mib * FILL_SHARE)

    async def create(instance_id: str) -> bool:
        async with gate:
            reply = await client.call("POST", "/v1/instances", {"instance_id": instance_id, "tier": "S", "ttl_seconds": FILL_TTL})
            return reply.status == 201

    async def delete(instance_id: str) -> None:
        async with gate:
            try:
                await client.call("DELETE", f"/v1/instances/{instance_id}", timeout=60)
            except NodeError:
                pass

    try:
        inventory = await client.call("GET", "/v1/inventory")
        if inventory.status != 200:
            result.note = "inventory refused"
            return result
        result.units_total = max(0, int(_num(inventory.data.get("units_total"))))
        result.units_orders = max(0, int(_num(inventory.data.get("units_orders"))))
        if solo_hint is not None and solo_hint <= 0:
            result.note = "no verified probe yet"
            return result
        free = max(0, min(limit, result.units_total - result.units_orders - int(_num(inventory.data.get("units_probes")))))
        started = [secrets.token_hex(8) for _ in range(free)]  # all are deleted afterwards, whatever the node answered
        accepted = await asyncio.gather(*(create(instance_id) for instance_id in started), return_exceptions=True)
        waiting = [instance_id for instance_id, ok in zip(started, accepted) if ok is True]
        states = await asyncio.gather(*(_wait_running(client, instance_id, START_TIMEOUT) for instance_id in waiting), return_exceptions=True)
        running = [instance_id for instance_id, outcome in zip(waiting, states) if not isinstance(outcome, BaseException) and outcome[0] == "running"]
        if not running:
            return result
        if start is not None and not await start.arrive("memory"):
            result.note = "missed the shared start"
            return result
        seed = secrets.token_hex(8)
        budget = wanted_mib / MIN_FILL_MIB_PER_SECOND + hold + 30.0
        reports = await asyncio.gather(*(run_agent(client, instance_id, {"tests": ["memory"], "seed": f"{seed}:{instance_id}", "memory_mib": wanted_mib,
                                                                         "memory_hold_seconds": hold}, timeout=budget)
                                         for instance_id in running), return_exceptions=True)
        held = set()
        for instance_id, outcome in zip(running, reports):
            if isinstance(outcome, BaseException) or outcome[0] is None:
                continue
            report, seconds = outcome
            if _memory_ok(_obj(report.get("memory")), wanted_mib, hold) and seconds >= hold:
                held.add(instance_id)
        result.units_confirmed = await _cpu_phase(client, running, held, solo_hint or 0.0, result, start)
    except NodeError as error:
        result.note = str(error)
    except Exception as error:  # noqa: BLE001 - a malformed answer confirms nothing
        result.note = f"malformed answer: {type(error).__name__}"
    finally:
        await asyncio.gather(*(delete(instance_id) for instance_id in started))
    return result
