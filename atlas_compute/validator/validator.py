"""The validator loop: probe every node at unpredictable times, test all
capacity at the same moment, and turn the last day of results into weights.

Measuring and setting weights run side by side. A node that answers slowly,
or with something malformed, costs itself a result; it cannot delay the
weights or the measurement of anyone else."""

from __future__ import annotations

import asyncio
import json
import logging
import random
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

import aiohttp
from bittensor_core import Keypair

from ..admission import ApprovedMiners
from . import scoring
from .chain import Chain, Neuron
from .client import NodeClient
from .probe import HOLD_SECONDS, Canary, CapacityResult, ProbeResult, SharedStart, fill, probe, required_checks, sample

log = logging.getLogger(__name__)

PROBE_DEADLINE = 1500.0  # seconds one probe of one node may take, cleanup included
CAPACITY_DEADLINE = 1800.0  # seconds one capacity test of one node may take
REPORT_TIMEOUT = 20.0  # seconds one node may take to accept its report
DEFAULT_STATE_DIR = Path.home() / ".atlas-validator"


def build_records(nodes: list[tuple[int, str]], probes: list[dict], capacity: dict[str, dict], usage: dict[str, float],
                  window: float, now: float, canary: Canary | None = None,
                  approved: frozenset[str] | None = None, history: float = 0.0) -> list[scoring.NodeRecord]:
    """What scoring looks at, from the results on disk. `nodes` is (uid, hotkey).

    `history` is how far back, in seconds, a fully rented node's earlier
    conclusive probes are looked up; 0 means no further than `window`."""
    cutoff = now - window
    history_cutoff = now - max(window, history)
    records = []
    for uid, hotkey in nodes:
        if approved is not None and hotkey not in approved:
            records.append(scoring.NodeRecord(uid))
            continue
        mine = [entry for entry in probes if entry.get("hotkey") == hotkey and entry.get("kind", "probe") == "probe" and entry.get("at", 0) >= cutoff]
        counted = [entry for entry in mine if entry.get("conclusive", True)]
        paid = max(0.0, float(usage.get(hotkey, 0.0)))
        # "No free capacity" and "evicted" are the node's own word. They are
        # believed while tenants are known to be paying for its units, and
        # otherwise only as the exception: beyond one such answer per real
        # result, each counts as a failed probe.
        unexplained = len(mine) - len(counted) - len(counted) if paid < 1.0 else 0
        failed = {"checks": {name: False for name in required_checks(canary)}, "violations": [], "measurements": {}}
        counted += [failed] * max(0, unexplained)
        test = capacity.get(hotkey, {})
        found = sorted({item.get("violation") for item in test.get("violation_log", []) if item.get("at", 0) >= cutoff}
                       | (set(test.get("violations") or []) if test.get("at", 0) >= cutoff else set()))
        if found:
            counted.append({"checks": {}, "violations": found, "measurements": {}})
        if test.get("at", 0) >= cutoff:
            # Free units as last confirmed plus rented units, never more than the node had in total at that test.
            units = min(float(test.get("units_confirmed", 0)) + paid, float(test.get("units_total", 0)))
        else:
            units = 0.0
        record = scoring.NodeRecord(uid, counted, max(units, 0.0), min(paid, units) if units else 0.0)
        if _fully_rented(mine, test, paid, cutoff, history_cutoff):
            # Tenants hold every unit, so most probes find no free unit. The
            # node's conclusive probes from before the window count as well,
            # and so does any violation seen in either.
            earlier = [entry for entry in probes if entry.get("hotkey") == hotkey and entry.get("kind", "probe") == "probe"
                       and history_cutoff <= entry.get("at", 0) < cutoff]
            record.probes = [entry for entry in earlier if entry.get("conclusive", True)] + counted
            record.recent = counted
            found = sorted({v for entry in earlier + mine if entry.get("conclusive", True) is False for v in entry.get("violations") or []})
            if found:
                record.probes.append({"checks": {}, "violations": found, "measurements": {}})
            record.fully_rented = True
        records.append(record)
    return records


def _fully_rented(mine: list[dict], test: dict, paid: float, cutoff: float, history_cutoff: float) -> bool:
    """At least one probe of the window found no free unit, and the gateway's
    feed shows tenants paying for at least every unit the node has reported
    at any capacity test in the history window. The feed, not the node,
    vouches that the capacity is really in use; and a node cannot shrink
    what it reports to look full."""
    total = float(test.get("units_total", 0)) if test.get("at", 0) >= cutoff else 0.0
    if test.get("units_peak_at", 0) >= history_cutoff:
        total = max(total, float(test.get("units_peak", 0)))
    return any(entry.get("conclusive", True) is False for entry in mine) and total >= 1.0 and paid >= total


@dataclass
class Settings:
    state_dir: Path = DEFAULT_STATE_DIR
    canary: Canary = field(default_factory=Canary)
    params: scoring.Params = field(default_factory=scoring.Params)
    probe_interval: float = 1800.0  # mean seconds between probes of one node
    capacity_interval: float = 43200.0  # mean seconds between capacity tests
    weights_interval: float = 1200.0
    window: float = 86400.0  # seconds of results a score looks back on
    history: float = 7 * 86400.0  # seconds a fully rented node's earlier probes are looked back on
    concurrency: int = 8
    samples_per_round: int = 2  # tenant instances measured per node and round (recorded, not scored)
    capacity_hold: float = HOLD_SECONDS  # seconds every instance of a capacity test keeps its memory
    usage: Callable[[], dict[str, float]] = dict  # hotkey -> units tenants paid for, from the gateway's settlement feed
    miners_file: Path | None = None
    relay_url: str | None = None


class Validator:
    def __init__(self, chain: Chain, keypair: Keypair, settings: Settings):
        self.chain, self.keypair, self.settings = chain, keypair, settings
        self.miners = ApprovedMiners(settings.miners_file)
        self.probes: list[dict] = []
        self.capacity: dict[str, dict] = {}
        self.probes_file = settings.state_dir / "probes.jsonl"
        self.capacity_file = settings.state_dir / "capacity.json"
        self.reports: dict[str, tuple[Neuron, dict]] = {}  # hotkey -> what the last scoring said about that node
        self._reporting: asyncio.Task | None = None
        self._load()

    # -- state -------------------------------------------------------------

    def _keep(self) -> float:
        return time.time() - max(self.settings.window, self.settings.history)

    def _load(self) -> None:
        cutoff = self._keep()
        if self.probes_file.exists():
            for line in self.probes_file.read_text().splitlines():
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if entry.get("at", 0) >= cutoff:
                    self.probes.append(entry)
        if self.capacity_file.exists():
            try:
                self.capacity = json.loads(self.capacity_file.read_text())
            except ValueError:
                self.capacity = {}

    def record(self, result: ProbeResult) -> None:
        entry = result.to_json()
        self.probes.append(entry)
        self.settings.state_dir.mkdir(parents=True, exist_ok=True)
        with self.probes_file.open("a") as log_file:
            log_file.write(json.dumps(entry, separators=(",", ":")) + "\n")

    def record_capacity(self, result: CapacityResult) -> None:
        entry = result.to_json()
        # The largest total the node reported within the history window,
        # so that a node cannot report fewer units to look fully rented.
        previous = self.capacity.get(result.hotkey, {})
        if previous.get("units_peak_at", 0) >= self._keep() and previous.get("units_peak", 0) > entry["units_total"]:
            entry["units_peak"], entry["units_peak_at"] = previous["units_peak"], previous["units_peak_at"]
        else:
            entry["units_peak"], entry["units_peak_at"] = entry["units_total"], entry["at"]
        # Violations stay on record for the history window, whatever later tests show.
        log_entries = [item for item in previous.get("violation_log", []) if item.get("at", 0) >= self._keep()]
        log_entries += [{"at": entry["at"], "violation": name} for name in entry.get("violations", [])]
        entry["violation_log"] = log_entries
        self.capacity[result.hotkey] = entry
        self.settings.state_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.capacity_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.capacity))
        tmp.replace(self.capacity_file)

    def usual_cpu_rate(self, hotkey: str) -> float:
        """The fastest verified CPU rate of the node's probes in the scoring
        window: one unit busy, measured on our clock. The fastest, so that
        slowed-down probes cannot lower the capacity test's bar. 0 when there
        is none yet."""
        cutoff = time.time() - self.settings.window
        rates = [scoring.number(entry.get("measurements", {}).get("cpu_rate")) for entry in self.probes
                 if entry.get("hotkey") == hotkey and entry.get("kind", "probe") == "probe" and entry.get("conclusive", True)
                 and entry.get("at", 0) >= cutoff]
        return max(rates, default=0.0)

    def prune(self) -> None:
        cutoff = self._keep()
        self.probes = [entry for entry in self.probes if entry.get("at", 0) >= cutoff]

    # -- rounds ------------------------------------------------------------

    def targets(self, neurons: list[Neuron]) -> list[Neuron]:
        return [n for n in neurons if (n.axon or self.settings.relay_url) and n.hotkey != self.keypair.ss58_address and self.miners.allows(n.hotkey)]

    def _client(self, session: aiohttp.ClientSession, neuron: Neuron) -> NodeClient:
        url = (f"{self.settings.relay_url.rstrip('/')}/v1/nodes/{neuron.hotkey}"
               if self.settings.relay_url else f"http://{neuron.axon}")
        return NodeClient(session, self.keypair, url, neuron.hotkey)

    async def probe_round(self, neurons: list[Neuron], spread: float = 0.0) -> None:
        """Probes every node once, each after its own random delay within `spread` seconds."""
        gate = asyncio.Semaphore(self.settings.concurrency)

        async def one(neuron: Neuron) -> None:
            await asyncio.sleep(random.uniform(0, spread))
            async with gate, aiohttp.ClientSession() as session:
                if not self.miners.allows(neuron.hotkey):
                    return
                client = self._client(session, neuron)
                try:
                    result = await asyncio.wait_for(probe(client, self.settings.canary), PROBE_DEADLINE)
                except asyncio.TimeoutError:
                    result = ProbeResult(hotkey=neuron.hotkey, note="probe did not finish in time",
                                         checks={name: False for name in required_checks(self.settings.canary)})
                self.record(result)
                log.info("uid %d: %d/%d checks%s%s", neuron.uid, result.passed, len(result.checks),
                         f", violations {result.violations}" if result.violations else "", f" ({result.note})" if result.note else "")
                await self._sample(client)

        await self._each(one, neurons)

    async def _each(self, one, neurons: list[Neuron]) -> None:
        """Runs `one` for every node; a failure stays with the node it belongs to."""
        self.miners.reload()
        targets = self.targets(neurons)
        outcomes = await asyncio.gather(*(one(neuron) for neuron in targets), return_exceptions=True)
        for neuron, outcome in zip(targets, outcomes):
            if isinstance(outcome, Exception):
                log.error("uid %d: round failed: %r", neuron.uid, outcome)

    async def _sample(self, client: NodeClient) -> None:
        if not self.settings.samples_per_round or not self.miners.allows(client.miner_hotkey):
            return
        try:
            inventory = await client.call("GET", "/v1/inventory")
        except Exception:  # noqa: BLE001 - the probe already recorded that the node is unreachable
            return
        listed = inventory.data.get("instances")
        orders = [i for i in (listed if isinstance(listed, list) else [])
                  if isinstance(i, dict) and i.get("kind") == "order" and i.get("state") == "running"]
        for instance in random.sample(orders, min(len(orders), self.settings.samples_per_round)):
            if not self.miners.allows(client.miner_hotkey):
                break
            result = await sample(client, instance)
            if result is not None and result.checks:
                self.record(result)

    async def capacity_round(self, neurons: list[Neuron]) -> None:
        """Every node at the same moment, stage by stage, so capacity shared between registrations shows."""
        # Sized before `_each` reloads the approved list; a node approved in between may miss this round's shared start.
        start = SharedStart(len(self.targets(neurons)))

        async def one(neuron: Neuron) -> None:
            try:
                if not self.miners.allows(neuron.hotkey):
                    return
                # No connection limit: every unit's CPU request must leave at once, not queue behind the others.
                async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(limit=0)) as session:
                    try:
                        result = await asyncio.wait_for(fill(self._client(session, neuron), hold=self.settings.capacity_hold,
                                                             solo_hint=self.usual_cpu_rate(neuron.hotkey), start=start), CAPACITY_DEADLINE)
                    except asyncio.TimeoutError:
                        result = CapacityResult(hotkey=neuron.hotkey, note="capacity test did not finish in time")
                    self.record_capacity(result)
                    log.info("uid %d: %d of %d unit(s) confirmed%s", neuron.uid, result.units_confirmed, result.units_total,
                             f" ({result.note})" if result.note else "")
            finally:
                start.leave()

        await self._each(one, neurons)

    # -- scores ------------------------------------------------------------

    def records(self, neurons: list[Neuron]) -> list[scoring.NodeRecord]:
        self.prune()
        nodes = [(n.uid, n.hotkey) for n in neurons if (n.axon or self.settings.relay_url) and n.hotkey != self.keypair.ss58_address]
        return build_records(nodes, self.probes, self.capacity, self.settings.usage(), self.settings.window, time.time(),
                             self.settings.canary, self.miners.hotkeys, self.settings.history)

    def weights(self) -> tuple[dict[int, float], dict[int, float]]:
        self.miners.reload()
        snapshot = self.chain.snapshot()
        records = self.records(snapshot.neurons)
        node_scores = scoring.scores(records, self.settings.params)
        self.reports = self._reports(snapshot.neurons, records)
        if self.miners.hotkeys is not None:
            for neuron in snapshot.neurons:
                node_scores.setdefault(neuron.uid, 0.0)
        if snapshot.owner_uid is None:
            log.warning("the subnet owner's hotkey is not registered; nothing can be burned")
        return scoring.weights(node_scores, snapshot.owner_uid, self.settings.params), node_scores

    def _reports(self, neurons: list[Neuron], records: list[scoring.NodeRecord]) -> dict[str, tuple[Neuron, dict]]:
        """Each approved node's own standing: its requirements, last probe and
        last capacity test. A report holds nothing about any other node."""
        by_uid = {record.uid: record for record in records}
        cutoff = time.time() - self.settings.window
        reports = {}
        for neuron in self.targets(neurons):
            record = by_uid.get(neuron.uid)
            if record is None:
                continue
            mine = [entry for entry in self.probes if entry.get("hotkey") == neuron.hotkey and entry.get("kind", "probe") == "probe"]
            report = {"hotkey": neuron.hotkey, "at": time.time(), "window_seconds": self.settings.window,
                      "probes_in_window": sum(entry.get("at", 0) >= cutoff for entry in mine),
                      **scoring.report(record, self.settings.params)}
            if mine:
                last = max(mine, key=lambda entry: entry.get("at", 0))
                checks = last.get("checks") or {}
                report["last_probe"] = {"at": last.get("at", 0), "conclusive": last.get("conclusive", True),
                                        "passed": sum(bool(ok) for ok in checks.values()), "total": len(checks),
                                        "failed": sorted(name for name, ok in checks.items() if not ok),
                                        "violations": list(last.get("violations") or []), "note": last.get("note", "")}
            test = self.capacity.get(neuron.hotkey)
            if test:
                report["last_capacity"] = {"at": test.get("at", 0), "units_confirmed": test.get("units_confirmed", 0),
                                           "units_total": test.get("units_total", 0), "violations": list(test.get("violations") or []),
                                           "note": test.get("note", "")}
            reports[neuron.hotkey] = (neuron, report)
        return reports

    async def send_reports(self) -> None:
        """Tells every node how it was scored. Best effort: a node that is
        down, or too old to know the route, simply has no report."""
        gate = asyncio.Semaphore(self.settings.concurrency)

        async def one(neuron: Neuron, report: dict) -> None:
            async with gate, aiohttp.ClientSession() as session:
                try:
                    await self._client(session, neuron).call("POST", "/v1/report", report, timeout=REPORT_TIMEOUT)
                except Exception as error:  # noqa: BLE001 - a report is a courtesy, never a reason to fail
                    log.debug("uid %d: report not delivered: %r", neuron.uid, error)

        await asyncio.gather(*(one(neuron, report) for neuron, report in self.reports.values()))

    def _start_reports(self) -> None:
        if self.reports and (self._reporting is None or self._reporting.done()):
            self._reporting = asyncio.ensure_future(self.send_reports())

    async def measure_loop(self) -> None:
        loop = asyncio.get_running_loop()
        # The first capacity test waits for a probe round: it needs each node's verified probe rate.
        next_capacity = time.time() + self.settings.probe_interval + random.uniform(0.0, 0.2) * self.settings.capacity_interval
        while True:
            round_started = time.time()
            try:
                snapshot = await loop.run_in_executor(None, self.chain.snapshot)
                if time.time() >= next_capacity:
                    await self.capacity_round(snapshot.neurons)
                    next_capacity = time.time() + random.uniform(0.5, 1.5) * self.settings.capacity_interval
                await self.probe_round(snapshot.neurons, spread=self.settings.probe_interval * 0.5)
            except Exception:  # noqa: BLE001 - one bad round must not stop the validator
                log.exception("round failed")
            await asyncio.sleep(max(5.0, self.settings.probe_interval * random.uniform(0.5, 1.5) - (time.time() - round_started)))

    async def weights_loop(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            await asyncio.sleep(self.settings.weights_interval)
            try:
                weights, node_scores = await loop.run_in_executor(None, self.weights)
                self._start_reports()
                if not weights:
                    log.warning("no weights to set: no node has earned anything and there is no owner UID to burn to")
                    continue
                await loop.run_in_executor(None, self.chain.set_weights, weights)
                log.info("weights set for %d UID(s); scores %s", len(weights), {uid: round(s, 3) for uid, s in node_scores.items() if s > 0})
            except Exception:  # noqa: BLE001
                log.exception("setting weights failed")

    async def run(self) -> None:
        self.settings.state_dir.mkdir(parents=True, exist_ok=True)  # fail now, not in the middle of a round
        await asyncio.gather(self.measure_loop(), self.weights_loop())
