"""atlas-node: the agent a miner runs on a physical host.

Every request must be signed (btauth/1) by an allowed hotkey and addressed to
this node's hotkey, and every answer is signed with the node's hotkey.

Two kinds of caller exist. Validators may read the inventory, start short
probe instances in free capacity, ask for a light measurement of any
running instance, and tell the node how they scored it. Gateways place and manage tenant orders. A tenant order
always wins over a probe: when capacity is short, probes are evicted.

The node holds the miner's hotkey only. A coldkey never belongs on this host.
"""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import logging
import math
import os
import secrets
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

import bittensor as bt
from aiohttp import web
from bittensor_core import Keypair

from ..guest.agent import LIGHT_TESTS
from ..protocol import AGENT_VERSION, INSTANCE_ID, MAX_ALLOW_RULES, NONCE_HEADER, PROFILES, RESPONSE_HEADER, SSH_KEY, parse_allow, sign_response
from ..tiers import TIERS
from . import firewall, host
from .runtime import Runtime, RuntimeFailure, Spec, StateOnlyRuntime

MAX_BODY = 1 << 20
PROBE_TTL = 1800  # seconds a probe may live, at most: a whole capacity test, shared waits included
MEASURE_EVERY = 600  # seconds between light measurements of one instance
EXEC_TIMEOUT = 600.0
KEEP_DESTROYED = 86400  # seconds a destruction record stays readable
REAP_EVERY = 5.0
HEARTBEAT = 30
LIVE = ("starting", "running", "paused")  # has, or is getting, a running machine
HELD = LIVE + ("stopped", "destroying")  # still occupies its units, slot and port
MAX_RESTARTS = 3  # automatic restarts of a tenant instance whose machine stopped
STORAGE_RESERVE_GIB = 10  # disk space never promised to instances
LEASE_RETRY = 60.0
BACKGROUND = web.AppKey("background", list)

log = logging.getLogger(__name__)


@dataclass
class NodeConfig:
    hotkey: Keypair
    validators: set[str]  # hotkeys allowed to read, probe and measure
    gateways: set[str]  # hotkeys allowed to manage tenant orders
    units: int  # S-sized instances this host sells
    runtime: Runtime = field(default_factory=StateOnlyRuntime)
    state_dir: Path = Path("/var/lib/atlas-node")
    name: str = "main"
    public_host: str = ""  # address tenants reach forwarded SSH ports on
    ssh_ports: tuple[int, int] = (42000, 42999)
    # Seconds after start during which requests are refused. Seen nonces are
    # kept in memory, so a request captured before a restart could otherwise
    # be replayed while its signature is still fresh.
    replay_guard: float = 30.0


@dataclass
class Instance:
    instance_id: str
    kind: str  # "probe" | "order"
    owner: str  # hotkey that created it
    tier: str
    image: str
    profile: str
    slot: int
    allow: list[str] = field(default_factory=list)
    ssh_keys: list[str] = field(default_factory=list)
    ssh_port: int = 0
    lease_epoch: int = 0
    # starting -> running <-> paused -> destroyed; or failed. A tenant instance
    # whose machine stops is "stopped" (disk kept) until restarted or deleted;
    # "destroying" means cleanup has not been verified yet and is being retried.
    state: str = "starting"
    created: float = field(default_factory=time.time)
    expires: float = 0.0  # 0: no expiry
    ready_seconds: float = 0.0
    error: str = ""
    destroyed_at: float = 0.0
    destruction: dict | None = None
    measured_at: float = 0.0
    mark: int = field(default_factory=lambda: secrets.randbelow((1 << 31) - 2) + 1)
    lease_delivered: int = 0  # the epoch the instance is known to hold
    restarts: int = 0
    pending_state: str = ""  # what a "destroying" instance becomes once cleanup is verified

    @property
    def units(self) -> int:
        return TIERS[self.tier].units

    def spec(self) -> Spec:
        return Spec(self.instance_id, self.slot, self.tier, self.image, self.profile, list(self.allow),
                    list(self.ssh_keys), self.ssh_port, self.lease_epoch, self.mark)

    def view(self, public_host: str) -> dict:
        view = {
            "instance_id": self.instance_id, "kind": self.kind, "tier": self.tier, "image": self.image,
            "profile": self.profile, "state": self.state, "lease_epoch": self.lease_epoch,
            "created": round(self.created, 3), "ready_seconds": round(self.ready_seconds, 3), "expires": round(self.expires, 3),
        }
        if self.state == "running" and self.profile == "open" and self.ssh_port:
            view["connection"] = {"host": public_host, "port": self.ssh_port, "user": "root"}
        if self.error:
            view["error"] = self.error
        if self.destruction is not None:
            view["destruction"] = self.destruction
            view["destroyed_at"] = round(self.destroyed_at, 3)
        return view


class Node:
    def __init__(self, config: NodeConfig):
        self.config = config
        self.nonces = bt.http_auth.InMemoryNonceStore()
        self.instances: dict[str, Instance] = {}
        self.locks: dict[str, asyncio.Lock] = {}
        self.lease_locks: dict[str, asyncio.Lock] = {}
        self.lease_retry: dict[str, float] = {}
        self.creating: set[str] = set()
        self.tasks: set[asyncio.Task] = set()
        self.instances_file = config.state_dir / "instances.json"
        self.status_file = config.state_dir / "status.json"
        self.reports_file = config.state_dir / "reports.json"
        self.started = time.time()
        self.stats = {"requests_refused_total": 0, "probes_total": 0, "orders_total": 0, "evictions_total": 0}
        self._load()

    # -- persistence -------------------------------------------------------

    def _load(self) -> None:
        if self.instances_file.exists():
            for raw in json.loads(self.instances_file.read_text()):
                instance = Instance(**raw)
                self.instances[instance.instance_id] = instance

    def _save(self) -> None:
        self.config.state_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.instances_file.with_suffix(".tmp")
        tmp.write_text(json.dumps([asdict(i) for i in self.instances.values()]))
        os.replace(tmp, self.instances_file)

    def _write_status(self) -> None:
        self.config.state_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.status_file.with_suffix(".tmp")
        tmp.write_text(json.dumps({"at": time.time(), "started": self.started, "hotkey": self.config.hotkey.ss58_address,
                                   "name": self.config.name, "agent_version": AGENT_VERSION, **self.capacity(), "stats": self.stats}))
        os.replace(tmp, self.status_file)

    # -- capacity ----------------------------------------------------------

    def live(self) -> list[Instance]:
        return [i for i in self.instances.values() if i.state in LIVE]

    def held(self) -> list[Instance]:
        return [i for i in self.instances.values() if i.state in HELD]

    def capacity(self) -> dict:
        held = self.held()
        return {
            "units_total": self.config.units,
            "units_orders": sum(i.units for i in held if i.kind == "order"),
            "units_probes": sum(i.units for i in held if i.kind == "probe"),
        }

    def free_units(self) -> int:
        return self.config.units - sum(i.units for i in self.held())

    def _free_slot(self) -> int:
        used = {i.slot for i in self.held()}
        return next(slot for slot in range(firewall.MAX_SLOTS) if slot not in used)

    def _free_ssh_port(self) -> int:
        used = {i.ssh_port for i in self.held()}
        low, high = self.config.ssh_ports
        return next((port for port in range(low, high + 1) if port not in used), 0)

    def _lock(self, instance_id: str) -> asyncio.Lock:
        return self.locks.setdefault(instance_id, asyncio.Lock())

    # -- lifecycle ---------------------------------------------------------

    def _spawn(self, coroutine) -> None:
        task = asyncio.ensure_future(coroutine)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def _sync_firewall(self) -> None:
        await self.config.runtime.sync_firewall([i.spec() for i in self.live()])

    async def _launch(self, instance: Instance, fresh: bool = True) -> None:
        async with self._lock(instance.instance_id):
            if instance.state != "starting":
                return
            started, epoch = time.monotonic(), instance.lease_epoch
            try:
                await self._sync_firewall()
                await self.config.runtime.launch(instance.spec(), fresh=fresh)
            except Exception as error:  # noqa: BLE001 - any failure ends the launch the same way
                log.warning("instance %s failed to start: %s", instance.instance_id, error)
                if fresh:
                    await self._teardown(instance, state="failed", error="launch failed")
                else:
                    await self._halt(instance, "restart failed")
                return
            instance.state, instance.error = "running", ""
            if fresh:
                instance.ready_seconds = time.monotonic() - started
                if instance.lease_epoch == epoch:
                    instance.lease_delivered = epoch  # written by the first boot
            self._save()
            log.info("instance %s (%s, %s) running after %.1fs", instance.instance_id, instance.kind, instance.tier, time.monotonic() - started)
        await self._deliver_lease(instance)

    async def _halt(self, instance: Instance, error: str) -> None:
        """Ends the machine but keeps the disk. The caller holds the instance lock."""
        try:
            await self.config.runtime.stop(instance.spec())
        except Exception as failure:  # noqa: BLE001
            log.error("stopping %s failed: %s", instance.instance_id, failure)
        instance.state, instance.error = "stopped", error
        self._save()
        try:
            await self._sync_firewall()
        except Exception as failure:  # noqa: BLE001
            log.error("firewall update after %s failed: %s", instance.instance_id, failure)

    async def _restart(self, instance: Instance) -> None:
        async with self._lock(instance.instance_id):
            if instance.state != "stopped":
                return
            instance.restarts += 1
            instance.state = "starting"
            self._save()
        await self._launch(instance, fresh=False)

    async def _teardown(self, instance: Instance, state: str = "destroyed", error: str = "") -> None:
        """Releases everything the instance held and records what was verified.
        Until the process, disk and link are verified gone the instance stays
        "destroying" and keeps its units, slot and port, so nothing new can be
        placed on top of a machine that may still be running. The caller holds
        the instance lock."""
        record = {"process_gone": False, "disk_removed": False, "link_removed": False}
        try:
            record.update(await self.config.runtime.destroy(instance.spec()))
        except Exception as failure:  # noqa: BLE001 - the record must say what did not happen
            log.error("destroying %s failed: %s", instance.instance_id, failure)
        released = all(record[key] for key in ("process_gone", "disk_removed", "link_removed"))
        instance.error = error or instance.error
        if released:
            instance.state, instance.pending_state = state, ""
            instance.destroyed_at = time.time()
        else:
            instance.state, instance.pending_state = "destroying", state
        try:
            await self._sync_firewall()  # a "destroying" instance has no rules: its traffic is dropped
            record["rules_removed"] = True
        except Exception as failure:  # noqa: BLE001
            log.error("firewall update after %s failed: %s", instance.instance_id, failure)
            record["rules_removed"] = False
        record["complete"] = released and record["rules_removed"]
        instance.destruction = record
        self._save()

    async def destroy(self, instance: Instance, error: str = "") -> None:
        async with self._lock(instance.instance_id):
            if instance.state in HELD:
                await self._teardown(instance, state=instance.pending_state or "destroyed", error=error)

    async def reap(self) -> None:
        """Ends probes past their time, retries unfinished cleanup, notices
        stopped machines, forgets old records."""
        now = time.time()
        for instance in list(self.instances.values()):
            if instance.state in HELD and instance.state != "destroying" and instance.expires and now >= instance.expires:
                await self.destroy(instance, error="expired")
            elif instance.state == "destroying":
                await self.destroy(instance)
            elif instance.state in ("running", "paused") and not self.config.runtime.alive(instance.spec()):
                log.warning("instance %s is no longer running", instance.instance_id)
                if instance.kind == "probe":
                    await self.destroy(instance, error="stopped unexpectedly")
                    continue
                # A tenant's disk outlives its machine: a crash, a shutdown from
                # inside or a host reboot never deletes it.
                async with self._lock(instance.instance_id):
                    if instance.state in ("running", "paused"):
                        await self._halt(instance, "stopped unexpectedly")
                if instance.restarts < MAX_RESTARTS:
                    self._spawn(self._restart(instance))
            elif instance.state == "running" and instance.lease_delivered != instance.lease_epoch \
                    and now >= self.lease_retry.get(instance.instance_id, 0.0):
                self.lease_retry[instance.instance_id] = now + LEASE_RETRY
                self._spawn(self._deliver_lease(instance))
            elif instance.state not in HELD and now - (instance.destroyed_at or instance.created) > KEEP_DESTROYED:
                del self.instances[instance.instance_id]
                for table in (self.locks, self.lease_locks, self.lease_retry):
                    table.pop(instance.instance_id, None)
                self._save()

    async def resume(self) -> None:
        """After a node restart. A first launch that was in flight cannot be
        trusted and is dropped; an instance that had already run keeps its
        disk and is started again."""
        try:
            await self.config.runtime.prepare()
        except Exception as error:  # noqa: BLE001
            log.error("runtime is not ready: %s", error)
        for instance in list(self.instances.values()):
            if instance.state != "starting":
                continue
            if instance.kind == "order" and (instance.ready_seconds > 0 or instance.restarts > 0):
                async with self._lock(instance.instance_id):
                    await self._halt(instance, "node restarted during launch")
                self._spawn(self._restart(instance))
            else:
                await self.destroy(instance, error="node restarted during launch")
        try:
            await self._sync_firewall()
        except RuntimeFailure as error:
            log.error("could not install firewall rules: %s", error)

    async def _deliver_lease(self, instance: Instance) -> bool:
        """Writes the newest lease epoch into the instance. Deliveries are
        serialized and always carry the newest epoch, so the instance can
        never be left holding an older one than the node reports."""
        async with self.lease_locks.setdefault(instance.instance_id, asyncio.Lock()):
            epoch = instance.lease_epoch
            if instance.lease_delivered == epoch:
                return True
            if instance.state != "running":
                return False
            lease = json.dumps({"instance_id": instance.instance_id, "lease_epoch": epoch}).encode()
            command = "mkdir -p /etc/atlas && cat > /etc/atlas/lease.json.new && mv -f /etc/atlas/lease.json.new /etc/atlas/lease.json"
            try:
                code, _, _ = await self.config.runtime.exec(instance.spec(), command, lease, 20)
            except RuntimeFailure:
                return False
            if code != 0:
                return False
            instance.lease_delivered = epoch
            self._save()
            return True

    # -- auth --------------------------------------------------------------

    async def authenticate(self, request: web.Request, allowed: set[str]) -> tuple[str, bytes]:
        if time.time() - self.started < self.config.replay_guard:
            raise web.HTTPServiceUnavailable(text="the node has just started; retry shortly")
        body = await request.read()
        if len(body) > MAX_BODY:
            raise web.HTTPRequestEntityTooLarge(max_size=MAX_BODY, actual_size=len(body))
        try:
            caller = bt.http_auth.verify(
                request.headers, body,
                method=request.method, path=request.raw_path,
                self_hotkey_ss58=self.config.hotkey.ss58_address,
                max_age=30.0, nonce_store=self.nonces,
            )
        except bt.http_auth.AuthError as error:
            self.stats["requests_refused_total"] += 1
            raise web.HTTPUnauthorized(text=str(error))
        if caller.hotkey_ss58 not in allowed:
            self.stats["requests_refused_total"] += 1
            if caller.hotkey_ss58 not in self._everyone():
                raise web.HTTPForbidden(text="caller is not allowed")
            # A known caller on a route that is not theirs gets an answer it can verify.
            refusal = self.reply(request, {"error": "not allowed for this caller"}, 403)
            raise web.HTTPForbidden(text=refusal.body.decode(), headers={RESPONSE_HEADER: refusal.headers[RESPONSE_HEADER]}, content_type="application/json")
        return caller.hotkey_ss58, body

    def reply(self, request: web.Request, data: dict, status: int = 200) -> web.Response:
        body = json.dumps(data, separators=(",", ":")).encode()
        signature = sign_response(self.config.hotkey, request.headers.get(NONCE_HEADER, ""), body)
        return web.Response(body=body, status=status, content_type="application/json", headers={RESPONSE_HEADER: signature})

    def _everyone(self) -> set[str]:
        return self.config.validators | self.config.gateways

    def _owned(self, request: web.Request, caller: str) -> Instance | None:
        """The instance in the URL, if this caller created it."""
        instance = self.instances.get(request.match_info["instance_id"])
        return instance if instance is not None and instance.owner == caller else None

    # -- API ---------------------------------------------------------------

    async def inventory(self, request: web.Request) -> web.Response:
        await self.authenticate(request, self._everyone())
        disk_available = max(0.0, self.config.runtime.storage_headroom_gib([i.spec() for i in self.held()]) - STORAGE_RESERVE_GIB)
        return self.reply(request, {
            "agent_version": AGENT_VERSION,
            "name": self.config.name,
            "hotkey": self.config.hotkey.ss58_address,
            "host": host.facts(),
            **self.capacity(),
            **({"disk_available_gib": disk_available} if math.isfinite(disk_available) else {}),
            "tiers": {name: asdict(tier) for name, tier in TIERS.items()},
            "images": self.config.runtime.images(),
            "profiles": list(PROFILES),
            "instances": [{"instance_id": i.instance_id, "kind": i.kind, "tier": i.tier, "state": i.state, "profile": i.profile}
                          for i in self.held()],
        })

    async def create(self, request: web.Request) -> web.Response:
        caller, body = await self.authenticate(request, self._everyone())
        kind = "order" if caller in self.config.gateways else "probe"
        try:
            data = json.loads(body)
            instance_id = str(data["instance_id"])
            tier, image = str(data.get("tier", "S")), str(data.get("image", ""))
            profile = str(data.get("profile", "closed"))
            allow = [str(parse_allow(text)) for text in data.get("allow", [])]
            ssh_keys = [str(key).strip() for key in data.get("ssh_keys", [])]
            lease_epoch, ttl = int(data.get("lease_epoch", 0)), int(data.get("ttl_seconds", 0))
            if not INSTANCE_ID.match(instance_id) or tier not in TIERS or profile not in PROFILES:
                raise ValueError("bad instance request")
            if len(allow) > MAX_ALLOW_RULES or len(ssh_keys) > 16 or not all(SSH_KEY.match(key) for key in ssh_keys):
                raise ValueError("bad allow list or SSH keys")
            if lease_epoch < 0 or ttl < 0:
                raise ValueError("bad lease or lifetime")
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            return self.reply(request, {"error": str(error) or "bad request"}, 400)
        existing = self.instances.get(instance_id)
        if existing is not None:
            if existing.owner != caller:
                return self.reply(request, {"error": "instance id is taken"}, 409)
            return self.reply(request, existing.view(self.config.public_host))
        if instance_id in self.creating:
            return self.reply(request, {"error": "instance is being created"}, 409)
        self.creating.add(instance_id)  # held across every wait below, so one id is never launched twice
        try:
            return await self._create(request, caller, kind, instance_id, tier, image, profile, allow, ssh_keys, lease_epoch, ttl)
        finally:
            self.creating.discard(instance_id)

    async def _create(self, request: web.Request, caller: str, kind: str, instance_id: str, tier: str, image: str, profile: str,
                      allow: list[str], ssh_keys: list[str], lease_epoch: int, ttl: int) -> web.Response:
        image = image or (self.config.runtime.images() or [""])[0]
        if image not in self.config.runtime.images():
            return self.reply(request, {"error": "image not available"}, 400)
        if kind == "probe":
            # Probes are short, never reachable from outside, and carry no tenant keys.
            profile, ssh_keys = "closed", []
            ttl = min(ttl or PROBE_TTL, PROBE_TTL)
        needed = TIERS[tier].units
        if kind == "order":
            probes = sorted((i for i in self.live() if i.kind == "probe"), key=lambda i: i.created)
            while self.free_units() < needed and probes:
                self.stats["evictions_total"] += 1
                await self.destroy(probes.pop(0), error="evicted for a tenant order")
        if self.free_units() < needed:
            return self.reply(request, {"error": "full"}, 409)
        # Disks are sparse; an instance is admitted only if every disk already promised can still grow to full size.
        headroom = self.config.runtime.storage_headroom_gib([i.spec() for i in self.held()])
        if headroom < TIERS[tier].disk_gib + STORAGE_RESERVE_GIB:
            return self.reply(request, {"error": "full", "detail": "no disk space left to promise"}, 409)
        ssh_port = self._free_ssh_port() if profile == "open" else 0
        if profile == "open" and not ssh_port:
            return self.reply(request, {"error": "no free SSH port"}, 409)
        instance = Instance(
            instance_id=instance_id, kind=kind, owner=caller, tier=tier, image=image, profile=profile,
            slot=self._free_slot(), allow=allow, ssh_keys=ssh_keys, lease_epoch=lease_epoch, ssh_port=ssh_port,
            expires=time.time() + ttl if ttl else 0.0,
        )
        self.instances[instance_id] = instance
        self.stats["orders_total" if kind == "order" else "probes_total"] += 1
        self._save()
        self._spawn(self._launch(instance))
        return self.reply(request, instance.view(self.config.public_host), 201)

    async def show(self, request: web.Request) -> web.Response:
        caller, _ = await self.authenticate(request, self._everyone())
        instance = self._owned(request, caller)
        if instance is None:
            return self.reply(request, {"error": "not found"}, 404)
        return self.reply(request, instance.view(self.config.public_host))

    async def delete(self, request: web.Request) -> web.Response:
        caller, _ = await self.authenticate(request, self._everyone())
        instance = self._owned(request, caller)
        if instance is None:
            return self.reply(request, {"error": "not found"}, 404)
        await self.destroy(instance)
        return self.reply(request, instance.view(self.config.public_host))

    async def exec(self, request: web.Request) -> web.Response:
        caller, body = await self.authenticate(request, self._everyone())
        instance = self._owned(request, caller)
        if instance is None:
            return self.reply(request, {"error": "not found"}, 404)
        try:
            data = json.loads(body)
            command = str(data["command"])
            stdin = base64.b64decode(data.get("stdin_b64", ""), validate=True)
            timeout = min(max(float(data.get("timeout", 60)), 1.0), EXEC_TIMEOUT)
            if not command or len(command) > 4096:
                raise ValueError("bad command")
        except (ValueError, KeyError, TypeError) as error:
            return self.reply(request, {"error": str(error) or "bad request"}, 400)
        if instance.state != "running":
            return self.reply(request, {"error": f"instance is {instance.state}"}, 409)
        started = time.perf_counter()
        try:
            code, out, err = await self.config.runtime.exec(instance.spec(), command, stdin, timeout)
        except RuntimeFailure as error:
            return self.reply(request, {"error": str(error)}, 502)
        return self.reply(request, {
            "exit_code": code, "stdout_b64": base64.b64encode(out).decode(), "stderr_b64": base64.b64encode(err).decode(),
            "seconds": round(time.perf_counter() - started, 4),
        })

    async def measure(self, request: web.Request) -> web.Response:
        """A light measurement of any running instance, tenant orders included.
        The validator gets numbers, never a shell: the tests and their limits
        are fixed here, and only the seed and egress targets come from the caller."""
        _, body = await self.authenticate(request, self.config.validators)
        instance = self.instances.get(request.match_info["instance_id"])
        if instance is None or instance.state != "running":
            return self.reply(request, {"error": "not found"}, 404)
        if time.time() - instance.measured_at < MEASURE_EVERY:
            return self.reply(request, {"error": "measured recently"}, 429)
        try:
            data = json.loads(body or b"{}")
            targets = [{"host": str(ipaddress.IPv4Address(str(t["host"]))), "port": int(t["port"])} for t in data.get("egress_targets", [])][:4]
            if not all(1 <= t["port"] <= 65535 for t in targets):
                raise ValueError("bad port")
            seed = str(data.get("seed", ""))[:128]
        except (ValueError, KeyError, TypeError) as error:
            return self.reply(request, {"error": str(error) or "bad request"}, 400)
        instance.measured_at = time.time()
        params = {"tests": list(LIGHT_TESTS), "seed": seed, "egress_targets": targets, "kvm_exits": 5000, "steal_seconds": 1.0}
        try:
            code, out, _ = await self.config.runtime.exec(instance.spec(), "python3 /opt/atlas/agent.py", json.dumps(params).encode(), 60)
            report = json.loads(out) if code == 0 else None
        except (RuntimeFailure, ValueError):
            report = None
        if report is None:
            # A tenant may have removed the agent or the control key; that is their right.
            return self.reply(request, {"error": "measurement unavailable"}, 409)
        return self.reply(request, {"instance_id": instance.instance_id, "kind": instance.kind, "tier": instance.tier,
                                    "profile": instance.profile, "report": report})

    async def report(self, request: web.Request) -> web.Response:
        """A validator's verdict on this node, kept for `atlas-node status`.
        It changes nothing here: the node only stores what it was told."""
        caller, body = await self.authenticate(request, self.config.validators)
        try:
            data = json.loads(body)
            if not isinstance(data, dict) or data.get("hotkey") != self.config.hotkey.ss58_address:
                raise ValueError("report is not about this node")
        except (ValueError, RecursionError) as error:
            return self.reply(request, {"error": str(error) or "bad report"}, 400)
        try:
            reports = json.loads(self.reports_file.read_text())
            if not isinstance(reports, dict):
                reports = {}
        except (OSError, ValueError):
            reports = {}
        reports = {hotkey: value for hotkey, value in reports.items() if hotkey in self.config.validators}
        reports[caller] = {"received": time.time(), "report": data}
        try:
            self.config.state_dir.mkdir(parents=True, exist_ok=True)
            tmp = self.reports_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(reports))
            os.replace(tmp, self.reports_file)
        except OSError as error:
            log.warning("could not store a validator report: %s", error)
            return self.reply(request, {"error": "not stored"}, 500)
        return self.reply(request, {"stored": True})

    async def set_lease(self, request: web.Request) -> web.Response:
        """A new lease epoch. Epochs only go up, so an instance that was
        presumed lost and later reappears holds a stale one."""
        caller, body = await self.authenticate(request, self.config.gateways)
        instance = self._owned(request, caller)
        if instance is None:
            return self.reply(request, {"error": "not found"}, 404)
        try:
            epoch = int(json.loads(body)["lease_epoch"])
        except (ValueError, KeyError, TypeError):
            return self.reply(request, {"error": "bad lease"}, 400)
        # A repeated epoch is accepted while it has not reached the instance, so a failed delivery can be retried.
        if epoch < instance.lease_epoch or (epoch == instance.lease_epoch and instance.lease_delivered == epoch):
            return self.reply(request, {"error": "lease epoch must increase", "lease_epoch": instance.lease_epoch}, 409)
        instance.lease_epoch = epoch
        self._save()
        delivered = await self._deliver_lease(instance)
        return self.reply(request, {**instance.view(self.config.public_host), "delivered": delivered})

    async def start(self, request: web.Request) -> web.Response:
        """Starts a stopped tenant instance again from its disk."""
        caller, _ = await self.authenticate(request, self.config.gateways)
        instance = self._owned(request, caller)
        if instance is None:
            return self.reply(request, {"error": "not found"}, 404)
        if instance.state != "stopped":
            return self.reply(request, {"error": f"instance is {instance.state}"}, 409)
        instance.restarts = 0
        self._spawn(self._restart(instance))
        return self.reply(request, instance.view(self.config.public_host), 202)

    async def _pause_or_resume(self, request: web.Request, pause: bool) -> web.Response:
        caller, _ = await self.authenticate(request, self.config.gateways)
        instance = self._owned(request, caller)
        if instance is None:
            return self.reply(request, {"error": "not found"}, 404)
        async with self._lock(instance.instance_id):
            if instance.state != ("running" if pause else "paused"):
                return self.reply(request, {"error": f"instance is {instance.state}"}, 409)
            try:
                await (self.config.runtime.pause if pause else self.config.runtime.resume)(instance.spec())
            except RuntimeFailure as error:
                return self.reply(request, {"error": str(error)}, 502)
            instance.state = "paused" if pause else "running"
            self._save()
        if not pause:
            await self._deliver_lease(instance)
        return self.reply(request, instance.view(self.config.public_host))

    async def pause(self, request: web.Request) -> web.Response:
        return await self._pause_or_resume(request, True)

    async def unpause(self, request: web.Request) -> web.Response:
        return await self._pause_or_resume(request, False)

    # -- app ---------------------------------------------------------------

    async def _background(self, app: web.Application) -> None:
        async def reaper() -> None:
            while True:
                await asyncio.sleep(REAP_EVERY)
                try:
                    await self.reap()
                except Exception:  # noqa: BLE001 - the reaper must keep running
                    log.exception("reaper failed")

        async def heartbeat() -> None:
            while True:
                try:
                    self._write_status()
                except OSError as error:
                    log.warning("could not write status: %s", error)
                await asyncio.sleep(HEARTBEAT)

        await self.resume()
        app[BACKGROUND] = [asyncio.ensure_future(reaper()), asyncio.ensure_future(heartbeat())]

    async def _stop(self, app: web.Application) -> None:
        for task in app.get(BACKGROUND, []):
            task.cancel()

    def app(self) -> web.Application:
        app = web.Application(client_max_size=MAX_BODY)
        app.router.add_get("/v1/inventory", self.inventory)
        app.router.add_post("/v1/instances", self.create)
        app.router.add_get("/v1/instances/{instance_id}", self.show)
        app.router.add_delete("/v1/instances/{instance_id}", self.delete)
        app.router.add_post("/v1/instances/{instance_id}/exec", self.exec)
        app.router.add_post("/v1/instances/{instance_id}/measure", self.measure)
        app.router.add_post("/v1/instances/{instance_id}/lease", self.set_lease)
        app.router.add_post("/v1/instances/{instance_id}/pause", self.pause)
        app.router.add_post("/v1/instances/{instance_id}/resume", self.unpause)
        app.router.add_post("/v1/instances/{instance_id}/start", self.start)
        app.router.add_post("/v1/report", self.report)
        app.on_startup.append(self._background)
        app.on_cleanup.append(self._stop)
        return app
