"""Placement and lifecycle operations backed by durable order intents."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import math
import os
import tempfile
import time
from pathlib import Path

import aiohttp
from bittensor_core import Keypair

from ..admission import ApprovedMiners
from ..protocol import SSH_KEY
from ..tiers import TIERS
from ..validator.client import NodeClient, NodeError, Reply
from .discovery import Discovery, NodeAddress
from .state import State

log = logging.getLogger(__name__)
STATES = {"starting", "running", "paused", "stopped", "destroying", "destroyed", "failed"}


class GatewayError(Exception):
    """An order could not be placed or a node refused an operation."""


class Gateway:
    def __init__(self, keypair: Keypair, discovery: Discovery, state_dir: str | Path = "~/.atlas-gateway", *,
                 scores: dict[str, float] | None = None, score_threshold: float = 0.0,
                 request_timeout: float = 30.0, ready_timeout: float = 300.0, poll_interval: float = 0.5,
                 miners_file: str | Path | None = None):
        self.keypair, self.discovery = keypair, discovery
        self.miners = ApprovedMiners(miners_file)
        self.state = State(state_dir, keypair.ss58_address)
        self.scores, self.score_threshold = scores, score_threshold
        self.request_timeout, self.ready_timeout, self.poll_interval = request_timeout, ready_timeout, poll_interval
        if not math.isfinite(score_threshold) or any(not math.isfinite(v) or v <= 0 for v in
                                                    (request_timeout, ready_timeout, poll_interval)):
            raise ValueError("timeouts must be positive and the score threshold finite")

    def instance_id(self, order_id: str) -> str:
        return hashlib.sha256(json.dumps([self.keypair.ss58_address, order_id], separators=(",", ":")).encode()).hexdigest()[:32]

    async def _call(self, session: aiohttp.ClientSession, node: dict, method: str, path: str,
                    payload: dict | None = None) -> Reply:
        client = NodeClient(session, self.keypair, node["url"], node["hotkey"])
        return await client.call(method, path, payload, timeout=self.request_timeout)

    async def _nodes(self, session: aiohttp.ClientSession) -> list[dict]:
        self.miners.reload()

        async def inventory(address: NodeAddress) -> dict | None:
            node = {"hotkey": address.hotkey, "url": address.url}
            if address.hotkey == self.keypair.ss58_address:
                return None
            if not self.miners.allows(address.hotkey):
                return {**node, "approved": False, "placeable": False, "admission": "not approved"}
            try:
                reply = await self._call(session, node, "GET", "/v1/inventory")
                data = reply.data
                if reply.status != 200 or data.get("hotkey") != address.hotkey:
                    return None
                counts = [data[key] for key in ("units_total", "units_orders", "units_probes")]
                if any(type(value) is not int or value < 0 for value in counts):
                    return None
                free = counts[0] - counts[1] - counts[2]
                disk = data.get("disk_available_gib", 0)
                if isinstance(disk, bool) or not isinstance(disk, (int, float)) or not math.isfinite(disk) or disk < 0:
                    return None
                if any(not isinstance(data.get(key), list) or not all(isinstance(item, str) for item in data[key])
                       for key in ("images", "profiles")):
                    return None
                approval = {"approved": True} if self.miners.hotkeys is not None else {}
                return {**node, **approval, "free_units": free, "inventory": data}
            except (NodeError, KeyError, TypeError, ValueError):
                return None

        replies = await asyncio.gather(*(inventory(node) for node in await self.discovery.nodes()))
        return sorted((node for node in replies if node is not None), key=lambda node: node["hotkey"])

    async def nodes(self) -> list[dict]:
        async with aiohttp.ClientSession() as session:
            return await self._nodes(session)

    def _candidates(self, nodes: list[dict], tier: str, image: str) -> list[dict]:
        size = TIERS[tier]
        candidates = []
        for node in nodes:
            if not self.miners.allows(node["hotkey"]) or node.get("approved") is False:
                continue
            inventory = node["inventory"]
            if self.scores is not None:
                score = self.scores.get(node["hotkey"], 0.0)
                if not math.isfinite(score) or score < self.score_threshold:
                    continue
            if node["free_units"] < size.units or inventory.get("disk_available_gib", float("inf")) < size.disk_gib:
                continue
            if image not in inventory.get("images", []) or "open" not in inventory.get("profiles", []):
                continue
            candidates.append(node)
        return sorted(candidates, key=lambda node: (node["free_units"], node["hotkey"]))

    @staticmethod
    def _require(reply: Reply) -> dict:
        if not 200 <= reply.status < 300:
            raise GatewayError(f"node returned HTTP {reply.status}: {reply.data.get('error', 'request failed')}")
        return reply.data

    def _record(self, order: dict, data: dict) -> dict:
        if data.get("instance_id") != order["instance_id"] or data.get("kind") != "order" \
                or data.get("tier") != order["tier"] or data.get("image") != order["image"] or data.get("profile") != "open" \
                or not isinstance(data.get("state"), str) or data["state"] not in STATES:
            raise GatewayError("node returned an inconsistent instance")
        epoch = data.get("lease_epoch")
        if type(epoch) is not int or epoch < order["lease_epoch"]:
            raise GatewayError("node returned an invalid lease epoch")
        connection = data.get("connection")
        if data["state"] == "running":
            if not isinstance(connection, dict) or not isinstance(connection.get("host"), str) \
                    or type(connection.get("port")) is not int or not 1 <= connection["port"] <= 65535:
                raise GatewayError("node returned an invalid SSH endpoint")
            order["ssh_host"], order["ssh_port"] = connection["host"], connection["port"]
        order.update(state=data["state"], lease_epoch=epoch, accepted=True, reachable=True,
                     checked_at=time.time(), error=data.get("error", ""))
        for key in ("expires", "destruction", "destroyed_at"):
            if key in data:
                order[key] = data[key]
        return self.state.save(order)

    @staticmethod
    def _path(order: dict) -> str:
        return f"/v1/instances/{order['instance_id']}"

    async def _show(self, session: aiohttp.ClientSession, order: dict) -> dict:
        if not order["hotkey"]:
            return order
        reply = await self._call(session, order, "GET", self._path(order))
        if reply.status == 404:
            if order["accepted"] and order["state"] not in ("destroyed", "failed"):
                order["state"] = "gone"
            order.update(reachable=True, checked_at=time.time(), error="")
            return self.state.save(order)
        return self._record(order, self._require(reply))

    async def _wait(self, session: aiohttp.ClientSession, order: dict, *, starting: bool = False) -> dict:
        deadline = time.monotonic() + self.ready_timeout
        while order["state"] == "starting" or (starting and order["state"] == "stopped"):
            if time.monotonic() >= deadline:
                raise GatewayError(f"order {order['order_id']!r} did not become running before the deadline")
            await asyncio.sleep(self.poll_interval)
            order = await self._show(session, order)
        return order

    async def _create_at(self, session: aiohttp.ClientSession, order: dict) -> dict | None:
        reply = await self._call(session, order, "GET", self._path(order))
        if reply.status == 200:
            return await self._wait(session, self._record(order, reply.data))
        if reply.status != 404:
            self._require(reply)
        self.miners.reload()
        if not self.miners.allows(order["hotkey"]):
            raise GatewayError(f"miner {order['hotkey']} is not approved for new orders")
        # A node retains terminal records for 24 hours. An older unresolved
        # intent cannot safely distinguish a missing request from a forgotten one.
        if time.time() - order["attempted_at"] >= 86400:
            raise GatewayError("unresolved create is older than the node's record retention; refusing to recreate")
        payload = {"instance_id": order["instance_id"], "tier": order["tier"], "ssh_keys": order["ssh_keys"],
                   "image": order["image"], "profile": "open", "lease_epoch": 1, "ttl_seconds": 0}
        reply = await self._call(session, order, "POST", "/v1/instances", payload)
        if reply.status == 409 and reply.data.get("error") == "full":
            order.update(hotkey="", url="", attempted_at=0.0)
            self.state.save(order)
            return None
        order = self._record(order, self._require(reply))
        order = await self._wait(session, order)
        if order["state"] != "running":
            raise GatewayError(f"instance became {order['state']}; the order remains recorded")
        return order

    async def create(self, order_id: str, tier: str, ssh_keys: list[str], image: str = "ubuntu-2404") -> dict:
        if not isinstance(order_id, str) or not order_id.strip():
            raise ValueError("order_id must be a nonempty string")
        if not isinstance(tier, str) or tier not in TIERS:
            raise ValueError("tier must be S, M or L")
        if not isinstance(ssh_keys, list) or not 1 <= len(ssh_keys) <= 16 \
                or any(not isinstance(key, str) or not SSH_KEY.fullmatch(key.strip()) for key in ssh_keys):
            raise ValueError("provide between 1 and 16 valid SSH public keys")
        if not isinstance(image, str) or not image:
            raise ValueError("image must be nonempty")
        keys = [key.strip() for key in ssh_keys]
        async with self.state.locked(), aiohttp.ClientSession() as session:
            try:
                order = self.state.get(order_id)
            except KeyError:
                order = {"order_id": order_id, "instance_id": self.instance_id(order_id), "tier": tier, "image": image,
                         "ssh_keys": keys, "hotkey": "", "url": "", "ssh_host": "", "ssh_port": 0,
                         "state": "pending", "created_at": time.time(), "attempted_at": 0.0, "accepted": False,
                         "lease_epoch": 1, "lease_pending": None, "reachable": False}
                self.state.save(order)
            if (order["tier"], order["image"], order["ssh_keys"]) != (tier, image, keys):
                raise ValueError("order_id already exists with different parameters")
            if order["accepted"]:
                if order["state"] == "starting":
                    return await self._wait(session, order)
                return order
            attempted = set()
            if order["hotkey"]:
                attempted.add(order["hotkey"])
                existing = await self._create_at(session, order)
                if existing is not None:
                    return existing
            for node in self._candidates(await self._nodes(session), tier, image):
                if node["hotkey"] in attempted:
                    continue
                order.update(hotkey=node["hotkey"], url=node["url"], attempted_at=time.time())
                self.state.save(order)
                placed = await self._create_at(session, order)
                if placed is not None:
                    return placed
            raise GatewayError("no eligible node has capacity for this order")

    async def list(self) -> list[dict]:
        async with self.state.locked():
            return self.state.orders()

    async def show(self, order_id: str) -> dict:
        async with self.state.locked(), aiohttp.ClientSession() as session:
            return await self._show(session, self.state.get(order_id))

    async def _action(self, order_id: str, action: str) -> dict:
        async with self.state.locked(), aiohttp.ClientSession() as session:
            order = self.state.get(order_id)
            if action == "destroy" and order["state"] == "destroyed":
                return order
            if not order["hotkey"]:
                raise GatewayError("order has no node placement")
            path = self._path(order) + ("" if action == "destroy" else f"/{action}")
            reply = await self._call(session, order, "DELETE" if action == "destroy" else "POST", path)
            order = self._record(order, self._require(reply))
            return await self._wait(session, order, starting=True) if action == "start" else order

    async def pause(self, order_id: str) -> dict:
        return await self._action(order_id, "pause")

    async def resume(self, order_id: str) -> dict:
        return await self._action(order_id, "resume")

    async def start(self, order_id: str) -> dict:
        return await self._action(order_id, "start")

    async def destroy(self, order_id: str) -> dict:
        return await self._action(order_id, "destroy")

    async def _renew(self, session: aiohttp.ClientSession, order: dict, epoch: int | None = None) -> dict:
        order = await self._show(session, order)
        if order["state"] not in ("starting", "running", "paused", "stopped"):
            raise GatewayError(f"cannot renew an instance that is {order['state']}")
        pending = order["lease_pending"]
        target = epoch if epoch is not None else (pending if pending is not None else order["lease_epoch"] + 1)
        if type(target) is not int or target < order["lease_epoch"] or (target == order["lease_epoch"] and target != pending):
            raise ValueError("lease epoch must increase, or retry a pending epoch")
        order["lease_pending"] = target
        self.state.save(order)
        reply = await self._call(session, order, "POST", self._path(order) + "/lease", {"lease_epoch": target})
        if reply.status == 409 and reply.data.get("error") == "lease epoch must increase" and reply.data.get("lease_epoch") == target:
            order.update(lease_epoch=target, lease_pending=None)
        else:
            order = self._record(order, self._require(reply))
            if reply.data.get("delivered") is True:
                order["lease_pending"] = None
        return self.state.save(order)

    async def renew_lease(self, order_id: str, epoch: int | None = None) -> dict:
        async with self.state.locked(), aiohttp.ClientSession() as session:
            return await self._renew(session, self.state.get(order_id), epoch)

    async def _reconcile(self, session: aiohttp.ClientSession) -> list[dict]:
        orders = []
        for order in self.state.orders():
            try:
                order = await self._show(session, order)
            except (NodeError, GatewayError) as error:
                order.update(reachable=False, error=str(error), checked_at=time.time())
                self.state.save(order)
            orders.append(order)
        return orders

    async def reconcile(self) -> list[dict]:
        async with self.state.locked(), aiohttp.ClientSession() as session:
            return await self._reconcile(session)

    async def renew_leases(self, pending_only: bool = False) -> list[dict]:
        """Raises every live order's lease epoch. With `pending_only`, only
        retries epochs whose delivery to the instance is still unconfirmed."""
        async with self.state.locked(), aiohttp.ClientSession() as session:
            results = []
            for order in self.state.orders():
                if order["state"] not in ("starting", "running", "paused", "stopped"):
                    continue
                if pending_only and order["lease_pending"] is None:
                    continue
                try:
                    results.append(await self._renew(session, order))
                except (NodeError, GatewayError, ValueError) as error:
                    log.warning("lease renewal for %s failed: %s", order["order_id"], error)
            return results

    async def usage(self, out: str | Path) -> dict[str, int]:
        path = Path(out).expanduser().resolve()
        database = self.state.path.resolve()
        if str(path) in (str(database), f"{database}-wal", f"{database}-shm"):
            raise ValueError("usage output must not overwrite the gateway database")
        async with self.state.locked(), aiohttp.ClientSession() as session:
            usage: dict[str, int] = {}
            for order in await self._reconcile(session):
                if order["state"] == "running" and order["reachable"]:
                    usage[order["hotkey"]] = usage.get(order["hotkey"], 0) + TIERS[order["tier"]].units
            path.parent.mkdir(parents=True, exist_ok=True)
            temporary = None
            try:
                with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, prefix=f".{path.name}.", delete=False) as handle:
                    temporary = Path(handle.name)
                    json.dump(usage, handle, sort_keys=True)
                    handle.write("\n")
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(temporary, path)
            finally:
                if temporary is not None:
                    temporary.unlink(missing_ok=True)
            return usage

    async def run(self, out: str | Path, interval: float = 60.0) -> None:
        if not math.isfinite(interval) or interval <= 0:
            raise ValueError("interval must be positive")
        while True:
            self.miners.reload()
            await self.reconcile()
            # An epoch is raised on purpose (`renew`), never by the clock: the loop only finishes deliveries.
            await self.renew_leases(pending_only=True)
            await self.usage(out)
            await asyncio.sleep(interval)
