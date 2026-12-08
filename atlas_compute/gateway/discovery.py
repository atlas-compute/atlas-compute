"""Node addresses from a subnet snapshot or a static JSON file."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from urllib.parse import urlsplit

from ..validator.chain import Chain


@dataclass(frozen=True)
class NodeAddress:
    hotkey: str
    url: str


class Discovery(Protocol):
    async def nodes(self) -> list[NodeAddress]: ...


class StaticDiscovery:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    async def nodes(self) -> list[NodeAddress]:
        entries = json.loads(self.path.read_text())
        if not isinstance(entries, list):
            raise ValueError("nodes file must be a JSON list")
        nodes = []
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("hotkey"), str) or not entry["hotkey"]:
                raise ValueError("each node needs a hotkey and URL")
            url = entry.get("url")
            if not isinstance(url, str) or urlsplit(url).scheme not in ("http", "https") or not urlsplit(url).hostname:
                raise ValueError("node URL must use http or https")
            nodes.append(NodeAddress(entry["hotkey"], url.rstrip("/")))
        if len({node.hotkey for node in nodes}) != len(nodes):
            raise ValueError("nodes file contains duplicate hotkeys")
        return nodes


class ChainDiscovery:
    def __init__(self, chain: Chain):
        self.chain = chain

    async def nodes(self) -> list[NodeAddress]:
        snapshot = await asyncio.to_thread(self.chain.snapshot)
        return [NodeAddress(neuron.hotkey, f"http://{neuron.axon}") for neuron in snapshot.neurons if neuron.axon]


class RelayDiscovery:
    """Connected hotkeys from the private relay listener; Gateway applies approval."""

    def __init__(self, url: str):
        if urlsplit(url).scheme not in ("http", "https") or not urlsplit(url).hostname:
            raise ValueError("relay URL must use http or https")
        self.url = url.rstrip("/")

    async def nodes(self) -> list[NodeAddress]:
        import aiohttp
        from bittensor_core import ss58_decode

        async with aiohttp.ClientSession() as session:
            async with session.get(self.url + "/v1/nodes", timeout=aiohttp.ClientTimeout(total=10)) as response:
                response.raise_for_status()
                entries = await response.json()
        if not isinstance(entries, list):
            raise ValueError("invalid relay node list")
        nodes = []
        for entry in entries:
            hotkey = entry.get("hotkey") if isinstance(entry, dict) else None
            if not isinstance(hotkey, str) or len(ss58_decode(hotkey)) != 32:
                raise ValueError("invalid relay hotkey")
            nodes.append(NodeAddress(hotkey, f"{self.url}/v1/nodes/{hotkey}"))
        return nodes
