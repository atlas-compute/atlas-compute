"""The validator's view of the chain, behind a small interface so the loop
can be tested without a network."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Protocol


def axon_address(axon) -> str | None:
    """The chain stores an axon as {"ip": int, "port": int, "ip_type": 4|6, ...}.
    Returns "host:port", or None when nothing is published."""
    if not axon:
        return None
    if isinstance(axon, str):
        return axon
    ip, port = int(axon.get("ip", 0)), int(axon.get("port", 0))
    if not ip or not port:
        return None
    try:
        if int(axon.get("ip_type", 4)) == 6:
            return f"[{ipaddress.IPv6Address(ip)}]:{port}"
        return f"{ipaddress.IPv4Address(ip)}:{port}"
    except ValueError:
        return None


@dataclass
class Neuron:
    uid: int
    hotkey: str
    axon: str | None  # "ip:port"
    validator_permit: bool


@dataclass
class Snapshot:
    block: int
    owner_hotkey: str
    neurons: list[Neuron]

    @property
    def owner_uid(self) -> int | None:
        """The UID of the subnet owner's hotkey, or None when it is not
        registered. Never a guess: weight meant for the owner must not land
        on whoever happens to hold another UID."""
        for neuron in self.neurons:
            if neuron.hotkey == self.owner_hotkey:
                return neuron.uid
        return None


class Chain(Protocol):
    def snapshot(self) -> Snapshot: ...
    def set_weights(self, weights: dict[int, float]) -> None: ...


class BittensorChain:
    """Reads the metagraph and sets weights with the validator hotkey."""

    def __init__(self, network: str, netuid: int, wallet_name: str, hotkey: str, wallet_path: str, version_key: int = 0):
        import bittensor as bt

        self.bt = bt
        self.network, self.netuid, self.version_key = network, netuid, version_key
        self.wallet = bt.Wallet(name=wallet_name, hotkey=hotkey, path=wallet_path)
        self.subtensor = bt.Subtensor(network)

    def snapshot(self) -> Snapshot:
        raw = self.subtensor.read("metagraph", netuid=self.netuid)
        neurons = [
            Neuron(uid, hotkey, axon_address(raw["axons"][uid]), bool(raw["validator_permit"][uid]))
            for uid, hotkey in enumerate(raw["hotkeys"])
        ]
        return Snapshot(int(raw["block"]), raw["owner_hotkey"], neurons)

    def set_weights(self, weights: dict[int, float]) -> None:
        # Picks plain or commit-reveal on its own, and raises on failure.
        self.bt.set_weights(self.netuid, weights, wallet=self.wallet, network=self.network, version_key=self.version_key)
