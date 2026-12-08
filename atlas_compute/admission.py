"""Operator approval shared by validator rewards and gateway placement."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from threading import Lock

from bittensor_core import ss58_decode

log = logging.getLogger(__name__)


def read_miners(path: str | Path) -> frozenset[str]:
    """Read a complete approval list, rejecting it if any entry is invalid."""
    try:
        entries = json.loads(Path(path).read_text())
        if isinstance(entries, dict):
            entries = entries.get("miners")
        if not isinstance(entries, list):
            raise ValueError('expected a JSON list or an object {"miners": [...]}')
        miners = set()
        for index, hotkey in enumerate(entries, 1):
            try:
                if not isinstance(hotkey, str) or len(ss58_decode(hotkey)) != 32:
                    raise ValueError("expected a hotkey ss58 address")
            except (ValueError, TypeError) as error:
                raise ValueError(f"entry {index} is not a well-formed hotkey ss58 address: {hotkey!r}") from error
            if hotkey in miners:
                raise ValueError(f"duplicate hotkey at entry {index}: {hotkey}")
            miners.add(hotkey)
        return frozenset(miners)
    except (OSError, ValueError, RecursionError) as error:
        raise ValueError(f"cannot load approved miners file {path}: {error}") from error


class ApprovedMiners:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path is not None else None
        self.hotkeys = read_miners(self.path) if self.path is not None else None
        self._lock = Lock()
        if self.path is None:
            log.warning("miner admission is open to every registered hotkey; set --miners-file to require operator approval")

    def allows(self, hotkey: str) -> bool:
        return self.hotkeys is None or hotkey in self.hotkeys

    def reload(self) -> None:
        if self.path is None:
            return
        # Measurement and weight loops may reload from different threads.
        with self._lock:
            try:
                hotkeys = read_miners(self.path)
            except ValueError as error:
                log.error("%s; keeping the last good approval list", error)
            else:
                self.hotkeys = hotkeys
