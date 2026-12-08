"""Instance sizes. A unit is one S instance; capacity and usage are counted
in units so that different sizes add up."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Tier:
    name: str
    vcpus: int
    memory_mib: int
    disk_gib: int
    units: int


MIN_HOST_UNITS = 4  # the smallest host validators accept, in units

TIERS = {
    "S": Tier("S", 2, 4096, 20, 1),
    "M": Tier("M", 4, 8192, 40, 2),
    "L": Tier("L", 8, 16384, 50, 4),
}
