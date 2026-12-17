"""Facts about the machine the node runs on."""

from __future__ import annotations

import os
import shutil
import subprocess

from ..tiers import TIERS

HOST_RESERVE_MIB = 8192  # memory kept for the host itself


def _read(path: str) -> str:
    try:
        with open(path) as handle:
            return handle.read().strip()
    except OSError:
        return ""


def memory_mib() -> int:
    for line in _read("/proc/meminfo").splitlines():
        if line.startswith("MemTotal:"):
            return int(line.split()[1]) // 1024
    return 0


def cpu_model() -> str:
    for line in _read("/proc/cpuinfo").splitlines():
        if line.startswith("model name"):
            return line.split(":", 1)[1].strip()
    return ""


def virtualization() -> str:
    """"none" on bare metal, otherwise the hypervisor systemd detects."""
    if not shutil.which("systemd-detect-virt"):
        return "unknown"
    try:
        found = subprocess.run(["systemd-detect-virt"], capture_output=True, text=True, timeout=5).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    return found or "unknown"


def nested_enabled() -> bool:
    return any(_read(f"/sys/module/{module}/parameters/nested") in ("Y", "1") for module in ("kvm_intel", "kvm_amd"))


def memory_units() -> int:
    """S-sized instances that fit in memory once the host reserve is set aside."""
    return max(0, (memory_mib() - HOST_RESERVE_MIB) // TIERS["S"].memory_mib)


def threads() -> int:
    """Hardware threads this process may run on; instances inherit the limit."""
    try:
        return len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        return os.cpu_count() or 0


def cpu_units() -> int:
    """S-sized instances whose vCPUs each get a hardware thread of their own."""
    return max(0, threads() // TIERS["S"].vcpus)


def default_units() -> int:
    """The most a host may offer. Neither memory nor CPU threads are
    oversold, so the smaller of the two decides capacity."""
    return min(memory_units(), cpu_units())


def facts() -> dict:
    return {
        "cpu_model": cpu_model(),
        "threads": threads(),
        "memory_mib": memory_mib(),
        "virtualization": virtualization(),
        "kvm": os.access("/dev/kvm", os.R_OK | os.W_OK),
        "nested": nested_enabled(),
        "kernel": os.uname().release,
    }
