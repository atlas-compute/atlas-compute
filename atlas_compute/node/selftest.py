"""Local checks a miner runs before joining: is this host able to serve
instances the way validators will measure them?"""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from ..guest import agent
from ..tiers import MIN_HOST_UNITS, TIERS
from . import host

TOOLS = ("qemu-system-x86_64", "qemu-img", "cloud-localds", "nft", "ip", "ssh", "ssh-keygen")


@dataclass
class Check:
    name: str
    result: str  # "PASS" | "WARN" | "FAIL"
    detail: str


def _forward_drop_policies() -> list[str]:
    """Other firewalls that drop forwarded packets by default would also drop
    instance traffic this node allows."""
    try:
        listing = subprocess.run(["nft", "list", "ruleset"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    found, table = [], ""
    for line in listing.splitlines():
        text = line.strip()
        if text.startswith("table "):
            table = text.removesuffix("{").strip()
        elif "hook forward" in text and "policy drop" in text and "atlas" not in table:
            found.append(table)
    return found


def run(state_dir: Path, images: dict[str, Path], units: int) -> list[Check]:
    facts = host.facts()
    checks = [
        Check("physical host", "PASS" if facts["virtualization"] == "none" else "FAIL",
              "bare metal" if facts["virtualization"] == "none" else f"this machine is itself virtual ({facts['virtualization']}); only physical hosts are accepted"),
        Check("KVM", "PASS" if facts["kvm"] else "FAIL", "/dev/kvm is usable" if facts["kvm"] else "/dev/kvm is missing or not accessible"),
        Check("nested virtualization", "PASS" if facts["nested"] else "FAIL",
              "enabled" if facts["nested"] else "enable it: options kvm_intel nested=1 (or kvm_amd) in /etc/modprobe.d"),
    ]
    missing = [tool for tool in TOOLS if not shutil.which(tool)]
    checks.append(Check("tools", "FAIL" if missing else "PASS", f"missing: {', '.join(missing)}" if missing else "all present"))
    checks.append(Check("root", "PASS" if os.geteuid() == 0 else "FAIL", "running as root" if os.geteuid() == 0 else "the node needs root for tap devices and nftables"))
    forwarding = host._read("/proc/sys/net/ipv4/ip_forward") == "1"
    checks.append(Check("IP forwarding", "PASS" if forwarding else "WARN", "on" if forwarding else "off; `atlas-node run` turns it on"))
    drops = _forward_drop_policies()
    checks.append(Check("other firewalls", "WARN" if drops else "PASS",
                        f"{', '.join(drops)} drops forwarded packets by default; instance traffic needs an accept rule there" if drops else "nothing else drops forwarded packets"))
    installed = sorted(name for name, path in images.items() if Path(path).exists())
    checks.append(Check("images", "PASS" if installed else "FAIL", ", ".join(installed) if installed else "none installed; run `atlas-node image pull`"))
    fit = host.default_units()
    sizes = (f"{units} unit(s) offered; {host.memory_units()} fit in {facts['memory_mib']} MiB with {host.HOST_RESERVE_MIB} MiB kept for the host, "
             f"{host.cpu_units()} in {facts['threads']} threads at {TIERS['S'].vcpus} per unit")
    if units > fit:
        checks.append(Check("capacity", "FAIL", f"{sizes}; memory and CPU threads are never oversold"))
    elif units < MIN_HOST_UNITS:
        checks.append(Check("capacity", "FAIL", f"{sizes}; validators accept hosts of {MIN_HOST_UNITS} units or more"))
    else:
        checks.append(Check("capacity", "PASS", sizes))
    try:
        free_gib = shutil.disk_usage(state_dir if state_dir.exists() else state_dir.parent).free / (1 << 30)
        checks.append(Check("disk", "PASS" if free_gib >= 20 * units else "WARN", f"{free_gib:.0f} GiB free for up to {20 * units} GiB of instance disks"))
    except OSError as error:
        checks.append(Check("disk", "FAIL", str(error)))
    kvm = agent.test_kvm({"kvm_exits": 20000}) if facts["kvm"] else {"available": False}
    checks.append(Check("exit latency", "PASS" if kvm.get("available") else "FAIL",
                        f"{kvm['exit_ns'] / 1000:.1f} microseconds per exit on the host" if kvm.get("available") else str(kvm.get("error", "KVM unavailable"))))
    return checks


def report(checks: list[Check]) -> str:
    width = max(len(check.name) for check in checks)
    lines = [f"{check.result:<4}  {check.name:<{width}}  {check.detail}" for check in checks]
    failed = sum(check.result == "FAIL" for check in checks)
    lines.append("")
    lines.append("Ready to serve." if not failed else f"{failed} check(s) failed.")
    return "\n".join(lines)
