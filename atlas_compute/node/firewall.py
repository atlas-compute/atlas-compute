"""Instance networking rules, as one nftables table the node owns.

Every instance has its own point-to-point link to the host (a /30 on a tap
device), so instances never share a network segment. The table is rebuilt
from the full list of instances and swapped in atomically; nothing outside
`table inet atlas` is touched.

closed  the instance reaches only the destinations on its allow list.
open    the instance reaches the public internet, except private ranges and
        outbound mail, and may be reached on its forwarded SSH port.

In both profiles an instance cannot open connections to the host or to
another instance, and cannot send from an address that is not its own.

Connection tracking is scoped to one instance's lifetime: every connection an
instance is allowed to open is tagged with that instance's mark, and only
packets of connections carrying the mark are let through as "established".
A connection left over from an earlier instance in the same slot, or one that
belongs to a different instance, therefore never matches.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from ..protocol import AllowRule

TABLE = "atlas"
SUBNET = ipaddress.IPv4Network("10.210.0.0/16")
MAX_SLOTS = SUBNET.num_addresses // 4
TAP_PREFIX = "atlas"
# Never reachable from an open instance: private, link-local, shared, loopback, multicast and reserved space.
BLOCKED_OPEN = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "0.0.0.0/8", "224.0.0.0/3")


def tap_name(slot: int) -> str:
    return f"{TAP_PREFIX}{slot}"


def slot_addresses(slot: int) -> tuple[str, str]:
    """(host address, instance address) of a slot's /30."""
    if not 0 <= slot < MAX_SLOTS:
        raise ValueError("slot out of range")
    base = int(SUBNET.network_address) + slot * 4
    return str(ipaddress.IPv4Address(base + 1)), str(ipaddress.IPv4Address(base + 2))


def mac_address(slot: int) -> str:
    return "52:54:00:%02x:%02x:%02x" % ((slot >> 16) & 0xFF, (slot >> 8) & 0xFF, slot & 0xFF)


@dataclass
class Policy:
    slot: int
    profile: str  # "closed" | "open"
    allow: list[AllowRule] = field(default_factory=list)
    ssh_port: int = 0  # host port forwarded to the instance's port 22 (open only)
    mark: int = 1  # connection mark unique to this instance's lifetime (non-zero)


def render(policies: list[Policy]) -> str:
    """The complete nft script for these instances."""
    wildcard = f'"{TAP_PREFIX}*"'
    lines = [
        f"table inet {TABLE}",
        f"delete table inet {TABLE}",
        f"table inet {TABLE} {{",
        "  set blocked_open {",
        "    type ipv4_addr; flags interval;",
        f"    elements = {{ {', '.join(BLOCKED_OPEN)} }}",
        "  }",
    ]
    ordered = sorted(policies, key=lambda p: p.slot)
    for policy in ordered:
        _, guest = slot_addresses(policy.slot)
        mark = policy.mark or 1
        known = f"ct state established,related ct mark {mark} accept"
        lines.append(f"  chain out_{policy.slot} {{")
        lines += [f"    ip saddr != {guest} drop", f"    {known}", "    ct state != new drop"]
        if policy.profile == "open":
            lines += ["    ip daddr @blocked_open drop", "    tcp dport 25 drop", f"    ct mark set {mark} accept"]
        else:
            for rule in policy.allow:
                port = f" tcp dport {rule.port}" if rule.port else ""
                lines.append(f"    ip daddr {rule.network}{port} ct mark set {mark} accept")
        lines += ["    drop", "  }", f"  chain in_{policy.slot} {{"]
        lines += [f"    ip daddr != {guest} drop", f"    {known}"]
        if policy.profile == "open" and policy.ssh_port:
            # Only connections that arrived on the forwarded port, never ones routed straight to the instance.
            lines.append(f"    ct state new ct status dnat tcp dport 22 ct mark set {mark} accept")
        lines += ["    drop", "  }"]
    lines += [
        "  chain forward {",
        "    type filter hook forward priority -10; policy accept;",
        f"    iifname != {wildcard} oifname != {wildcard} return",
        "    meta nfproto != ipv4 drop",
        "    ct state invalid drop",
        f"    iifname {wildcard} oifname {wildcard} drop",
    ]
    if policies:
        outbound = ", ".join(f'"{tap_name(p.slot)}" : jump out_{p.slot}' for p in ordered)
        inbound = ", ".join(f'"{tap_name(p.slot)}" : jump in_{p.slot}' for p in ordered)
        lines += [f"    iifname vmap {{ {outbound} }}", f"    oifname vmap {{ {inbound} }}"]
    lines += [
        "    drop",
        "  }",
        "  chain input {",
        "    type filter hook input priority -10; policy accept;",
        f"    iifname != {wildcard} return",
    ]
    for policy in ordered:
        # Answers to the node's own control connections, and nothing else.
        _, guest = slot_addresses(policy.slot)
        lines.append(f'    iifname "{tap_name(policy.slot)}" ip saddr {guest} ct state established,related accept')
    lines += [
        "    drop",
        "  }",
        "  chain postrouting {",
        "    type nat hook postrouting priority 100; policy accept;",
        f"    ip saddr {SUBNET} oifname != {wildcard} masquerade",
        "  }",
        "  chain prerouting {",
        "    type nat hook prerouting priority -100; policy accept;",
    ]
    for policy in ordered:
        if policy.profile == "open" and policy.ssh_port:
            _, guest = slot_addresses(policy.slot)
            lines.append(f"    iifname != {wildcard} fib daddr type local tcp dport {policy.ssh_port} dnat ip to {guest}:22")
    lines += ["  }", "}", ""]
    return "\n".join(lines)


def remove_script() -> str:
    return f"table inet {TABLE}\ndelete table inet {TABLE}\n"
