"""Command lines: atlas-node for miners, atlas-validator for validators."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import os
import sys
import time
import urllib.request
from pathlib import Path

from . import network
from .admission import ApprovedMiners, read_miners
from .tiers import MIN_HOST_UNITS

DEFAULT_WALLETS = os.path.expanduser("~/.bittensor/wallets")
NODE_STATE = "/var/lib/atlas-node"
VALIDATOR_STATE = str(Path.home() / ".atlas-validator")


def _hotkey(args) -> "Keypair":  # noqa: F821
    import bittensor as bt

    # Only the hotkey is loaded. Nothing here ever asks for the coldkey.
    return bt.Wallet(name=args.wallet, hotkey=args.hotkey, path=args.wallet_path).hotkey


def _wallet_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--wallet", required=True, help="wallet name")
    parser.add_argument("--hotkey", default="default")
    parser.add_argument("--wallet-path", default=DEFAULT_WALLETS)


def _chain_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--network", default=network.NETWORK)
    parser.add_argument("--netuid", type=int, default=network.NETUID)


def _hotkeys(text: str) -> set[str]:
    return {value.strip() for value in text.split(",") if value.strip()}


def _image_paths(state_dir: str) -> dict[str, Path]:
    return {name: Path(state_dir) / "images" / f"{name}.img" for name in network.IMAGES}


# -- atlas-node ------------------------------------------------------------------

def node_main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="atlas-node", description="Serve virtual machines from a physical host.")
    sub = parser.add_subparsers(dest="command", required=True)

    selftest = sub.add_parser("selftest", help="check that this host can serve instances")
    selftest.add_argument("--state-dir", default=NODE_STATE)
    selftest.add_argument("--units", type=int, default=0, help="S-sized instances to offer (default: what fits in memory and CPU threads)")

    image = sub.add_parser("image", help="install or list base images")
    image.add_argument("action", choices=["pull", "list"])
    image.add_argument("name", nargs="?", default="", help="image id (default: all)")
    image.add_argument("--state-dir", default=NODE_STATE)

    run = sub.add_parser("run", help="serve the node API")
    _wallet_args(run)
    run.add_argument("--host", default=None, help="API bind address (direct: all interfaces; relay opt-in: loopback)")
    run.add_argument("--relay", default=network.RELAY, help="outbound wss://<relay>/v1/connect; empty serves the API directly")
    run.add_argument("--relay-audience", help="relay audience (default: HTTPS origin of --relay)")
    run.add_argument("--direct-http", action="store_true", help="also expose the HTTP API when using --relay")
    run.add_argument("--port", type=int, default=8091)
    run.add_argument("--validators", default=network.VALIDATORS, help="comma-separated validator hotkeys allowed to probe")
    run.add_argument("--gateways", default=network.GATEWAYS, help="comma-separated hotkeys allowed to manage tenant orders")
    run.add_argument("--units", type=int, default=0, help="S-sized instances to offer (default: what fits in memory and CPU threads)")
    run.add_argument("--state-dir", default=NODE_STATE)
    run.add_argument("--name", default="main", help="this machine's name, if you run several")
    run.add_argument("--public-host", default="", help="address tenants reach forwarded SSH ports on")
    run.add_argument("--ssh-ports", default="42000-42999", help="host ports forwarded to open instances")
    run.add_argument("--uid-base", type=int, default=200000,
                     help="each instance runs as its own unprivileged numeric user, starting here (0: as the node's user; development only)")
    run.add_argument("--runtime", choices=["qemu", "none"], default="qemu", help="none: track instances only (development)")

    status = sub.add_parser("status", help="capacity and instances on this machine")
    status.add_argument("--state-dir", default=NODE_STATE)
    status.add_argument("--json", action="store_true")

    announce = sub.add_parser("announce", help="publish this node's address on chain")
    _wallet_args(announce)
    _chain_args(announce)
    announce.add_argument("--ip", required=True, help="public address of the node API")
    announce.add_argument("--port", type=int, default=8091)

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    {"selftest": _node_selftest, "image": _node_image, "run": _node_run, "status": _node_status, "announce": _node_announce}[args.command](args)


def _units(requested: int) -> int:
    from .node import host

    return requested or host.default_units()


def _node_selftest(args) -> None:
    from .node import selftest

    checks = selftest.run(Path(args.state_dir), _image_paths(args.state_dir), _units(args.units))
    print(selftest.report(checks))
    raise SystemExit(1 if any(check.result == "FAIL" for check in checks) else 0)


def _published_digest(url: str) -> str:
    """The publisher's SHA-256 for this file, from the SHA256SUMS next to it."""
    base, _, name = url.rpartition("/")
    try:
        with urllib.request.urlopen(f"{base}/SHA256SUMS", timeout=30) as response:
            for line in response.read().decode().splitlines():
                digest, _, listed = line.partition(" ")
                if listed.strip().lstrip("*") == name:
                    return digest
    except OSError:
        pass
    return ""


def _node_image(args) -> None:
    paths = _image_paths(args.state_dir)
    if args.action == "list":
        for name, path in paths.items():
            print(f"{name:<16} {'installed' if path.exists() else 'not installed':<14} {path}")
        return
    names = [args.name] if args.name else list(paths)
    for name in names:
        if name not in network.IMAGES:
            raise SystemExit(f"unknown image {name!r}; known: {', '.join(network.IMAGES)}")
        url, path = network.IMAGES[name], paths[name]
        path.parent.mkdir(parents=True, exist_ok=True)
        expected = _published_digest(url)
        if not expected:
            raise SystemExit(f"could not read the published checksum for {name}; nothing was installed")
        tmp, digest = path.with_suffix(".part"), hashlib.sha256()
        print(f"downloading {name} ...")
        with urllib.request.urlopen(url, timeout=60) as response, open(tmp, "wb") as out:
            while chunk := response.read(1 << 20):
                out.write(chunk)
                digest.update(chunk)
        if digest.hexdigest() != expected:
            tmp.unlink()
            raise SystemExit(f"checksum mismatch for {name}; nothing was installed")
        os.chmod(tmp, 0o444)
        os.replace(tmp, path)
        print(f"installed {name} (sha256 {expected})")


def _node_run(args) -> None:
    from aiohttp import web

    from .node.runtime import QemuRuntime, StateOnlyRuntime
    from .node.server import Node, NodeConfig

    keypair = _hotkey(args)
    validators, gateways = _hotkeys(args.validators), _hotkeys(args.gateways)
    if not validators and not gateways:
        raise SystemExit("nobody could use this node: pass --validators and/or --gateways")
    if not args.name.isidentifier():
        raise SystemExit("--name may use letters, digits and _ only")
    from .node import host

    units = _units(args.units)
    if units <= 0:
        raise SystemExit("this host has no memory or CPU threads to offer; pass --units")
    if args.runtime == "qemu" and units > host.default_units():
        raise SystemExit(f"--units {units} is more than this host holds ({host.memory_units()} by memory, {host.cpu_units()} by CPU threads); "
                         "memory and CPU threads are never oversold")
    if args.runtime == "qemu" and units < MIN_HOST_UNITS:
        print(f"warning: validators accept hosts of {MIN_HOST_UNITS} units or more; this node offers {units}", file=sys.stderr)
    try:
        low, high = (int(part) for part in args.ssh_ports.split("-"))
        if not 1024 <= low <= high <= 65535:
            raise ValueError
    except ValueError:
        raise SystemExit("--ssh-ports must look like 42000-42999, within 1024-65535")
    if args.uid_base < 0 or (args.uid_base and args.uid_base < 1000):
        raise SystemExit("--uid-base must be 0 or at least 1000")
    state_dir = Path(args.state_dir)
    if args.runtime == "qemu":
        if os.geteuid() != 0:
            raise SystemExit("the node needs root for tap devices and nftables")
        images = _image_paths(args.state_dir)
        if not any(path.exists() for path in images.values()):
            raise SystemExit("no base image installed; run `atlas-node image pull` first")
        Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
        runtime = QemuRuntime(state_dir, images, uid_base=args.uid_base)
    else:
        runtime = StateOnlyRuntime()
    config = NodeConfig(hotkey=keypair, validators=validators, gateways=gateways, units=units, runtime=runtime,
                        state_dir=state_dir, name=args.name, public_host=args.public_host, ssh_ports=(low, high))
    app = Node(config).app()
    if args.relay:
        from .relay.client import serve_node

        async def serve():
            async with serve_node(app, keypair, args.relay, args.relay_audience) as runner:
                if args.direct_http:
                    await web.TCPSite(runner, args.host or "127.0.0.1", args.port).start()
                await asyncio.Event().wait()

        try:
            asyncio.run(serve())
        except KeyboardInterrupt:
            pass
    else:
        web.run_app(app, host=args.host or "0.0.0.0", port=args.port, print=None)


def _node_status(args) -> None:
    state_dir = Path(args.state_dir)
    try:
        status = json.loads((state_dir / "status.json").read_text())
    except (OSError, ValueError):
        raise SystemExit(f"no status in {state_dir}; is `atlas-node run` running with this --state-dir?")
    try:
        instances = json.loads((state_dir / "instances.json").read_text())
    except (OSError, ValueError):
        instances = []
    try:
        reports = json.loads((state_dir / "reports.json").read_text())
        reports = reports if isinstance(reports, dict) else {}
    except (OSError, ValueError):
        reports = {}
    if args.json:
        print(json.dumps({"status": status, "instances": instances, "reports": reports}, indent=1))
        return
    age = time.time() - status.get("at", 0)
    print(f"node {status.get('name')}  {status.get('hotkey')}  agent {status.get('agent_version')}")
    print(f"last heartbeat {age:.0f}s ago" + ("  (the node may be down)" if age > 120 else ""))
    print(f"units: {status.get('units_total', 0)} offered, {status.get('units_orders', 0)} rented, {status.get('units_probes', 0)} under probe")
    stats = status.get("stats", {})
    print(f"since start: {stats.get('orders_total', 0)} order(s), {stats.get('probes_total', 0)} probe(s), "
          f"{stats.get('evictions_total', 0)} eviction(s), {stats.get('requests_refused_total', 0)} refused request(s)")
    active = [i for i in instances if i.get("state") in ("starting", "running", "paused", "stopped", "destroying")]
    if active:
        print(f"\n{'instance':<18} {'kind':<6} {'tier':<4} {'profile':<7} {'state':<10} {'ready':>7}")
        for i in active:
            print(f"{i['instance_id']:<18} {i['kind']:<6} {i['tier']:<4} {i['profile']:<7} {i['state']:<10} {i.get('ready_seconds', 0):>6.1f}s")
    _print_reports(reports)


def _float(value) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _ago(at) -> str:
    try:
        seconds = max(0.0, time.time() - float(at))
    except (TypeError, ValueError):
        return "at an unknown time"
    if seconds < 120:
        return f"{seconds:.0f}s ago"
    if seconds < 7200:
        return f"{seconds / 60:.0f} min ago"
    return f"{seconds / 3600:.1f} h ago"


def _print_reports(reports: dict) -> None:
    """What each validator last said about this node: the same requirements,
    with the same numbers, that decide whether it earns."""
    if not reports:
        print("\nno validator report yet. Validators send one about every 20 minutes once this hotkey "
              "is registered, approved and connected, and has been probed.")
        return
    labels = {"probes": "probes", "violations": "violations", "quality": "checks passed",
              "cpu_rate": "CPU rate (steps/s)", "disk_iops": "disk IOPS", "units": "units confirmed",
              "recent_quality": "checks passed, recent"}
    for validator, entry in sorted(reports.items()):
        report = entry.get("report") if isinstance(entry, dict) else None
        if not isinstance(report, dict):
            continue
        hours = _float(report.get("window_seconds", 86400)) / 3600
        print(f"\nvalidator {validator}: report {_ago(entry.get('received'))}, covering the last {hours:.0f} h")
        print("  QUALIFIED: earns an equal share of miner emission" if report.get("qualified")
              else "  NOT QUALIFIED: earns nothing until every requirement below is met")
        if report.get("fully_rented"):
            print("  fully rented: earlier probes count as well")
        print(f"  {'requirement':<26} {'value':>14} {'needed':>14}")
        for item in report.get("requirements", []):
            if not isinstance(item, dict):
                continue
            name, value, need = item.get("name"), item.get("value"), item.get("need")
            if name == "violations":
                needed = "0"
            elif name == "quality" or name == "recent_quality":
                value, needed = f"{_float(value):.1%}", f">= {_float(need):.0%}"
            else:
                value, needed = f"{_float(value):,.0f}", f">= {_float(need):,.0f}"
            print(f"  {labels.get(name, str(name)):<26} {str(value):>14} {needed:>14}  {'ok' if item.get('ok') else 'MISSING'}")
        if report.get("violations"):
            print(f"  violations: {', '.join(map(str, report['violations']))}")
        probe = report.get("last_probe")
        if isinstance(probe, dict):
            line = f"  last probe {_ago(probe.get('at'))}: "
            line += f"{probe.get('passed', 0)}/{probe.get('total', 0)} checks" if probe.get("conclusive", True) else "inconclusive"
            if probe.get("failed"):
                line += f", failed: {', '.join(map(str, probe['failed']))}"
            if probe.get("violations"):
                line += f", violations: {', '.join(map(str, probe['violations']))}"
            if probe.get("note"):
                line += f" ({probe['note']})"
            print(line)
        test = report.get("last_capacity")
        if isinstance(test, dict):
            line = f"  last capacity test {_ago(test.get('at'))}: {test.get('units_confirmed', 0)} of {test.get('units_total', 0)} unit(s) confirmed"
            if test.get("violations"):
                line += f", violations: {', '.join(map(str, test['violations']))}"
            if test.get("note"):
                line += f" ({test['note']})"
            print(line)
        else:
            print("  no capacity test yet")


def _node_announce(args) -> None:
    import bittensor as bt

    from .protocol import AGENT_VERSION

    if not args.netuid:
        raise SystemExit("pass --netuid")
    wallet = bt.Wallet(name=args.wallet, hotkey=args.hotkey, path=args.wallet_path)
    version = int("".join(f"{int(part):02d}" for part in AGENT_VERSION.split(".")))
    result = bt.Subtensor(args.network).execute(bt.ServeAxon(netuid=args.netuid, ip=args.ip, port=args.port, version=version), wallet)
    print("published" if result.success else f"failed: {result.error.code} {result.error.remediation}")


# -- atlas-validator -------------------------------------------------------------

def validator_main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="atlas-validator", description="Probe nodes and set weights.")
    sub = parser.add_subparsers(dest="command", required=True)

    def canary_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--canary-allowed", default="", help="ip:port you control that probes are allowed to reach")
        p.add_argument("--canary-blocked", default="", help="ip:port you control that probes must not reach")

    run = sub.add_parser("run", help="probe every node and set weights")
    _wallet_args(run)
    _chain_args(run)
    canary_args(run)
    run.add_argument("--state-dir", default=VALIDATOR_STATE)
    run.add_argument("--relay-url", help="private relay caller origin")
    run.add_argument("--probe-interval", type=float, default=1800.0, help="mean seconds between probes of one node")
    run.add_argument("--capacity-interval", type=float, default=43200.0, help="mean seconds between capacity tests")
    run.add_argument("--weights-interval", type=float, default=1200.0)
    run.add_argument("--usage-file", default="", help="JSON {hotkey: units} from the gateway's settlement feed")
    run.add_argument("--burn-share", type=float, default=0.0, help="share of miner weight sent to the owner UID")
    run.add_argument("--min-quality", type=float, default=0.9, help="share of checks a miner must pass to qualify (0..1)")
    run.add_argument("--version-key", type=int, default=0)

    for name, text in (("probe", "probe one node now and print the result"), ("fill", "run the capacity test on one node now")):
        cmd = sub.add_parser(name, help=text)
        _wallet_args(cmd)
        canary_args(cmd)
        cmd.add_argument("--url", required=True, help="node API or relay caller URL including /v1/nodes/<hotkey>")
        cmd.add_argument("--miner", required=True, help="the node's hotkey address")

    scores = sub.add_parser("scores", help="scores from the results on disk")
    scores.add_argument("--state-dir", default=VALIDATOR_STATE)
    scores.add_argument("--usage-file", default="", help="JSON {hotkey: units} from the gateway's settlement feed")
    scores.add_argument("--min-quality", type=float, default=0.9)
    canary_args(scores)

    for command in sub.choices.values():
        command.add_argument("--miners-file", type=Path, help="JSON list of operator-approved miner hotkeys")

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        {"run": _validator_run, "probe": _validator_once, "fill": _validator_once, "scores": _validator_scores}[args.command](args)
    except ValueError as error:
        raise SystemExit(str(error)) from error


def _canary(args):
    from .validator.probe import Canary

    return Canary(allowed=args.canary_allowed, blocked=args.canary_blocked)


USAGE_MAX_AGE = 3 * 3600.0  # seconds; an older settlement feed is treated as no feed


def _usage(path: str, max_age: float = USAGE_MAX_AGE) -> dict[str, float]:
    if not path:
        return {}
    try:
        age = time.time() - Path(path).stat().st_mtime
        if age > max_age:
            logging.warning("usage file is %.0f s old; counting no usage until the gateway writes it again", age)
            return {}
        return {str(k): float(v) for k, v in json.loads(Path(path).read_text()).items()}
    except (OSError, ValueError, AttributeError, TypeError):
        logging.warning("usage file unreadable; counting no usage")
        return {}


def _validator_run(args) -> None:
    from .validator import scoring
    from .validator.chain import BittensorChain
    from .validator.validator import Settings, Validator

    if args.miners_file is not None:
        read_miners(args.miners_file)  # fail before opening the wallet or connecting to the chain
    if not args.netuid:
        raise SystemExit("pass --netuid")
    if not 0.0 <= args.min_quality <= 1.0:
        raise SystemExit("--min-quality must be between 0 and 1")
    if not 0.0 <= args.burn_share <= 1.0:
        raise SystemExit("--burn-share must be between 0 and 1")
    state_dir = Path(args.state_dir)
    try:
        state_dir.mkdir(parents=True, exist_ok=True)
        (state_dir / ".writable").write_text("")
    except OSError as error:
        raise SystemExit(f"cannot write to --state-dir {state_dir}: {error}")
    chain = BittensorChain(args.network, args.netuid, args.wallet, args.hotkey, args.wallet_path, args.version_key)
    settings = Settings(state_dir=state_dir, canary=_canary(args), params=scoring.Params(min_quality=args.min_quality, burn_share=args.burn_share),
                        probe_interval=args.probe_interval, capacity_interval=args.capacity_interval,
                        weights_interval=args.weights_interval, usage=lambda: _usage(args.usage_file), miners_file=args.miners_file,
                        relay_url=args.relay_url)
    asyncio.run(Validator(chain, chain.wallet.hotkey, settings).run())


def _validator_once(args) -> None:
    import aiohttp

    from .validator.client import NodeClient
    from .validator.probe import fill, probe

    miners = ApprovedMiners(args.miners_file)
    if not miners.allows(args.miner):
        raise SystemExit(f"miner {args.miner} is not approved")

    async def once() -> dict:
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(limit=0)) as session:
            client = NodeClient(session, _hotkey(args), args.url, args.miner)
            result = await (probe(client, _canary(args)) if args.command == "probe" else fill(client))
            return result.to_json()

    print(json.dumps(asyncio.run(once()), indent=1))


def _validator_scores(args) -> None:
    """The same records and the same formula the running validator uses."""
    from .validator import scoring
    from .validator.validator import build_records

    miners = ApprovedMiners(args.miners_file)
    state_dir = Path(args.state_dir)
    probes = []
    try:
        for line in (state_dir / "probes.jsonl").read_text().splitlines():
            try:
                probes.append(json.loads(line))
            except ValueError:
                continue
    except OSError:
        raise SystemExit(f"no probe results in {state_dir}")
    try:
        capacity = json.loads((state_dir / "capacity.json").read_text())
    except (OSError, ValueError):
        capacity = {}
    hotkeys = sorted({str(entry.get("hotkey")) for entry in probes if isinstance(entry, dict)})
    params = scoring.Params(min_quality=args.min_quality)
    records = build_records(list(enumerate(hotkeys)), probes, capacity, _usage(args.usage_file), 86400.0, time.time(),
                            _canary(args), miners.hotkeys, 7 * 86400.0)
    result = scoring.scores(records, params)
    print(f"{'hotkey':<50} {'probes':>6} {'quality':>8} {'perf':>6} {'units':>6} {'rented':>6} {'score':>8}  violations")
    for record, hotkey in zip(records, hotkeys):
        flags = sorted({v for probe in record.probes for v in probe.get("violations", [])})
        if record.fully_rented:
            flags.append("fully rented: earlier probes count")
        if record.probes and not scoring.fast_enough(record.probes, params):
            flags.append("below hardware floor")
        if not miners.allows(hotkey):
            flags.append("not approved")
        print(f"{hotkey:<50} {len(record.probes):>6} {scoring.quality(record.probes):>8.3f} "
              f"{scoring.performance(record.probes, params):>6.2f} {record.capacity_units:>6.0f} {record.usage_units:>6.0f} {result[record.uid]:>8.3f}  {', '.join(flags)}")


if __name__ == "__main__":
    sys.exit("use the atlas-node or atlas-validator entry points")
