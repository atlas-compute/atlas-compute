"""The atlas-gateway command line."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
from pathlib import Path

from .admission import read_miners
from .cli import _chain_args, _hotkey, _wallet_args
from .gateway import ChainDiscovery, Gateway, GatewayError, RelayDiscovery, StaticDiscovery
from .validator.chain import BittensorChain
from .validator.client import NodeError


def gateway_main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="atlas-gateway", description="Place and manage tenant instances.")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("nodes", "create", "show", "list", "pause", "resume", "start", "destroy", "renew", "reconcile", "usage", "run"):
        command = sub.add_parser(name)
        _wallet_args(command)
        _chain_args(command)
        command.add_argument("--state-dir", default=str(Path.home() / ".atlas-gateway"))
        source = command.add_mutually_exclusive_group()
        source.add_argument("--nodes-file", help="JSON list of nodes; use without a chain")
        source.add_argument("--relay-url", help="private relay caller origin")
        command.add_argument("--miners-file", type=Path, help="JSON list of operator-approved miner hotkeys")
        command.add_argument("--json", action="store_true", help="print JSON data")
        if name == "create":
            command.add_argument("--order", required=True)
            command.add_argument("--tier", required=True, choices=["S", "M", "L"])
            command.add_argument("--ssh-key", action="append", required=True, help="public key or @file; repeat for multiple keys")
            command.add_argument("--image", default="ubuntu-2404")
            command.add_argument("--scores-file", help="optional JSON {hotkey: score}")
            command.add_argument("--score-threshold", type=float, default=0.0)
        elif name in ("show", "pause", "resume", "start", "destroy", "renew"):
            command.add_argument("order")
            if name == "renew":
                command.add_argument("--epoch", type=int, help="new lease epoch (default: next epoch or retry pending)")
        elif name in ("usage", "run"):
            command.add_argument("--out", required=True, help="settlement JSON file for the validator")
            if name == "run":
                command.add_argument("--interval", type=float, default=60.0)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        result = asyncio.run(_execute(args))
    except (GatewayError, NodeError, ValueError, KeyError, OSError) as error:
        print(json.dumps({"error": str(error)}) if args.json else f"error: {error}")
        raise SystemExit(1)
    except KeyboardInterrupt:
        return
    if result is not None:
        print(json.dumps(result, indent=None if args.json else 2, sort_keys=True))


async def _execute(args):
    if args.miners_file is not None:
        read_miners(args.miners_file)  # fail before opening the wallet or discovering nodes

    class ConfiguredChain:
        def snapshot(self):
            if not args.netuid:
                raise ValueError("pass --netuid or --nodes-file")
            chain = BittensorChain(args.network, args.netuid, args.wallet, args.hotkey, args.wallet_path)
            return chain.snapshot()

    discovery = (RelayDiscovery(args.relay_url) if args.relay_url else
                 StaticDiscovery(args.nodes_file) if args.nodes_file else ChainDiscovery(ConfiguredChain()))
    scores = None
    if getattr(args, "scores_file", None):
        raw = json.loads(Path(args.scores_file).read_text())
        if not isinstance(raw, dict):
            raise ValueError("scores file must be a JSON object")
        scores = {str(hotkey): float(score) for hotkey, score in raw.items()}
    gateway = Gateway(_hotkey(args), discovery, args.state_dir, scores=scores,
                      score_threshold=getattr(args, "score_threshold", 0.0), miners_file=args.miners_file)
    if args.command == "create":
        keys = [Path(key[1:]).expanduser().read_text().strip() if key.startswith("@") else key for key in args.ssh_key]
        return await gateway.create(args.order, args.tier, keys, args.image)
    if args.command in ("show", "pause", "resume", "start", "destroy"):
        return await getattr(gateway, args.command)(args.order)
    if args.command == "renew":
        return await gateway.renew_lease(args.order, args.epoch)
    if args.command == "usage":
        return await gateway.usage(args.out)
    if args.command == "run":
        return await gateway.run(args.out, args.interval)
    return await getattr(gateway, args.command)()
