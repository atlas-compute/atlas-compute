"""atlas-relay command line. TLS terminates at the public reverse proxy."""
import argparse
import asyncio
import logging

from aiohttp import web

from .server import Relay


def relay_main(argv=None):
    parser = argparse.ArgumentParser(prog="atlas-relay")
    parser.add_argument("--audience", required=True, help="public relay origin, matched exactly by nodes")
    parser.add_argument("--node-host", default="127.0.0.1")
    parser.add_argument("--node-port", type=int, default=8092)
    parser.add_argument("--caller-host", default="127.0.0.1")
    parser.add_argument("--caller-port", type=int, default=8093)
    parser.add_argument("--miners-file")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    relay = Relay(args.audience, args.miners_file)

    async def serve():
        runners = []
        try:
            for app, host, port in ((relay.node_app(), args.node_host, args.node_port),
                                    (relay.caller_app(), args.caller_host, args.caller_port)):
                runner = web.AppRunner(app, access_log=None, auto_decompress=False)
                runners.append(runner)
                await runner.setup()
                await web.TCPSite(runner, host, port).start()
            await asyncio.Event().wait()
        finally:
            for runner in runners:
                await runner.cleanup()

    try:
        asyncio.run(serve())
    except KeyboardInterrupt:
        pass
