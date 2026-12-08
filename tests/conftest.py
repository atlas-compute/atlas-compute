import asyncio
import json
import os
import subprocess
import tempfile
from pathlib import Path

import aiohttp
import pytest
from aiohttp.test_utils import TestServer
from bittensor_core import Keypair

from atlas_compute.node.runtime import RuntimeFailure, Spec, StateOnlyRuntime
from atlas_compute.node.server import Node, NodeConfig
from atlas_compute.validator.client import NodeClient

MINER = Keypair.create_from_uri("//Miner")
VALIDATOR = Keypair.create_from_uri("//Validator")
OTHER_VALIDATOR = Keypair.create_from_uri("//OtherValidator")
GATEWAY = Keypair.create_from_uri("//Gateway")
OTHER_GATEWAY = Keypair.create_from_uri("//OtherGateway")
STRANGER = Keypair.create_from_uri("//Stranger")


class LocalRuntime(StateOnlyRuntime):
    """Runs instance commands on the test machine itself, so the real agent
    and the real probe can be exercised without virtual machines."""

    def __init__(self):
        super().__init__()
        self.fabricate = False
        self.lease_writable = True
        self.stuck = False  # destroy cannot end the process
        self.exec_delay = 0.0
        self.launches: list[tuple[str, bool]] = []

    async def destroy(self, spec: Spec) -> dict:
        if self.stuck:
            return {"process_gone": False, "disk_removed": False, "link_removed": True}
        return await super().destroy(spec)

    async def launch(self, spec: Spec, fresh: bool = True) -> None:
        await super().launch(spec, fresh)
        self.launches.append((spec.instance_id, fresh))
        try:
            os.makedirs("/etc/atlas", exist_ok=True)
            Path("/etc/atlas/lease.json").write_text(json.dumps({"instance_id": spec.instance_id, "lease_epoch": spec.lease_epoch}))
        except OSError:
            self.lease_writable = False

    async def exec(self, spec: Spec, command: str, stdin: bytes = b"", timeout: float = 60.0):
        if spec.instance_id not in self.running:
            raise RuntimeFailure("not running")
        if self.exec_delay:
            await asyncio.sleep(self.exec_delay)
        with tempfile.TemporaryDirectory() as directory:
            done = await asyncio.get_running_loop().run_in_executor(
                None, lambda: subprocess.run(["sh", "-c", command], input=stdin, capture_output=True, timeout=timeout, cwd=directory))
        out = done.stdout
        if self.fabricate and b'"digests"' in out:
            report = json.loads(out)
            report["cpu"]["digests"] = ["00" * 32 for _ in report["cpu"]["digests"]]
            out = json.dumps(report).encode()
        return done.returncode, out, done.stderr


@pytest.fixture
async def node(tmp_path):
    runtime = LocalRuntime()
    config = NodeConfig(hotkey=MINER, validators={VALIDATOR.ss58_address, OTHER_VALIDATOR.ss58_address},
                        gateways={GATEWAY.ss58_address, OTHER_GATEWAY.ss58_address}, units=4, runtime=runtime, state_dir=tmp_path / "node", replay_guard=0.0)
    instance = Node(config)
    server = TestServer(instance.app())
    await server.start_server()
    instance.url = str(server.make_url("")).rstrip("/")
    yield instance
    await server.close()


@pytest.fixture
async def session():
    async with aiohttp.ClientSession() as http:
        yield http


def client_for(session, node, keypair) -> NodeClient:
    return NodeClient(session, keypair, node.url, MINER.ss58_address)


async def wait_state(client, instance_id, state, tries=100):
    for _ in range(tries):
        reply = await client.call("GET", f"/v1/instances/{instance_id}")
        if reply.data.get("state") == state:
            return reply
        await asyncio.sleep(0.05)
    raise AssertionError(f"{instance_id} never became {state}: {reply.data}")
