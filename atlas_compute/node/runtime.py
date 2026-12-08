"""How instances are actually run. The node talks to a Runtime; QemuRuntime
is the real one, StateOnlyRuntime tracks instances without starting anything
(development and tests)."""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import shutil
import signal
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from ..protocol import AllowRule, parse_allow
from ..tiers import TIERS
from . import firewall

log = logging.getLogger(__name__)

MAX_OUTPUT = 1 << 20  # bytes of stdout or stderr kept from one exec
READY_TIMEOUT = 300.0
RESTART_GRACE = 90.0  # seconds an existing instance gets to answer after a restart
OPEN_NAMESERVERS = ["1.1.1.1", "9.9.9.9"]
CGROUP = Path("/sys/fs/cgroup/atlas")
MEMORY_OVERHEAD_MIB = 768  # allowed to the machine process on top of guest memory
GUEST_AGENT = Path(__file__).resolve().parent.parent / "guest" / "agent.py"


class RuntimeFailure(Exception):
    """An instance could not be started, reached or changed."""


@dataclass
class Spec:
    instance_id: str
    slot: int
    tier: str
    image: str
    profile: str = "closed"
    allow: list[str] = field(default_factory=list)
    ssh_keys: list[str] = field(default_factory=list)
    ssh_port: int = 0
    lease_epoch: int = 0
    mark: int = 1  # connection mark of this instance's lifetime

    def policy(self) -> firewall.Policy:
        rules: list[AllowRule] = [parse_allow(text) for text in self.allow]
        return firewall.Policy(self.slot, self.profile, rules, self.ssh_port, self.mark)


class Runtime(Protocol):
    def images(self) -> list[str]: ...
    async def sync_firewall(self, specs: list[Spec]) -> None: ...
    async def prepare(self) -> None: ...
    def storage_headroom_gib(self, specs: list[Spec]) -> float: ...
    async def launch(self, spec: Spec, fresh: bool = True) -> None: ...
    async def exec(self, spec: Spec, command: str, stdin: bytes = b"", timeout: float = 60.0) -> tuple[int, bytes, bytes]: ...
    async def pause(self, spec: Spec) -> None: ...
    async def resume(self, spec: Spec) -> None: ...
    async def stop(self, spec: Spec) -> bool: ...
    async def destroy(self, spec: Spec) -> dict: ...
    def alive(self, spec: Spec) -> bool: ...


class StateOnlyRuntime:
    """Pretends. Instances "run" as soon as they are launched."""

    def __init__(self, images: list[str] | None = None):
        self._images = images or ["ubuntu-2404"]
        self.running: set[str] = set()

    def images(self) -> list[str]:
        return list(self._images)

    async def sync_firewall(self, specs: list[Spec]) -> None:
        firewall.render([spec.policy() for spec in specs])

    async def prepare(self) -> None:
        pass

    def storage_headroom_gib(self, specs: list[Spec]) -> float:
        return float("inf")

    async def launch(self, spec: Spec, fresh: bool = True) -> None:
        self.running.add(spec.instance_id)

    async def exec(self, spec: Spec, command: str, stdin: bytes = b"", timeout: float = 60.0) -> tuple[int, bytes, bytes]:
        raise RuntimeFailure("this runtime cannot run commands")

    async def pause(self, spec: Spec) -> None:
        pass

    async def resume(self, spec: Spec) -> None:
        pass

    async def stop(self, spec: Spec) -> bool:
        self.running.discard(spec.instance_id)
        return True

    async def destroy(self, spec: Spec) -> dict:
        self.running.discard(spec.instance_id)
        return {"process_gone": True, "disk_removed": True, "link_removed": True}

    def alive(self, spec: Spec) -> bool:
        return spec.instance_id in self.running


async def _run(*argv: str, stdin: bytes = b"", timeout: float = 60.0, limit: int = MAX_OUTPUT) -> tuple[int, bytes, bytes]:
    """Runs a host command without a shell. Output beyond `limit` is dropped."""
    process = await asyncio.create_subprocess_exec(
        *argv, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)

    async def feed() -> None:
        try:
            if stdin:
                process.stdin.write(stdin)
                await process.stdin.drain()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            process.stdin.close()

    async def drain(stream: asyncio.StreamReader) -> bytes:
        kept = bytearray()
        while True:
            chunk = await stream.read(65536)
            if not chunk:
                return bytes(kept)
            if len(kept) < limit:
                kept += chunk[:limit - len(kept)]

    async def complete() -> tuple[int, bytes, bytes]:
        _, out, err = await asyncio.gather(feed(), drain(process.stdout), drain(process.stderr))
        return await process.wait(), out, err

    try:
        # One deadline for the whole life of the command, including a process
        # that closes its output and keeps running.
        return await asyncio.wait_for(complete(), timeout)
    except asyncio.TimeoutError as error:
        raise RuntimeFailure(f"{argv[0]} timed out after {timeout:g}s") from error
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()


async def _check(*argv: str, timeout: float = 60.0) -> bytes:
    code, out, err = await _run(*argv, timeout=timeout)
    if code != 0:
        raise RuntimeFailure(f"{' '.join(argv[:3])} failed: {err.decode(errors='replace').strip()[:300]}")
    return out


class QemuRuntime:
    """One QEMU/KVM process per instance.

    disk     a qcow2 overlay on the read-only base image, deleted with the instance
    network  a tap device with its own /30, filtered by the node's nftables table
    setup    cloud-init (NoCloud seed disk): addresses, SSH keys, the measurement agent
    control  SSH from the host over the instance's link, with a key only the node holds
    """

    def __init__(self, state_dir: Path, images: dict[str, Path], uid_base: int = 0):
        self.state_dir = Path(state_dir)
        self.image_paths = images
        # Each instance runs under its own numeric user (uid_base + slot), so a
        # compromised machine process is neither root nor able to read another
        # instance's files. 0 keeps the node's own user (development only).
        self.uid_base = uid_base
        self.firewall_lock = asyncio.Lock()
        self.key_lock = asyncio.Lock()
        self.control_key = self.state_dir / "control_ed25519"
        self.reapers: set[asyncio.Future] = set()

    def images(self) -> list[str]:
        return sorted(name for name, path in self.image_paths.items() if Path(path).exists())

    def _dir(self, spec: Spec) -> Path:
        return self.state_dir / "instances" / spec.instance_id

    async def _control_public_key(self) -> str:
        async with self.key_lock:
            public = self.control_key.with_suffix(".pub")
            if not (self.control_key.exists() and public.exists()):
                self.state_dir.mkdir(parents=True, exist_ok=True)
                self.control_key.unlink(missing_ok=True)
                public.unlink(missing_ok=True)
                await _check("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "atlas-node-control", "-f", str(self.control_key))
            return public.read_text().strip()

    async def prepare(self) -> None:
        """Before the first request: the control key exists exactly once."""
        await self._control_public_key()

    def storage_headroom_gib(self, specs: list[Spec]) -> float:
        """Free space on the state directory once every instance in `specs`
        has grown its disk to full size. Disks are sparse, so this is what
        can still be promised, not what is free right now."""
        self.state_dir.mkdir(parents=True, exist_ok=True)
        stat = os.statvfs(self.state_dir)
        free = stat.f_bavail * stat.f_frsize
        for spec in specs:
            try:
                used = os.stat(self._dir(spec) / "disk.qcow2").st_blocks * 512
            except OSError:
                used = 0
            free -= max(0, TIERS[spec.tier].disk_gib * (1 << 30) - used)
        return free / (1 << 30)

    def _confine(self, spec: Spec, pid: int) -> None:
        """A memory ceiling for the machine process, so that it cannot grow
        far beyond the memory its instance was sold."""
        group = CGROUP / spec.instance_id
        try:
            CGROUP.mkdir(exist_ok=True)
            (CGROUP / "cgroup.subtree_control").write_text("+memory")
            group.mkdir(exist_ok=True)
            (group / "memory.max").write_text(str((TIERS[spec.tier].memory_mib + MEMORY_OVERHEAD_MIB) << 20))
            (group / "memory.swap.max").write_text("0")
            (group / "cgroup.procs").write_text(str(pid))
        except OSError as error:
            log.warning("no memory ceiling for %s: %s", spec.instance_id, error)

    def _release(self, spec: Spec) -> None:
        try:
            (CGROUP / spec.instance_id).rmdir()
        except OSError:
            pass

    async def sync_firewall(self, specs: list[Spec]) -> None:
        script = firewall.render([spec.policy() for spec in specs])
        async with self.firewall_lock:
            code, _, err = await _run("nft", "-f", "-", stdin=script.encode(), timeout=30)
        if code != 0:
            raise RuntimeFailure(f"nft refused the ruleset: {err.decode(errors='replace').strip()[:300]}")

    # -- launch ----------------------------------------------------------------

    def _seed_files(self, spec: Spec, control_key: str) -> dict[str, str]:
        host_ip, guest_ip = firewall.slot_addresses(spec.slot)
        tier = TIERS[spec.tier]
        lease = {"instance_id": spec.instance_id, "lease_epoch": spec.lease_epoch}
        user_data = {
            "hostname": f"atlas-{spec.instance_id}",
            "ssh_pwauth": False,
            "disable_root": False,
            "users": [{"name": "root", "lock_passwd": True, "ssh_authorized_keys": [control_key, *spec.ssh_keys]}],
            "write_files": [
                {"path": "/opt/atlas/agent.py", "permissions": "0755", "encoding": "b64",
                 "content": base64.b64encode(GUEST_AGENT.read_bytes()).decode()},
                {"path": "/etc/atlas/lease.json", "permissions": "0644", "content": json.dumps(lease)},
                {"path": "/etc/atlas/instance.json", "permissions": "0644",
                 "content": json.dumps({"instance_id": spec.instance_id, "tier": tier.name, "profile": spec.profile})},
            ],
        }
        network = {"version": 2, "ethernets": {"nic0": {
            "match": {"macaddress": firewall.mac_address(spec.slot)},
            "optional": True,  # boot does not wait for this link; without it a second boot stalls for two minutes
            "addresses": [f"{guest_ip}/30"],
            "routes": [{"to": "default", "via": host_ip}],
            "nameservers": {"addresses": OPEN_NAMESERVERS if spec.profile == "open" else []},
        }}}
        meta = {"instance-id": spec.instance_id, "local-hostname": f"atlas-{spec.instance_id}"}
        # JSON is valid YAML, which is what cloud-init reads.
        return {"user-data": "#cloud-config\n" + json.dumps(user_data), "network-config": json.dumps(network), "meta-data": json.dumps(meta)}

    async def launch(self, spec: Spec, fresh: bool = True) -> None:
        """Starts an instance. `fresh=False` boots an existing disk again
        (after the process stopped or the host restarted) without touching it."""
        tier = TIERS[spec.tier]
        directory = self._dir(spec)
        if len(str(directory / "qmp.sock")) > 100:
            raise RuntimeFailure("the state directory path is too long for a control socket; use a shorter --state-dir")
        if fresh:
            base = self.image_paths.get(spec.image)
            if base is None or not Path(base).exists():
                raise RuntimeFailure(f"image {spec.image!r} is not installed")
            directory.mkdir(parents=True, exist_ok=False)
            os.chmod(directory, 0o700)
            for name, content in self._seed_files(spec, await self._control_public_key()).items():
                (directory / name).write_text(content)
            await _check("cloud-localds", "-N", str(directory / "network-config"), str(directory / "seed.img"),
                         str(directory / "user-data"), str(directory / "meta-data"))
            await _check("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", str(Path(base).resolve()),
                         str(directory / "disk.qcow2"), f"{tier.disk_gib}G")
        elif not (directory / "disk.qcow2").exists():
            raise RuntimeFailure("the instance has no disk to start from")
        tap = firewall.tap_name(spec.slot)
        host_ip, _ = firewall.slot_addresses(spec.slot)
        await _run("ip", "link", "del", tap)  # a stale link from an unclean stop
        await _check("ip", "tuntap", "add", "dev", tap, "mode", "tap")
        await _check("ip", "addr", "add", f"{host_ip}/30", "dev", tap)
        await _check("ip", "link", "set", tap, "up")
        uid = self.uid_base + spec.slot if self.uid_base else 0
        if uid:
            os.chown(directory, uid, uid)
            for child in directory.iterdir():
                os.chown(child, uid, uid)
        for stale in ("pid", "qmp.sock"):
            (directory / stale).unlink(missing_ok=True)
        argv = [
            "qemu-system-x86_64", "-name", f"atlas-{spec.instance_id}",
            "-machine", "q35,accel=kvm", "-cpu", "host", "-smp", str(tier.vcpus), "-m", str(tier.memory_mib),
            "-nodefaults", "-display", "none", "-no-user-config",
            # cache=none: the host page cache neither hides slow storage nor grows with guest writes.
            "-drive", f"file={directory / 'disk.qcow2'},if=virtio,format=qcow2,discard=unmap,cache=none",
            "-drive", f"file={directory / 'seed.img'},if=virtio,format=raw,readonly=on",
            "-netdev", f"tap,id=net0,ifname={tap},script=no,downscript=no",
            "-device", f"virtio-net-pci,netdev=net0,mac={firewall.mac_address(spec.slot)}",
            "-device", "virtio-rng-pci",
            "-serial", "null",
            "-qmp", f"unix:{directory / 'qmp.sock'},server=on,wait=off",
            "-sandbox", "on,obsolete=deny,spawn=deny,resourcecontrol=deny,elevateprivileges=" + ("allow" if uid else "deny"),
            "-pidfile", str(directory / "pid"),
        ]
        if uid:
            argv += ["-runas", f"{uid}:{uid}"]
        # Not daemonized: the sandbox forbids QEMU to fork. It runs in its own
        # session instead, so it outlives a restart of the node.
        with open(directory / "qemu.log", "ab") as output:
            process = await asyncio.create_subprocess_exec(*argv, stdin=asyncio.subprocess.DEVNULL, stdout=output, stderr=output,
                                                           start_new_session=True)
        self._confine(spec, process.pid)
        reaper = asyncio.ensure_future(process.wait())
        self.reapers.add(reaper)
        reaper.add_done_callback(self.reapers.discard)
        ready = "test -f /opt/atlas/agent.py && cloud-init status --wait >/dev/null 2>&1; test -f /opt/atlas/agent.py" if fresh else "true"
        deadline = time.monotonic() + READY_TIMEOUT
        while time.monotonic() < deadline:
            if process.returncode is not None:
                tail = (directory / "qemu.log").read_text(errors="replace").strip()[-300:]
                raise RuntimeFailure(f"the virtual machine exited while starting (code {process.returncode}): {tail}")
            try:
                code, _, _ = await self.exec(spec, ready, timeout=20)
                if code == 0:
                    return
            except RuntimeFailure:
                pass
            if not fresh and time.monotonic() > deadline - READY_TIMEOUT + RESTART_GRACE:
                return  # a tenant may have changed how its instance is reached; a live process is all we can ask
            await asyncio.sleep(1.0)
        raise RuntimeFailure(f"the instance did not answer within {READY_TIMEOUT:g}s")

    # -- control ---------------------------------------------------------------

    async def exec(self, spec: Spec, command: str, stdin: bytes = b"", timeout: float = 60.0) -> tuple[int, bytes, bytes]:
        _, guest_ip = firewall.slot_addresses(spec.slot)
        return await _run(
            "ssh", "-i", str(self.control_key), "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
            "-o", "ConnectTimeout=5", f"root@{guest_ip}", "--", command,
            stdin=stdin, timeout=timeout)

    async def _qmp(self, spec: Spec, command: str) -> None:
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_unix_connection(str(self._dir(spec) / "qmp.sock")), 5)
        except (OSError, asyncio.TimeoutError) as error:
            raise RuntimeFailure("the virtual machine monitor is not reachable") from error
        try:
            await asyncio.wait_for(reader.readline(), 5)  # greeting
            for name in ("qmp_capabilities", command):
                writer.write(json.dumps({"execute": name}).encode() + b"\n")
                await writer.drain()
                while True:
                    answer = json.loads(await asyncio.wait_for(reader.readline(), 5) or b"{}")
                    if "error" in answer:
                        raise RuntimeFailure(f"monitor refused {name}: {answer['error'].get('desc', '')}")
                    if "return" in answer or not answer:
                        break
        except (asyncio.TimeoutError, ValueError, OSError) as error:
            raise RuntimeFailure(f"monitor did not complete {command}") from error
        finally:
            writer.close()

    async def pause(self, spec: Spec) -> None:
        await self._qmp(spec, "stop")

    async def resume(self, spec: Spec) -> None:
        await self._qmp(spec, "cont")

    @staticmethod
    def _is_instance_process(pid: int, instance_id: str) -> bool:
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as cmdline:
                return f"atlas-{instance_id}".encode() in cmdline.read().split(b"\0")
        except OSError:
            return False

    def _pid(self, spec: Spec) -> int:
        try:
            pid = int((self._dir(spec) / "pid").read_text().strip())
        except (OSError, ValueError):
            return 0
        return pid if self._is_instance_process(pid, spec.instance_id) else 0

    def alive(self, spec: Spec) -> bool:
        return self._pid(spec) != 0

    async def stop(self, spec: Spec) -> bool:
        """Ends the process and removes the link; the disk stays. True when
        nothing of the instance is running any more."""
        pid = self._pid(spec)
        if pid:
            try:
                await self._qmp(spec, "quit")
            except RuntimeFailure:
                pass
            for attempt in range(50):
                if not self._is_instance_process(pid, spec.instance_id):
                    break
                if attempt == 30:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                await asyncio.sleep(0.1)
        await _run("ip", "link", "del", firewall.tap_name(spec.slot))
        gone = not (pid and self._is_instance_process(pid, spec.instance_id))
        if gone:
            self._release(spec)
        return gone

    async def destroy(self, spec: Spec) -> dict:
        """Stops the process, removes the link and deletes the disk. Each fact
        in the returned record is checked after the fact, not assumed."""
        process_gone = await self.stop(spec)
        directory = self._dir(spec)
        if process_gone:  # never pull the disk from under a process that is still running
            await asyncio.get_running_loop().run_in_executor(None, lambda: shutil.rmtree(directory, ignore_errors=True))
        return {
            "process_gone": process_gone,
            "disk_removed": not directory.exists(),
            "link_removed": not os.path.exists(f"/sys/class/net/{firewall.tap_name(spec.slot)}"),
        }
