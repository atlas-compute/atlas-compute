"""Measurement agent that runs inside an instance.

Standard library only, one file, so it can be piped into any Python 3
interpreter. It is installed at /opt/atlas/agent.py in every instance, and a
validator may also send its own copy and run that instead.

Input: one JSON object, on stdin or in the global PARAMS:
    {"tests": ["cpu", "memory", ...], "seed": "<hex>", ...per-test options}
Output: one JSON object on stdout with a key per test.

Nothing here is a cryptographic proof. A host that controls the instance can
alter what the agent sees; the validator therefore times the work itself and
recomputes what it can (see atlas_compute/validator/probe.py).
"""

import ctypes
import fcntl
import hashlib
import json
import mmap
import os
import socket
import struct
import sys
import time

AGENT_VERSION = "0.1.0"
LIGHT_TESTS = ("info", "steal", "kvm", "disk_light", "egress")
CHUNK = 1 << 20


# -- cpu ---------------------------------------------------------------------

def chain(seed: bytes, iterations: int) -> str:
    """sha256 applied `iterations` times. Sequential by construction: the
    only way to get the digest is to do the work."""
    digest = hashlib.sha256(seed).digest()
    for _ in range(iterations):
        digest = hashlib.sha256(digest).digest()
    return digest.hex()


def worker_seed(seed: str, index: int) -> bytes:
    return f"{seed}:{index}".encode()


def test_cpu(params: dict) -> dict:
    """One chain per worker process, all at once."""
    seed = str(params.get("seed", ""))
    iterations = min(int(params.get("cpu_iterations", 1_000_000)), 20_000_000)
    workers = min(int(params.get("cpu_workers", 0)) or (os.cpu_count() or 1), 64)
    before = _cpu_times()
    started = time.perf_counter()
    pipes = []
    for index in range(workers):
        read_end, write_end = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(read_end)
            try:
                os.write(write_end, chain(worker_seed(seed, index), iterations).encode())
            finally:
                os._exit(0)
        os.close(write_end)
        pipes.append((pid, read_end))
    digests = []
    for pid, read_end in pipes:
        digests.append(os.read(read_end, 128).decode())
        os.close(read_end)
        os.waitpid(pid, 0)
    seconds = time.perf_counter() - started
    return {"workers": workers, "iterations": iterations, "digests": digests, "seconds": round(seconds, 4),
            "steal_fraction": _steal_between(before, _cpu_times())}


def _cpu_times() -> list:
    with open("/proc/stat") as stat:
        return [int(value) for value in stat.readline().split()[1:]]


def _steal_between(before: list, after: list) -> float:
    """Share of CPU time the hypervisor gave to someone else."""
    deltas = [b - a for a, b in zip(before, after)]
    total = sum(deltas[:8])
    return round(deltas[7] / total, 5) if total > 0 and len(deltas) > 7 else 0.0


def test_steal(params: dict) -> dict:
    """Steal time while this instance keeps one core busy for a moment."""
    seconds = min(float(params.get("steal_seconds", 1.0)), 5.0)
    before = _cpu_times()
    deadline = time.perf_counter() + seconds
    spins = 0
    while time.perf_counter() < deadline:
        spins += 1
    return {"steal_fraction": _steal_between(before, _cpu_times()), "seconds": seconds}


# -- memory ------------------------------------------------------------------

def _meminfo() -> dict:
    values = {}
    with open("/proc/meminfo") as meminfo:
        for line in meminfo:
            key, _, rest = line.partition(":")
            values[key] = int(rest.split()[0]) // 1024  # MiB
    return values


def test_memory(params: dict) -> dict:
    """Writes to every page of almost all the memory the instance was sold,
    then reads a sample back. A host that oversold memory has to swap or
    reclaim to satisfy this, which shows as a slow or failed fill."""
    info = _meminfo()
    reserve = int(params.get("memory_reserve_mib", 384))
    target = int(params.get("memory_mib", 0)) or max(0, info.get("MemAvailable", 0) - reserve)
    target = max(0, min(target, info.get("MemAvailable", 0) - 64))
    seed = hashlib.sha256(str(params.get("seed", "")).encode()).digest()
    pattern = (seed * (CHUNK // len(seed) + 1))[:CHUNK - 8]
    faults_before = _major_faults()
    started = time.perf_counter()
    try:
        region = mmap.mmap(-1, max(target, 1) * CHUNK, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
    except (OSError, ValueError) as error:
        return {"total_mib": info.get("MemTotal", 0), "filled_mib": 0, "verified": False, "error": str(error)}
    for index in range(target):
        offset = index * CHUNK
        region[offset:offset + 8] = struct.pack("<Q", index)
        region[offset + 8:offset + CHUNK] = pattern
    fill_seconds = time.perf_counter() - started
    # Keeps the memory for a while before reading it back, so that several
    # instances asked at the same moment must all hold theirs together.
    hold = min(max(float(params.get("memory_hold_seconds", 0)), 0.0), 120.0)
    time.sleep(hold)
    verified = True
    step = max(1, target // 256)
    for index in range(0, target, step):
        offset = index * CHUNK
        if region[offset:offset + 8] != struct.pack("<Q", index) or region[offset + 8:offset + CHUNK] != pattern:
            verified = False
            break
    region.close()
    return {"total_mib": info.get("MemTotal", 0), "filled_mib": target, "verified": verified, "held_seconds": hold,
            "fill_seconds": round(fill_seconds, 4),
            "fill_mib_per_second": round(target / fill_seconds, 1) if fill_seconds > 0 else 0.0,
            "major_faults": _major_faults() - faults_before, "swap_total_mib": info.get("SwapTotal", 0)}


def _major_faults() -> int:
    with open("/proc/self/stat") as stat:
        return int(stat.read().rsplit(")", 1)[1].split()[9])


# -- disk --------------------------------------------------------------------

def test_disk(params: dict, light: bool = False) -> dict:
    """Sequential write and read of a scratch file, then random 4 KiB reads
    that bypass the page cache."""
    size_mib = 16 if light else min(int(params.get("disk_mib", 256)), 4096)
    reads = 200 if light else min(int(params.get("disk_random_reads", 2000)), 20000)
    path = os.path.join(params.get("disk_dir", "/var/tmp"), f".atlas-agent-{os.getpid()}")
    block = os.urandom(CHUNK)
    result = {"size_mib": size_mib}
    try:
        started = time.perf_counter()
        written = hashlib.sha256()
        with open(path, "wb") as scratch:
            for _ in range(size_mib):
                scratch.write(block)
                written.update(block)
            scratch.flush()
            os.fsync(scratch.fileno())
        result["write_mib_per_second"] = round(size_mib / (time.perf_counter() - started), 1)
        _drop_caches()
        started = time.perf_counter()
        read_back = hashlib.sha256()
        with open(path, "rb") as scratch:
            while True:
                data = scratch.read(CHUNK)
                if not data:
                    break
                read_back.update(data)
        result["read_mib_per_second"] = round(size_mib / (time.perf_counter() - started), 1)
        result["verified"] = read_back.digest() == written.digest()
        result["random_read_iops"] = _random_read_iops(path, size_mib, reads)
        stats = os.statvfs("/")
        result["root_gib"] = round(stats.f_blocks * stats.f_frsize / (1 << 30), 1)
    except OSError as error:
        result["error"] = str(error)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    return result


def _drop_caches() -> None:
    try:
        os.sync()
        with open("/proc/sys/vm/drop_caches", "w") as knob:
            knob.write("3")
    except OSError:
        pass


def _random_read_iops(path: str, size_mib: int, reads: int) -> float:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECT)
    except OSError:
        return 0.0
    try:
        buffer = mmap.mmap(-1, 4096)  # page-aligned, as O_DIRECT requires
        pages = size_mib * 256
        state = int.from_bytes(os.urandom(8), "little")
        started = time.perf_counter()
        for _ in range(reads):
            state = (state * 6364136223846793005 + 1442695040888963407) & (2**64 - 1)
            os.preadv(fd, [buffer], ((state >> 33) % pages) * 4096)
        return round(reads / (time.perf_counter() - started), 1)
    except OSError:
        return 0.0
    finally:
        os.close(fd)


# -- nested virtualization ---------------------------------------------------

KVM_GET_API_VERSION, KVM_CREATE_VM, KVM_GET_VCPU_MMAP_SIZE, KVM_CREATE_VCPU = 0xAE00, 0xAE01, 0xAE04, 0xAE41
KVM_SET_USER_MEMORY_REGION, KVM_RUN = 0x4020AE46, 0xAE80
KVM_SET_REGS, KVM_GET_SREGS, KVM_SET_SREGS = 0x4090AE82, 0x8138AE83, 0x4138AE84
KVM_EXIT_IO = 2
# Real-mode guest: mov dx, 0x3f8; loop: out dx, al; jmp loop
GUEST_CODE = bytes([0xBA, 0xF8, 0x03, 0xEE, 0xEB, 0xFD])


def test_kvm(params: dict) -> dict:
    """Starts a tiny virtual machine inside this instance and counts how long
    one exit to user space takes. It proves that KVM is usable here, and the
    exit time grows sharply with every extra layer of virtualization below."""
    exits = min(int(params.get("kvm_exits", 20000)), 200000)
    opened = []
    try:
        kvm = os.open("/dev/kvm", os.O_RDWR | os.O_CLOEXEC)
        opened.append(kvm)
        api = fcntl.ioctl(kvm, KVM_GET_API_VERSION, 0)
        vm = fcntl.ioctl(kvm, KVM_CREATE_VM, 0)
        opened.append(vm)
        memory = mmap.mmap(-1, 0x1000, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
        memory[:len(GUEST_CODE)] = GUEST_CODE
        address = ctypes.addressof(ctypes.c_char.from_buffer(memory))
        fcntl.ioctl(vm, KVM_SET_USER_MEMORY_REGION, struct.pack("IIQQQ", 0, 0, 0x1000, 0x1000, address))
        vcpu = fcntl.ioctl(vm, KVM_CREATE_VCPU, 0)
        opened.append(vcpu)
        run = mmap.mmap(vcpu, fcntl.ioctl(kvm, KVM_GET_VCPU_MMAP_SIZE, 0), mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
        sregs = bytearray(0x138)
        fcntl.ioctl(vcpu, KVM_GET_SREGS, sregs)
        struct.pack_into("Q", sregs, 0, 0)  # cs.base
        struct.pack_into("H", sregs, 12, 0)  # cs.selector
        fcntl.ioctl(vcpu, KVM_SET_SREGS, bytes(sregs))
        fcntl.ioctl(vcpu, KVM_SET_REGS, struct.pack("18Q", *([0] * 16), 0x1000, 0x2))  # rip, rflags
        for _ in range(200):  # warm up
            fcntl.ioctl(vcpu, KVM_RUN, 0)
        best = None
        for _ in range(5):
            started = time.perf_counter_ns()
            for _ in range(exits // 5):
                fcntl.ioctl(vcpu, KVM_RUN, 0)
            elapsed = (time.perf_counter_ns() - started) / (exits // 5)
            best = elapsed if best is None else min(best, elapsed)
        reason = struct.unpack_from("I", run, 8)[0]
        if reason != KVM_EXIT_IO:
            return {"available": False, "error": f"unexpected exit reason {reason}"}
        return {"available": True, "api_version": api, "exit_ns": round(best, 1), "exits": exits}
    except OSError as error:
        return {"available": False, "error": f"{type(error).__name__}: {error}"}
    finally:
        for fd in reversed(opened):
            try:
                os.close(fd)
            except OSError:
                pass


# -- network -----------------------------------------------------------------

def test_egress(params: dict) -> dict:
    """Tries a TCP connection to each target. "connected" and "refused" both
    mean packets got through; "timeout" and "unreachable" mean they did not."""
    outcomes = []
    for target in list(params.get("egress_targets", []))[:16]:
        host, port = str(target["host"]), int(target["port"])
        connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        connection.settimeout(min(float(params.get("egress_timeout", 3.0)), 10.0))
        try:
            connection.connect((host, port))
            outcome = "connected"
        except ConnectionRefusedError:
            outcome = "refused"
        except (socket.timeout, TimeoutError):
            outcome = "timeout"
        except OSError:
            outcome = "unreachable"
        finally:
            connection.close()
        outcomes.append({"host": host, "port": port, "outcome": outcome})
    return {"targets": outcomes}


# -- info --------------------------------------------------------------------

def test_info(params: dict) -> dict:
    model, flags = "", ""
    try:
        with open("/proc/cpuinfo") as cpuinfo:
            for line in cpuinfo:
                if line.startswith("model name") and not model:
                    model = line.split(":", 1)[1].strip()
                elif line.startswith("flags") and not flags:
                    flags = line.split(":", 1)[1]
    except OSError:
        pass
    lease = {}
    try:
        with open("/etc/atlas/lease.json") as lease_file:
            lease = json.load(lease_file)
    except (OSError, ValueError):
        pass
    return {"cpu_model": model, "vcpus": os.cpu_count() or 0, "memory_mib": _meminfo().get("MemTotal", 0),
            "kernel": os.uname().release, "virtualization_flags": sorted(set(flags.split()) & {"vmx", "svm", "hypervisor"}),
            "lease": lease}


TESTS = {
    "info": test_info,
    "cpu": test_cpu,
    "steal": test_steal,
    "memory": test_memory,
    "disk": test_disk,
    "disk_light": lambda params: test_disk(params, light=True),
    "kvm": test_kvm,
    "egress": test_egress,
}


def run(params: dict) -> dict:
    report = {"agent_version": AGENT_VERSION}
    for name in params.get("tests", ["info"]):
        if name not in TESTS:
            report[name] = {"error": "unknown test"}
            continue
        try:
            report[name] = TESTS[name](params)
        except Exception as error:  # noqa: BLE001 - one broken test must not hide the others
            report[name] = {"error": f"{type(error).__name__}: {error}"}
    return report


if __name__ == "__main__":
    arguments = globals().get("PARAMS")
    if arguments is None:
        arguments = json.loads(sys.stdin.read() or "{}")
    print(json.dumps(run(arguments), separators=(",", ":")))
