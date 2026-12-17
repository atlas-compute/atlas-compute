import json
import subprocess
import sys

from atlas_compute.guest import agent
from atlas_compute.validator.probe import _cpu_digests_ok, agent_program


def test_chain_is_deterministic_and_seed_dependent():
    assert agent.chain(b"a", 1000) == agent.chain(b"a", 1000)
    assert agent.chain(b"a", 1000) != agent.chain(b"b", 1000)
    assert agent.chain(b"a", 1000) != agent.chain(b"a", 1001)


def test_cpu_report_verifies_and_tampering_is_caught():
    report = agent.run({"tests": ["cpu"], "seed": "s1", "cpu_iterations": 20000, "cpu_workers": 2})["cpu"]
    assert _cpu_digests_ok("s1", 2, 20000, report)
    assert not _cpu_digests_ok("s2", 2, 20000, report)
    assert not _cpu_digests_ok("s1", 2, 20000, {**report, "digests": report["digests"][:1]})
    assert not _cpu_digests_ok("s1", 2, 10, report)


def test_memory_and_disk(tmp_path):
    report = agent.run({"tests": ["memory", "disk"], "seed": "s", "memory_mib": 64, "disk_mib": 8, "disk_dir": str(tmp_path), "disk_random_reads": 50})
    assert report["memory"]["verified"] and report["memory"]["filled_mib"] == 64
    assert report["disk"]["verified"] and report["disk"]["write_mib_per_second"] > 0
    assert not list(tmp_path.iterdir())


def test_unknown_test_and_broken_test_do_not_hide_others():
    report = agent.run({"tests": ["nope", "info", "egress"], "egress_targets": [{"host": "127.0.0.1"}]})
    assert report["nope"] == {"error": "unknown test"}
    assert report["info"]["vcpus"] >= 1
    assert "error" in report["egress"]


def test_egress_outcomes():
    report = agent.run({"tests": ["egress"], "egress_targets": [{"host": "127.0.0.1", "port": 1}], "egress_timeout": 1})
    assert report["egress"]["targets"][0]["outcome"] == "refused"


def test_program_runs_from_stdin():
    program = agent_program({"tests": ["cpu"], "seed": "x", "cpu_iterations": 1000, "cpu_workers": 2})
    done = subprocess.run([sys.executable, "-"], input=program, capture_output=True, timeout=60)
    report = json.loads(done.stdout)
    assert _cpu_digests_ok("x", 2, 1000, report["cpu"])
