from atlas_compute.node import host, selftest


def _host(monkeypatch, threads, memory_gib):
    monkeypatch.setattr(host, "threads", lambda: threads)
    monkeypatch.setattr(host, "memory_mib", lambda: memory_gib * 1024)


def test_units_never_oversell_cpu_threads(monkeypatch):
    _host(monkeypatch, 8, 64)
    assert (host.memory_units(), host.cpu_units(), host.default_units()) == (14, 4, 4)
    _host(monkeypatch, 16, 64)
    assert host.default_units() == 8
    _host(monkeypatch, 32, 24)
    assert host.default_units() == 4  # memory decides here


def test_selftest_capacity(monkeypatch, tmp_path):
    def capacity(units):
        return next(check for check in selftest.run(tmp_path, {}, units) if check.name == "capacity").result

    monkeypatch.setattr(host, "facts", lambda: {"cpu_model": "", "threads": 16, "memory_mib": 65536, "virtualization": "none",
                                                "kvm": False, "nested": True, "kernel": ""})
    _host(monkeypatch, 16, 64)
    assert capacity(8) == "PASS"
    assert capacity(9) == "FAIL"  # more vCPUs than hardware threads
    assert capacity(3) == "FAIL"  # smaller than validators accept


def test_threads_follow_the_cpu_affinity(monkeypatch):
    monkeypatch.setattr(host.os, "sched_getaffinity", lambda pid: {0, 1, 2, 3, 4, 5, 6, 7})
    monkeypatch.setattr(host.os, "cpu_count", lambda: 32)
    assert host.threads() == 8 and host.cpu_units() == 4
