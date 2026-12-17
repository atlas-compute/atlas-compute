import json
import logging
from pathlib import Path

import pytest

from atlas_compute.admission import ApprovedMiners, read_miners
from atlas_compute.cli import validator_main
from atlas_compute.gateway import Gateway, StaticDiscovery
from atlas_compute.gateway_cli import gateway_main
from atlas_compute.validator.validator import Settings, Validator

from conftest import GATEWAY, MINER, STRANGER, VALIDATOR
from test_validator import FakeChain


@pytest.mark.parametrize("wrapped", [False, True])
def test_approval_file_forms(tmp_path, wrapped):
    path = tmp_path / "miners.json"
    keys = [MINER.ss58_address, STRANGER.ss58_address]
    path.write_text(json.dumps({"miners": keys} if wrapped else keys))
    assert read_miners(path) == frozenset(keys)
    path.write_text(json.dumps({"miners": []} if wrapped else []))
    assert read_miners(path) == frozenset()


@pytest.mark.parametrize("contents,reason", [
    ("{", "Expecting"), ("null", "expected a JSON list"), ('{"miners": "all"}', "expected a JSON list"),
    ('{"other": []}', "expected a JSON list"), ('[null]', "entry 1"), ('[42]', "entry 1"),
    ('[{}]', "entry 1"), ('[""]', "entry 1"), ('["not-an-address"]', "entry 1"),
    (json.dumps([MINER.ss58_address, MINER.ss58_address]), "duplicate hotkey at entry 2"),
    (json.dumps([MINER.ss58_address, STRANGER.ss58_address[:-1] + "0"]), "entry 2"),
    (json.dumps([MINER.ss58_address[:-1] + ("1" if MINER.ss58_address[-1] != "1" else "2")]), "entry 1"),
    (json.dumps([" " + MINER.ss58_address]), "entry 1"),
])
def test_invalid_approval_file_rejected_as_a_whole(tmp_path, contents, reason):
    path = tmp_path / "miners.json"
    path.write_text(contents)
    with pytest.raises(ValueError, match=reason) as error:
        ApprovedMiners(path)
    assert str(path) in str(error.value)


@pytest.mark.parametrize("failure", ["missing", "invalid", "unreadable", "encoding"])
def test_reload_keeps_last_good_list_and_logs_each_failure(tmp_path, monkeypatch, caplog, failure):
    path = tmp_path / "miners.json"
    path.write_text(json.dumps([MINER.ss58_address]))
    miners = ApprovedMiners(path)
    if failure == "missing":
        path.unlink()
    elif failure == "invalid":
        path.write_text(json.dumps([STRANGER.ss58_address, "bad"]))
    elif failure == "encoding":
        path.write_bytes(b"\xff")
    else:
        def unreadable(self, *args, **kwargs):
            raise PermissionError("permission denied")

        monkeypatch.setattr(Path, "read_text", unreadable)
    for _ in range(2):
        miners.reload()
        assert miners.allows(MINER.ss58_address) and not miners.allows(STRANGER.ss58_address)
    assert len([r for r in caplog.records if r.levelno == logging.ERROR and "last good" in r.message]) == 2
    with pytest.raises(ValueError, match="cannot load approved miners file"):
        ApprovedMiners(path)
    monkeypatch.undo()
    path.write_text(json.dumps([STRANGER.ss58_address]))
    miners.reload()
    assert miners.allows(STRANGER.ss58_address) and not miners.allows(MINER.ss58_address)
    path.write_text("[]")
    miners.reload()
    assert not miners.allows(STRANGER.ss58_address)


@pytest.mark.parametrize("program", ["validator", "gateway"])
def test_program_rejects_bad_file_at_start(tmp_path, program):
    path = tmp_path / "missing.json"
    with pytest.raises(ValueError, match="cannot load approved miners file"):
        if program == "validator":
            Validator(FakeChain([]), VALIDATOR, Settings(state_dir=tmp_path, miners_file=path))
        else:
            Gateway(GATEWAY, StaticDiscovery(tmp_path / "nodes.json"), tmp_path, miners_file=path)


@pytest.mark.parametrize("command", ["run", "scores", "probe", "fill"])
def test_validator_cli_rejects_bad_file_before_wallet_or_network(tmp_path, command):
    args = [command, "--miners-file", str(tmp_path / "missing.json")]
    if command != "scores":
        args += ["--wallet", "absent"]
    if command in ("probe", "fill"):
        args += ["--url", "http://127.0.0.1:1", "--miner", MINER.ss58_address]
    with pytest.raises(SystemExit, match="cannot load approved miners file"):
        validator_main(args)


@pytest.mark.parametrize("command", ["nodes", "create", "run", "show", "list", "pause", "resume", "start",
                                     "destroy", "renew", "reconcile", "usage"])
def test_gateway_cli_accepts_miners_file_and_fails_before_wallet(tmp_path, capsys, command):
    args = [command, "--wallet", "absent", "--miners-file", str(tmp_path / "missing.json"), "--json"]
    if command == "create":
        args += ["--order", "new", "--tier", "S", "--ssh-key", "unused"]
    elif command in ("show", "pause", "resume", "start", "destroy", "renew"):
        args += ["existing"]
    elif command in ("run", "usage"):
        args += ["--out", str(tmp_path / "usage.json")]
    with pytest.raises(SystemExit) as error:
        gateway_main(args)
    assert error.value.code == 1
    assert "cannot load approved miners file" in json.loads(capsys.readouterr().out)["error"]


@pytest.mark.parametrize("command", ["probe", "fill"])
def test_manual_measurement_requires_approval(tmp_path, command):
    path = tmp_path / "miners.json"
    path.write_text("[]")
    with pytest.raises(SystemExit, match="not approved"):
        validator_main([command, "--wallet", "absent", "--miners-file", str(path),
                        "--url", "http://127.0.0.1:1", "--miner", MINER.ss58_address])


def test_default_admission_warns_once_per_program(tmp_path, caplog):
    validator = Validator(FakeChain([]), VALIDATOR, Settings(state_dir=tmp_path))
    gateway = Gateway(GATEWAY, StaticDiscovery(tmp_path / "nodes.json"), tmp_path)
    for program in (validator, gateway):
        for _ in range(2):
            program.miners.reload()
            assert program.miners.allows(MINER.ss58_address) and program.miners.allows(STRANGER.ss58_address)
    warnings = [r for r in caplog.records if "admission is open to every registered hotkey" in r.message]
    assert len(warnings) == 2 and all(r.levelno == logging.WARNING for r in warnings)
