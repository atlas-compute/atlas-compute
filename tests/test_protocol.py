import pytest

from atlas_compute.node import firewall
from atlas_compute.protocol import AllowRule, parse_allow, sign_response, verify_response

from conftest import MINER, STRANGER


def test_response_signature_binds_nonce_and_body():
    signature = sign_response(MINER, "123", b"{}")
    assert verify_response(MINER.ss58_address, "123", b"{}", signature)
    assert not verify_response(MINER.ss58_address, "124", b"{}", signature)
    assert not verify_response(MINER.ss58_address, "123", b"{ }", signature)
    assert not verify_response(STRANGER.ss58_address, "123", b"{}", signature)
    assert not verify_response(MINER.ss58_address, "123", b"{}", None)


@pytest.mark.parametrize("text,expected", [
    ("203.0.113.7", AllowRule("203.0.113.7/32")),
    ("203.0.113.7:443", AllowRule("203.0.113.7/32", 443)),
    ("203.0.113.0/24", AllowRule("203.0.113.0/24")),
    ("203.0.113.9/24:8443", AllowRule("203.0.113.0/24", 8443)),
])
def test_allow_rules_parse(text, expected):
    assert parse_allow(text) == expected


@pytest.mark.parametrize("text", ["example.com", "203.0.113.7:0", "203.0.113.7:99999", "0.0.0.0/0", "1.2.3.4; drop", "2001:db8::1", "", "1.2.3.4:80:90"])
def test_allow_rules_refuse(text):
    with pytest.raises(ValueError):
        parse_allow(text)


def test_slots_do_not_overlap():
    seen = set()
    for slot in range(300):
        host, guest = firewall.slot_addresses(slot)
        assert host not in seen and guest not in seen
        seen.update((host, guest))
    assert firewall.slot_addresses(0) == ("10.210.0.1", "10.210.0.2")
    with pytest.raises(ValueError):
        firewall.slot_addresses(firewall.MAX_SLOTS)


def test_closed_instance_reaches_only_its_allow_list():
    script = firewall.render([firewall.Policy(0, "closed", [parse_allow("203.0.113.7:443")], mark=77)])
    lines = [line.strip() for line in script.split("chain out_0 {")[1].split("}")[0].strip().splitlines()]
    assert lines[0] == "ip saddr != 10.210.0.2 drop"  # before anything is accepted
    assert "ip daddr 203.0.113.7/32 tcp dport 443 ct mark set 77 accept" in lines
    assert lines[-1] == "drop" and "ct mark set 77 accept" not in lines
    assert "dnat" not in script


def test_open_instance_cannot_reach_private_ranges_or_send_mail():
    script = firewall.render([firewall.Policy(5, "open", [], ssh_port=42001, mark=9)])
    lines = [line.strip() for line in script.split("chain out_5 {")[1].split("}")[0].strip().splitlines()]
    assert lines.index("ip daddr @blocked_open drop") < lines.index("ct mark set 9 accept")
    assert lines.index("tcp dport 25 drop") < lines.index("ct mark set 9 accept")
    # Forwarded SSH only for traffic addressed to this host, and only connections that came through the forward.
    assert 'fib daddr type local tcp dport 42001 dnat ip to 10.210.0.22:22' in script
    assert "ct state new ct status dnat tcp dport 22 ct mark set 9 accept" in script.split("chain in_5 {")[1].split("}")[0]


def test_established_traffic_is_accepted_only_for_the_instance_that_opened_it():
    script = firewall.render([firewall.Policy(0, "open", mark=11), firewall.Policy(1, "closed", mark=22)])
    forward = script.split("chain forward {")[1].split("}")[0]
    assert "established" not in forward  # never accepted before the per-instance checks
    for slot, mark, guest in ((0, 11, "10.210.0.2"), (1, 22, "10.210.0.6")):
        out = [line.strip() for line in script.split(f"chain out_{slot} {{")[1].split("}")[0].strip().splitlines()]
        assert out[:3] == [f"ip saddr != {guest} drop", f"ct state established,related ct mark {mark} accept", "ct state != new drop"]
        incoming = [line.strip() for line in script.split(f"chain in_{slot} {{")[1].split("}")[0].strip().splitlines()]
        assert incoming[:2] == [f"ip daddr != {guest} drop", f"ct state established,related ct mark {mark} accept"]


def test_instances_never_talk_to_each_other_or_the_host():
    script = firewall.render([firewall.Policy(0, "open"), firewall.Policy(1, "open")])
    forward = script.split("chain forward {")[1].split("}")[0]
    assert 'iifname "atlas*" oifname "atlas*" drop' in forward and "meta nfproto != ipv4 drop" in forward
    assert forward.index('oifname "atlas*" drop') < forward.index("vmap")
    lines = [line.strip() for line in script.split("chain input {")[1].split("}")[0].strip().splitlines()]
    assert lines[-1] == "drop" and 'iifname "atlas0" ip saddr 10.210.0.2 ct state established,related accept' in lines


def test_empty_ruleset_still_drops_instance_traffic():
    script = firewall.render([])
    assert "vmap" not in script
    assert script.split("chain forward {")[1].split("}")[0].strip().splitlines()[-1].strip() == "drop"
