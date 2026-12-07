"""Public smoke tests for BGP origin validation."""

from __future__ import annotations

import pytest

from bgpguard import (
    ASN_MAX,
    PATH_MAX,
    ROA_MAX,
    STAGES,
    announce,
    compile_peers,
    compile_roas,
    covers,
    new_ledger,
    origin_state,
    parameters,
    parse_prefix,
    path_state,
)

ROAS = compile_roas([{"prefix": "10.0.0.0/8", "max_len": 24, "origin": 65001}])
PEERS = compile_peers([{"name": "peer-a", "asn": 65010, "max_prefixes": 3, "strict": True}])
STRICT = compile_peers([{"name": "peer-a", "asn": 65010, "max_prefixes": 3, "strict": True}])
LOOSE = compile_peers([{"name": "peer-a", "asn": 65010, "max_prefixes": 3, "strict": False}])


def route(prefix="10.1.0.0/16", origin=65001, path=(65010, 65001), peer="peer-a"):
    return {"prefix": prefix, "origin": origin, "as_path": list(path), "peer": peer}


def test_parameters_and_prefixes() -> None:
    assert parameters()["stages"] == list(STAGES)
    assert parameters()["path_max"] == PATH_MAX == 32
    assert parameters()["roa_max"] == ROA_MAX == 16
    assert parameters()["asn"] == [1, ASN_MAX]
    assert parse_prefix("10.0.0.0/8") == (0x0A000000, 8)
    assert parse_prefix("10.1.2.0/24") == (0x0A010200, 24)
    assert parse_prefix("0.0.0.0/0") == (0, 0)
    assert parse_prefix("255.255.255.255/32") == (0xFFFFFFFF, 32)
    for bad in ("10.0.0.1/8", "10.1.2.3/24", "10.0.0.0/33", "10.0.0/8", "10.0.0.0", "10.0.0.256/8", ""):
        with pytest.raises(ValueError):
            parse_prefix(bad)


def test_authorisation_covering() -> None:
    roa = ROAS[0]
    assert covers(roa, *parse_prefix("10.0.0.0/8"))
    assert covers(roa, *parse_prefix("10.1.2.0/24"))
    assert not covers(roa, *parse_prefix("10.1.2.0/25"))
    assert not covers(roa, *parse_prefix("192.168.0.0/23"))
    assert not covers(roa, *parse_prefix("11.0.0.0/16"))
    assert origin_state(ROAS, *parse_prefix("10.1.2.0/24"), 65001) == "valid"
    assert origin_state(ROAS, *parse_prefix("10.1.2.0/24"), 65999) == "invalid"
    assert origin_state(ROAS, *parse_prefix("192.168.0.0/23"), 65001) == "notfound"
    assert origin_state(ROAS, *parse_prefix("10.1.2.0/25"), 65001) == "notfound"
    with pytest.raises(ValueError):
        compile_roas([])
    with pytest.raises(ValueError):
        compile_roas([{"prefix": "10.0.0.0/8", "max_len": 4, "origin": 65001}])


def test_path_rules() -> None:
    assert path_state([65010, 65001], 65010) == "ok"
    assert path_state([65010], 65010) == "ok"
    assert path_state([65020, 65010], 65010) == "first_as"
    assert path_state([65010, 65001, 65010], 65010) == "loop"
    assert path_state([65010, 65001, 65002, 65003], 65010) == "ok"
    with pytest.raises(ValueError):
        path_state([], 65010)
    with pytest.raises(ValueError):
        path_state([65010] * (PATH_MAX + 1), 65010)
    with pytest.raises(ValueError):
        path_state([0, 65010], 0)


def test_announce_origin_outcomes() -> None:
    ledger = new_ledger()
    good = announce(ROAS, STRICT, route(), ledger)
    assert good["state"] == "accepted" and good["stage"] == "verdict"
    assert good["stages"] == list(STAGES) and good["origin_state"] == "valid"
    hijack = announce(ROAS, STRICT, route(origin=65999), new_ledger())
    assert (hijack["stage"], hijack["reason"]) == ("policy", "invalid_origin")
    assert hijack["origin_state"] == "invalid"
    uncovered = announce(ROAS, STRICT, route(prefix="192.168.5.0/24"), new_ledger())
    assert uncovered["origin_state"] == "notfound"
    assert (uncovered["stage"], uncovered["reason"]) == ("policy", "notfound")
    lenient = announce(ROAS, LOOSE, route(prefix="192.168.5.0/24"), new_ledger())
    assert lenient["state"] == "accepted"


def test_limits_idempotence_and_rollback() -> None:
    peers = compile_peers([{"name": "peer-a", "asn": 65010, "max_prefixes": 2, "strict": True}])
    ledger = new_ledger()
    assert announce(ROAS, peers, route(prefix="10.1.0.0/16"), ledger)["state"] == "accepted"
    assert announce(ROAS, peers, route(prefix="10.2.0.0/16"), ledger)["state"] == "accepted"
    limited = announce(ROAS, peers, route(prefix="10.3.0.0/16"), ledger)
    assert (limited["stage"], limited["reason"]) == ("verdict", "prefix_limit")
    assert ledger["count"] == 2 and peers["peer-a"]["accepted"] == 2
    again = announce(ROAS, peers, route(prefix="10.2.0.0/16"), ledger)
    assert again["state"] == "accepted" and again["idempotent"] is True
    assert ledger["count"] == 2
    snapshot = (list(ledger["routes"]), ledger["count"], peers["peer-a"]["accepted"])
    bad = announce(ROAS, peers, route(origin=65999), ledger)
    assert bad["reason"] == "invalid_origin"
    assert (ledger["routes"], ledger["count"], peers["peer-a"]["accepted"]) == snapshot