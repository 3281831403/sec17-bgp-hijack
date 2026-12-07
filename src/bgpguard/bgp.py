"""BGP route acceptance guarded by signed origin authorisations.

An announcement names a prefix, an origin AS and an AS path.  A route is valid
only when some authorisation covers the prefix, allows the announced length and
names the same origin; a covering authorisation with another origin makes the
route invalid.  The path must start with the peer AS, contain no loop and stay
within the length limit.

Stages advance in order: parse, origin, aspath, policy, verdict.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid bgp route"
STAGES = ("parse", "origin", "aspath", "policy", "verdict")
PREFIX = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})/(\d{1,2})$")
ASN_MIN = 1
ASN_MAX = 0xFFFFFFFF
PATH_MAX = 32
ROA_MAX = 16


def _fail():
    raise ValueError(ERROR)


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _asn(value):
    return _int(value, ASN_MIN, ASN_MAX)


def parse_prefix(text):
    """Canonical dotted quad and length; host bits must be zero."""
    if not isinstance(text, str):
        _fail()
    match = PREFIX.match(text)
    if match is None:
        _fail()
    octets = [int(match.group(index)) for index in range(1, 5)]
    if any(octet > 255 for octet in octets):
        _fail()
    length = int(match.group(5))
    if length > 32:
        _fail()
    value = 0
    for octet in octets:
        value = (value << 8) | octet
    if length < 32 and value & ((1 << (32 - length)) - 1):
        _fail()
    return value, length


def _text(value, low, high):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= high:
        _fail()
    return value


def parameters():
    """Stage order and the numeric limits of the checker."""
    return {
        "stages": list(STAGES),
        "asn": [ASN_MIN, ASN_MAX],
        "path_max": PATH_MAX,
        "roa_max": ROA_MAX,
    }


def compile_roas(raw):
    """One to sixteen origin authorisations, each with a maximum length."""
    if not isinstance(raw, list) or not 1 <= len(raw) <= ROA_MAX:
        _fail()
    roas = []
    for item in raw:
        if not isinstance(item, dict) or set(item) != {"prefix", "max_len", "origin"}:
            _fail()
        value, length = parse_prefix(item["prefix"])
        max_len = _int(item["max_len"], length, 32)
        origin = _asn(item["origin"])
        roas.append({"value": value, "length": length, "max_len": max_len, "origin": origin})
    return roas


def covers(roa, route_value, route_length):
    """The authorisation covers the prefix bits and allows the length.

    Coverage needs both: the announced prefix sits inside the authorisation's
    prefix (its leading ``length`` bits match) and the announced length does not
    exceed the authorised maximum.  A length equal to the maximum still covers.
    """
    if roa["length"] > route_length or route_length > roa["max_len"]:
        return False
    if roa["length"] == 0:
        return True
    mask = (0xFFFFFFFF << (32 - roa["length"])) & 0xFFFFFFFF
    return (route_value & mask) == (roa["value"] & mask)


def origin_state(roas, route_value, route_length, origin):
    """Valid, invalid or notfound for one announcement.

    A covering authorisation naming the exact origin makes the route valid.
    With no exact match, any covering authorisation (necessarily naming a
    different origin) makes the route invalid; otherwise the prefix is simply
    not authorised and the state is notfound.
    """
    covered = False
    for roa in roas:
        if not covers(roa, route_value, route_length):
            continue
        covered = True
        if roa["origin"] == origin:
            return "valid"
    return "invalid" if covered else "notfound"


def compile_peers(raw):
    """Peer registry: AS number, prefix ceiling and strictness."""
    if not isinstance(raw, list) or not 1 <= len(raw) <= 8:
        _fail()
    peers = {}
    for item in raw:
        if not isinstance(item, dict) or set(item) != {"name", "asn", "max_prefixes", "strict"}:
            _fail()
        name = _text(item["name"], 3, 32)
        if name in peers:
            _fail()
        if not isinstance(item["strict"], bool):
            _fail()
        peers[name] = {
            "name": name,
            "asn": _asn(item["asn"]),
            "max_prefixes": _int(item["max_prefixes"], 1, 64),
            "strict": item["strict"],
            "accepted": 0,
        }
    return peers


def path_state(path, peer_asn):
    """First hop is the peer, no loop, within the length limit."""
    if not isinstance(path, list) or not 1 <= len(path) <= PATH_MAX:
        _fail()
    numbers = [_asn(item) for item in path]
    if numbers[0] != peer_asn:
        return "first_as"
    if len(set(numbers)) != len(numbers):
        return "loop"
    return "ok"


def new_ledger():
    """Routes already accepted once."""
    return {"routes": [], "count": 0}


def announce(roas, peers, route, ledger):
    """Five ordered stages; the ledger moves only at the verdict."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "stages": ["parse"],
        "reason": "bad_route",
        "origin_state": None,
        "idempotent": False,
    }
    if not isinstance(ledger, dict) or not isinstance(ledger.get("routes"), list):
        _fail()
    try:
        if not isinstance(route, dict):
            _fail()
        if set(route) != {"prefix", "origin", "as_path", "peer"}:
            _fail()
        value, length = parse_prefix(route["prefix"])
        origin = _asn(route["origin"])
        path = route["as_path"]
        if not isinstance(path, list) or not 1 <= len(path) <= PATH_MAX:
            _fail()
        for item in path:
            _asn(item)
        peer = peers.get(route["peer"]) if isinstance(peers, dict) else None
        if not isinstance(peer, dict):
            _fail()
    except (TypeError, ValueError):
        return result

    result["stage"] = "origin"
    result["stages"] = list(STAGES[:2])
    state = origin_state(roas, value, length, origin)
    result["origin_state"] = state

    result["stage"] = "aspath"
    result["stages"] = list(STAGES[:3])
    verdict = path_state(path, peer["asn"])
    if verdict != "ok":
        result["reason"] = verdict
        return result

    result["stage"] = "policy"
    result["stages"] = list(STAGES[:4])
    if state == "invalid":
        result["reason"] = "invalid_origin"
        return result
    if state == "notfound" and peer["strict"]:
        result["reason"] = "notfound"
        return result

    result["stage"] = "verdict"
    result["stages"] = list(STAGES)
    digest = hashlib.sha256(
        route["prefix"].encode("ascii") + b"|" + str(origin).encode("ascii")
        + b"|" + ",".join(str(item) for item in path).encode("ascii")
    ).hexdigest()[:24]
    if digest in ledger["routes"]:
        result["state"] = "accepted"
        result["reason"] = ""
        result["idempotent"] = True
        return result
    if peer["accepted"] >= peer["max_prefixes"]:
        result["reason"] = "prefix_limit"
        return result
    ledger["routes"].append(digest)
    ledger["count"] = ledger.get("count", 0) + 1
    peer["accepted"] += 1
    result["state"] = "accepted"
    result["reason"] = ""
    result["idempotent"] = False
    return result