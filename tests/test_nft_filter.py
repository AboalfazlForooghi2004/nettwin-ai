"""Unit tests for the conservative filter-hook model."""
from copy import deepcopy

from nettwin.nft_filter import evaluate_filter


def snapshot():
    return {
        "schema_version": 1, "scope": "current-network-namespace",
        "sections": {"nftables": {"status": "ok", "data": {"nftables": [
            {"chain": {"family": "inet", "table": "filter", "name": "input",
                       "hook": "input", "type": "filter", "policy": "accept"}},
            {"rule": {"family": "inet", "table": "filter", "chain": "input",
                      "handle": 7, "expr": [
                          {"match": {"left": {"payload": {"protocol": "tcp", "field": "dport"}},
                                     "right": 443, "op": "=="}},
                          {"counter": {"packets": 0, "bytes": 0}}, {"drop": None},
                      ]}},
        ]}}},
    }


def lookup(data, port=443, protocol="tcp"):
    return evaluate_filter(data, source="192.0.2.1", destination="198.51.100.2",
                           protocol=protocol, dport=port)


def test_matching_drop():
    result = lookup(snapshot())
    assert result["status"] == "modeled_drop"
    assert result["rule"]["handle"] == 7


def test_nonmatching_and_protocol():
    assert lookup(snapshot(), 80)["status"] == "modeled_accept"
    assert lookup(snapshot(), protocol="udp")["status"] == "modeled_accept"


def test_unsupported_statement_and_multiple_chains():
    data = snapshot()
    records = data["sections"]["nftables"]["data"]["nftables"]
    records[1]["rule"]["expr"].insert(0, {"jump": {"target": "other"}})
    assert lookup(data)["status"] == "unknown"
    data = snapshot()
    records = data["sections"]["nftables"]["data"]["nftables"]
    other = deepcopy(records[0])
    other["chain"]["name"] = "other"
    records.append(other)
    assert lookup(data)["status"] == "unknown"


def test_incomplete():
    data = snapshot()
    data["sections"]["nftables"]["status"] = "error"
    assert lookup(data)["status"] == "unknown"
