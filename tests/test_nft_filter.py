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


def test_jump_return_and_goto():
    data = snapshot()
    records = data["sections"]["nftables"]["data"]["nftables"]
    records.insert(1, {"chain": {"family": "inet", "table": "filter", "name": "child"}})
    records.insert(2, {"rule": {"family": "inet", "table": "filter", "chain": "input",
                                "handle": 8, "expr": [{"jump": {"target": "child"}}]}})
    records.append({"rule": {"family": "inet", "table": "filter", "chain": "child",
                             "handle": 9, "expr": [{"return": None}]}})
    assert lookup(data)["status"] == "modeled_drop"
    records[2]["rule"]["expr"] = [{"goto": {"target": "child"}}]
    assert lookup(data)["status"] == "modeled_accept"
    records[-1]["rule"]["expr"] = [{"jump": {"target": "child"}}]
    assert lookup(data)["status"] == "unknown"


def test_later_base_chain_can_drop():
    data = snapshot()
    records = data["sections"]["nftables"]["data"]["nftables"]
    records[0]["chain"]["prio"] = 0
    records.append({"chain": {"family": "inet", "table": "filter", "name": "later",
                               "hook": "input", "prio": 10, "type": "filter", "policy": "drop"}})
    result = lookup(data, 80)
    assert result["status"] == "modeled_drop"
    assert result["chain"]["name"] == "later"
    records[-1]["chain"]["prio"] = 0
    assert lookup(data, 80)["status"] == "unknown"


def test_static_set_and_range():
    data = snapshot()
    records = data["sections"]["nftables"]["data"]["nftables"]
    match = records[1]["rule"]["expr"][0]["match"]
    match["op"] = "in"
    match["right"] = {"set": [443, {"range": [8000, 8010]}]}
    assert lookup(data, 8005)["status"] == "modeled_drop"
    assert lookup(data, 8011)["status"] == "modeled_accept"
    records.append({"set": {"family": "inet", "table": "filter", "name": "ports",
                             "type": "inet_service", "elem": [443, 8443]}})
    match["right"] = "@ports"
    assert lookup(data, 8443)["status"] == "modeled_drop"
    records[-1]["set"]["flags"] = ["timeout"]
    assert lookup(data, 8443)["status"] == "unknown"


def test_interface_requires_explicit_evidence():
    data = snapshot()
    match = data["sections"]["nftables"]["data"]["nftables"][1]["rule"]["expr"][0]["match"]
    match["left"] = {"meta": {"key": "iifname"}}
    match["right"] = "eth0"
    assert lookup(data)["status"] == "unknown"
    args = {"source": "192.0.2.1", "destination": "198.51.100.2",
            "protocol": "tcp", "dport": 443}
    assert evaluate_filter(data, iifname="eth0", **args)["status"] == "modeled_drop"
    assert evaluate_filter(data, iifname="eth1", **args)["status"] == "modeled_accept"
    match["right"] = "eth*"
    assert evaluate_filter(data, iifname="eth1", **args)["status"] == "unknown"


def test_explicit_connection_state():
    data = snapshot()
    rule = data["sections"]["nftables"]["data"]["nftables"][1]["rule"]
    rule["expr"] = [
        {"match": {"left": {"ct": {"key": "state"}},
                   "right": {"set": ["established", "related"]}, "op": "in"}},
        {"accept": None},
    ]
    data["sections"]["nftables"]["data"]["nftables"][0]["chain"]["policy"] = "drop"
    args = {"source": "192.0.2.1", "destination": "198.51.100.2",
            "protocol": "tcp", "dport": 443}
    assert evaluate_filter(data, **args)["status"] == "unknown"
    assert evaluate_filter(data, ct_state="established", **args)["status"] == "modeled_accept"
    assert evaluate_filter(data, ct_state="new", **args)["status"] == "modeled_drop"
