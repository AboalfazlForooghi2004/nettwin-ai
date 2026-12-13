"""Tests for conditional combined Linux findings."""
import json

from nettwin.linux_diagnosis import diagnose_linux
from nettwin.main import main


def snapshot():
    return {
        "schema_version": 1, "scope": "current-network-namespace",
        "sections": {
            "routes_v4": {"status": "ok", "data": [{"dst": "default", "dev": "eth0"}]},
            "rules_v4": {"status": "ok", "data": [{"priority": 32766, "table": "main"}]},
            "nftables": {"status": "ok", "data": {"nftables": [
                {"chain": {"family": "inet", "table": "filter", "name": "forward",
                           "hook": "forward", "type": "filter", "policy": "accept"}},
                {"rule": {"family": "inet", "table": "filter", "chain": "forward",
                          "handle": 7, "expr": [
                              {"match": {"left": {"payload": {"protocol": "tcp", "field": "dport"}},
                                         "right": 443, "op": "=="}},
                              {"drop": None},
                          ]}},
            ]}},
        },
    }


def lookup(data, port=443, **kwargs):
    return diagnose_linux(data, source="192.0.2.1", destination="198.51.100.2",
                          protocol="tcp", dport=port, **kwargs)


def test_filter_candidate_and_no_blocker():
    result = lookup(snapshot())
    assert result["status"] == "candidate_blockers"
    assert result["findings"][0]["rule_handle"] == 7
    assert lookup(snapshot(), 80)["status"] == "no_blocker_in_modeled_checks"


def test_route_and_incomplete():
    data = snapshot()
    data["sections"]["routes_v4"]["data"] = []
    assert {f["code"] for f in lookup(data)["findings"]} == {"ROUTING_BLOCKER", "FILTER_BLOCKER"}
    data["sections"]["routes_v4"]["status"] = "error"
    result = lookup(data)
    assert result["status"] == "incomplete"
    assert result["unknown_checks"] == ["routing"]
    assert result["findings"][0]["code"] == "FILTER_BLOCKER"


def test_conflicting_context():
    assert lookup(snapshot(), oifname="eth1")["status"] == "incomplete"


def test_cli(tmp_path, capsys):
    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps(snapshot()))
    assert main(["diagnose", str(path), "--src", "192.0.2.1",
                 "--dst", "198.51.100.2", "--dport", "443"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "candidate_blockers"


def test_return_lookup_uses_separate_mark_and_expectation():
    data = snapshot()
    data["sections"]["rules_v4"]["data"].insert(
        0, {"priority": 100, "fwmark": "0x42", "table": 100},
    )
    data["sections"]["routes_v4"]["data"].append(
        {"dst": "default", "table": 100, "dev": "eth1"},
    )
    report = lookup(data, 80, reverse_mark=0x42, expected_return_oif="eth0")
    assert report["routing"]["route"]["dev"] == "eth0"
    assert report["reverse_routing"]["route"]["dev"] == "eth1"
    assert report["advisories"][0]["code"] == "RETURN_INTERFACE_MISMATCH"
    assert report["status"] == "no_blocker_in_modeled_checks"
    assert lookup(data, 80, reverse_mark=0x42)["advisories"] == []


def test_reverse_route_blocker():
    data = snapshot()
    data["sections"]["routes_v4"]["data"] = [
        {"dst": "198.51.100.0/24", "dev": "eth0"},
    ]
    report = lookup(data, 80, reverse_mark=0)
    assert report["status"] == "candidate_blockers"
    assert report["findings"][0]["code"] == "REVERSE_ROUTE_BLOCKER"


def test_reverse_expectation_requires_mark():
    import pytest

    with pytest.raises(ValueError):
        lookup(snapshot(), expected_return_oif="eth0")


def test_nat_context_prevents_complete_diagnosis():
    data = snapshot()
    records = data["sections"]["nftables"]["data"]["nftables"]
    records.extend([
        {"chain": {"family": "ip", "table": "nat", "name": "pre",
                   "type": "nat", "hook": "prerouting", "prio": -100}},
        {"rule": {"family": "ip", "table": "nat", "chain": "pre", "handle": 21,
                  "expr": [{"dnat": {"addr": "192.0.2.10"}}]}},
    ])
    report = lookup(data, 80)
    assert report["status"] == "incomplete"
    assert "nat_translation" in report["unknown_checks"]
    assert report["nat_inventory"]["statements"][0]["kind"] == "dnat"
    assert report["nat_inventory"]["statements"][0]["handle"] == 21
