"""Tests for conservative snapshot record comparison."""
import json
from copy import deepcopy

import pytest

from nettwin.linux_snapshot import COMMANDS
from nettwin.main import main
from nettwin.snapshot_diff import compare_snapshots


def snapshot():
    return {
        "schema_version": 1,
        "scope": "current-network-namespace",
        "sections": {
            name: {"status": "ok", "data": {"nftables": []} if name == "nftables" else []}
            for name in COMMANDS
        },
    }


def test_identical():
    result = compare_snapshots(snapshot(), snapshot())
    assert result["complete"] and not result["changed"]


def test_route_addition_and_missing_evidence():
    before = snapshot()
    after = deepcopy(before)
    after["sections"]["routes_v4"]["data"] = [{"dst": "10.0.0.0/24", "dev": "eth0"}]
    after["sections"]["nftables"] = {"status": "error"}
    result = compare_snapshots(before, after)
    assert result["changed"] and not result["complete"]
    assert result["sections"]["routes_v4"]["added"][0]["dev"] == "eth0"
    assert result["sections"]["nftables"]["status"] == "unknown"


def test_reorder_and_duplicate():
    before = snapshot()
    before["sections"]["rules_v4"]["data"] = [{"priority": 1}, {"priority": 2}]
    after = deepcopy(before)
    after["sections"]["rules_v4"]["data"].reverse()
    result = compare_snapshots(before, after)
    assert result["sections"]["rules_v4"]["order_changed"]
    after["sections"]["rules_v4"]["data"].append({"priority": 1})
    assert compare_snapshots(before, after)["sections"]["rules_v4"]["added"] == [{"priority": 1}]


def test_invalid_schema():
    with pytest.raises(ValueError):
        compare_snapshots({}, snapshot())


def test_reorder_with_addition():
    before = snapshot()
    before["sections"]["rules_v4"]["data"] = [{"priority": 1}, {"priority": 2}]
    after = deepcopy(before)
    after["sections"]["rules_v4"]["data"] = [
        {"priority": 2}, {"priority": 3}, {"priority": 1},
    ]
    report = compare_snapshots(before, after)["sections"]["rules_v4"]
    assert report["order_changed"]
    assert report["added"] == [{"priority": 3}]


def test_configuration_ignores_only_supported_counters():
    before = snapshot()
    before["sections"]["links"]["data"] = [{"ifname": "eth0", "stats64": {"rx": 1}}]
    before["sections"]["nftables"]["data"]["nftables"] = [
        {"rule": {"handle": 7, "expr": [
            {"counter": {"packets": 1, "bytes": 64}}, {"drop": None},
        ]}},
    ]
    after = deepcopy(before)
    after["sections"]["links"]["data"][0]["stats64"]["rx"] = 20
    expr = after["sections"]["nftables"]["data"]["nftables"][0]["rule"]["expr"]
    expr[0]["counter"] = {"packets": 2, "bytes": 128}
    assert compare_snapshots(before, after)["changed"]
    assert not compare_snapshots(before, after, configuration=True)["changed"]
    expr[1] = {"accept": None}
    assert compare_snapshots(before, after, configuration=True)["changed"]


def test_configuration_preserves_rule_order_and_unknown_state():
    before = snapshot()
    records = before["sections"]["nftables"]["data"]["nftables"]
    records.extend([
        {"rule": {"handle": 1, "expr": [{"accept": None}]}},
        {"rule": {"handle": 2, "expr": [{"drop": None}]}},
    ])
    after = deepcopy(before)
    after["sections"]["nftables"]["data"]["nftables"].reverse()
    after["sections"]["routes_v4"]["status"] = "error"
    report = compare_snapshots(before, after, configuration=True)
    assert report["changed"] and not report["complete"]
    assert report["sections"]["nftables"]["order_changed"]


def test_configuration_keeps_quota_and_handles():
    before = snapshot()
    records = before["sections"]["nftables"]["data"]["nftables"]
    records.append({"rule": {"handle": 1, "expr": [{"quota": {"bytes": 100}}]}})
    after = deepcopy(before)
    rule = after["sections"]["nftables"]["data"]["nftables"][0]["rule"]
    rule["expr"][0]["quota"]["bytes"] = 200
    assert compare_snapshots(before, after, configuration=True)["changed"]
    rule["expr"][0]["quota"]["bytes"] = 100
    rule["handle"] = 2
    assert compare_snapshots(before, after, configuration=True)["changed"]


def test_cli_drift_exit_codes(tmp_path, capsys):
    before, after = snapshot(), snapshot()
    a, b = tmp_path / "before.json", tmp_path / "after.json"
    a.write_text(json.dumps(before))
    after["sections"]["routes_v4"]["data"] = [{"dst": "192.0.2.0/24", "dev": "eth0"}]
    b.write_text(json.dumps(after))
    args = ["diff", str(a), str(b), "--configuration", "--fail-on-change"]
    assert main(args) == 3
    assert json.loads(capsys.readouterr().out)["comparison"] == "configuration-records"
    after["sections"]["nftables"]["status"] = "error"
    b.write_text(json.dumps(after))
    assert main(args) == 2
    b.write_text(json.dumps(before))
    assert main(args) == 0


def test_nonrecord_evidence_is_unknown():
    before, after = snapshot(), snapshot()
    after["sections"]["routes_v4"]["data"] = ["not a route"]
    result = compare_snapshots(before, after, configuration=True)
    assert not result["complete"]
    assert result["sections"]["routes_v4"]["status"] == "unknown"
