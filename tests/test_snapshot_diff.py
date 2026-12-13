"""Tests for conservative snapshot record comparison."""
from copy import deepcopy

import pytest

from nettwin.linux_snapshot import COMMANDS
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
