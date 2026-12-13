"""Test the scoped offline RPDB model."""
from copy import deepcopy

from nettwin.offline_routing import offline_route


def snapshot():
    return {
        "schema_version": 1, "scope": "current-network-namespace",
        "sections": {
            "rules_v4": {"status": "ok", "data": [
                {"priority": 0, "src": "all", "table": "local"},
                {"priority": 100, "src": "all", "fwmark": "0x42", "table": 100},
                {"priority": 32766, "src": "all", "table": "main"},
            ]},
            "routes_v4": {"status": "ok", "data": [
                {"dst": "default", "dev": "eth0"},
                {"dst": "198.51.100.0/24", "dev": "eth1"},
                {"dst": "198.51.100.0/24", "dev": "eth2", "table": 100},
            ]},
        },
    }


def lookup(data, mark=0):
    return offline_route(data, "198.51.100.2", source="192.0.2.1", mark=mark)


def test_lpm_and_mark():
    assert lookup(snapshot())["route"]["dev"] == "eth1"
    assert lookup(snapshot(), 66)["route"]["dev"] == "eth2"


def test_mask():
    data = snapshot()
    data["sections"]["rules_v4"]["data"][1]["fwmask"] = "0xff"
    assert lookup(data, 0x142)["route"]["dev"] == "eth2"


def test_throw_and_blackhole():
    data = snapshot()
    route = data["sections"]["routes_v4"]["data"][2]
    route["type"] = "throw"
    assert lookup(data, 66)["route"]["dev"] == "eth1"
    route["type"] = "blackhole"
    assert lookup(data, 66)["status"] == "modeled_block"


def test_unknown_cases():
    data = snapshot()
    data["sections"]["rules_v4"]["data"][0]["iif"] = "eth0"
    assert lookup(data)["status"] == "unknown"
    data = snapshot()
    data["sections"]["routes_v4"]["status"] = "error"
    assert lookup(data)["status"] == "unknown"
    data = snapshot()
    routes = data["sections"]["routes_v4"]["data"]
    routes.append(deepcopy(routes[1]))
    assert lookup(data)["status"] == "unknown"


def test_priority_and_metric():
    data = snapshot()
    routes = data["sections"]["routes_v4"]["data"]
    routes[1]["metric"] = 100
    routes.append({"dst": "198.51.100.0/24", "dev": "eth3", "metric": 10})
    assert lookup(data)["route"]["dev"] == "eth3"
