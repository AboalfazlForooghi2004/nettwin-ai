"""Scoped inventory and freshness must never imply topology or reachability."""
from datetime import UTC, datetime, timedelta

import pytest

from nettwin.collect.cisco_ios import CommandResult, DeviceObservations
from nettwin.collect.digital_twin import Freshness, build_twin
from nettwin.collect.evidence import (
    FortiosCommandRecord,
    from_cisco,
    from_fortios_commands,
    from_linux,
)
from nettwin.collect.fortios import CMD_INTERFACE

NOW = datetime(2026, 12, 14, 8, tzinfo=UTC)
AGE = timedelta(seconds=60)


def linux(device="host1", scope="ns-blue"):
    return from_linux({
        "schema_version": 1,
        "sections": {
            "addresses": {"status": "ok", "collected_at": NOW.isoformat(), "data": [
                {"ifname": "eth0", "addr_info": [{"local": "192.0.2.1", "prefixlen": 24}]},
            ]},
            "links": {"status": "ok", "collected_at": (NOW - AGE).isoformat(), "data": []},
            "routes_v4": {"status": "ok", "collected_at": (NOW - AGE - AGE).isoformat(), "data": []},
            "routes_v6": {"status": "ok", "collected_at": (NOW + AGE).isoformat(), "data": []},
            "rules_v4": {"status": "ok", "data": []},
            "nftables": {"status": "error"},
        },
    }, device_id=device, scope_id=scope)


def test_freshness_is_per_section_and_explicit():
    twin = build_twin([linux()], evaluated_at=NOW, max_age=AGE)
    result = {r.section: r.status for r in twin.devices[0].freshness}
    assert result["addresses"] == Freshness.FRESH
    assert result["links"] == Freshness.FRESH
    assert result["routes_v4"] == Freshness.STALE
    assert result["routes_v6"] == Freshness.FUTURE
    assert result["rules_v4"] == Freshness.UNKNOWN
    assert result["nftables"] == Freshness.NOT_OBSERVED
    assert result["rules_v6"] == Freshness.NOT_OBSERVED


def test_same_ip_in_distinct_namespaces_is_only_review_required():
    a, b = linux(), linux(scope="ns-green")
    twin = build_twin([b, a], evaluated_at=NOW, max_age=AGE)
    assert len(twin.devices) == 2
    assert len(twin.address_reuse) == 1
    group = twin.address_reuse[0]
    assert group.address == "192.0.2.1"
    assert group.classification == "review_required"
    assert {owner.scope_id for owner in group.owners} == {"ns-blue", "ns-green"}
    assert twin.devices[0].addresses[0].evidence.pointer == "/sections/addresses/data/0/addr_info/0"
    assert "no inferred links, packet-path verdicts or firewall decisions" in twin.limitations


def test_duplicate_capture_requires_explicit_selection():
    with pytest.raises(ValueError, match="duplicate device and scope"):
        build_twin([linux(), linux()], evaluated_at=NOW, max_age=AGE)


def test_cisco_address_does_not_invent_prefix():
    observation = DeviceObservations(
        host="192.0.2.10", device_id="r1", collected_at="", status="ok",
        commands=[CommandResult("show ip interface brief", "ok", "interface evidence")],
        interfaces=[{"name": "Gi0/1", "ip_address": "192.0.2.1"}],
    )
    evidence = from_cisco(observation, device_id="r1", scope_id="lab")
    twin = build_twin([linux(), evidence], evaluated_at=NOW, max_age=AGE)
    record = twin.devices[1].addresses[0]
    assert record.prefix_length is None
    assert record.evidence.pointer == "/interfaces/0/ip_address"
    assert len(twin.address_reuse) == 1


def test_failed_fortios_command_cannot_supply_addresses():
    evidence = from_fortios_commands("192.0.2.20", [
        FortiosCommandRecord(command=CMD_INTERFACE, status="timeout", observed_at=NOW,
                             output="untrusted partial response"),
    ], device_id="fw1", scope_id="root")
    twin = build_twin([evidence], evaluated_at=NOW, max_age=AGE)
    assert twin.devices[0].addresses == ()
    result = {r.section: r.status for r in twin.devices[0].freshness}
    assert result[CMD_INTERFACE] == Freshness.NOT_OBSERVED


def test_invalid_time_policy_rejected():
    with pytest.raises(ValueError, match="timezone aware"):
        build_twin([], evaluated_at=NOW.replace(tzinfo=None), max_age=AGE)
    with pytest.raises(ValueError, match="negative"):
        build_twin([], evaluated_at=NOW, max_age=-AGE)
