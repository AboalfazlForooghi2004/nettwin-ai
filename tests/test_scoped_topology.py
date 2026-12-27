"""Neighbor claims are scoped, reciprocal, and never reachability verdicts."""
from datetime import UTC, datetime, timedelta

import pytest

from nettwin.collect.evidence import EvidenceEnvelope, EvidenceSection, EvidenceStatus
from nettwin.collect.scoped_topology import (
    NeighborBinding,
    ScopedIdentity,
    build_scoped_topology,
)

NOW = datetime(2026, 12, 14, tzinfo=UTC)
AGE = timedelta(seconds=60)


def device(name, neighbor, *, scope="lab", timestamp=NOW, vendor="cisco_ios", extra=None):
    if vendor == "cisco_ios":
        interface_section, section, field = "show ip interface brief", "show cdp neighbors", "cdp_neighbors"
        row = {"local_interface": "p1", "device_id": neighbor, "port_id": "p1"}
    else:
        interface_section = "get system interface"
        section, field = "get system lldp neighbors", "lldp_neighbors"
        row = {"local_interface": "p1", "remote_device": neighbor, "remote_interface": "p1"}
    return EvidenceEnvelope(
        vendor=vendor, device_id=name, scope_id=scope,
        sections={
            interface_section: EvidenceSection(status=EvidenceStatus.OBSERVED, observed_at=timestamp),
            section: EvidenceSection(status=EvidenceStatus.OBSERVED, observed_at=timestamp),
        },
        source_payload={"interfaces": [{"name": "p1"}], "routes": [],
                        field: [row] + (extra or [])},
    )


def binding(a, b, *, name=None, scope="lab", target_scope="lab"):
    return NeighborBinding(
        observer=ScopedIdentity(device_id=a, scope_id=scope),
        reported_name=name or b,
        target=ScopedIdentity(device_id=b, scope_id=target_scope),
    )


def topology(devices, bindings):
    return build_scoped_topology(devices, bindings, evaluated_at=NOW, max_age=AGE)


def test_reciprocal_cross_vendor_evidence():
    result = topology(
        [device("r1", "fw1"), device("fw1", "r1", vendor="fortigate_fortios")],
        [binding("r1", "fw1"), binding("fw1", "r1")],
    )
    assert len(result.adjacencies) == 1
    edge = result.adjacencies[0]
    assert edge.status == "reciprocal_fresh"
    assert {claim.protocol for claim in edge.claims} == {"cdp", "lldp"}
    assert {claim.evidence.pointer for claim in edge.claims} == {
        "/cdp_neighbors/0", "/lldp_neighbors/0",
    }


def test_one_sided_is_not_reciprocal():
    result = topology(
        [device("r1", "r2"), device("r2", "other")],
        [binding("r1", "r2")],
    )
    assert result.adjacencies[0].status == "conflicting"
    assert len(result.unresolved) == 1


def test_one_sided_without_competing_advertisement():
    other = device("r2", "r1")
    other.source_payload["cdp_neighbors"] = []
    result = topology([device("r1", "r2"), other], [binding("r1", "r2")])
    assert result.adjacencies[0].status == "one_sided"


@pytest.mark.parametrize("timestamp", [None, NOW - AGE - AGE, NOW + AGE])
def test_reciprocal_without_current_time_is_not_fresh(timestamp):
    result = topology(
        [device("r1", "r2"), device("r2", "r1", timestamp=timestamp)],
        [binding("r1", "r2"), binding("r2", "r1")],
    )
    assert result.adjacencies[0].status == "reciprocal_unverified_time"


def test_no_implicit_name_or_ip_matching():
    result = topology([device("r1", "r2"), device("r2", "r1")], [])
    assert result.adjacencies == ()
    assert len(result.unresolved) == 2


def test_ambiguous_scoped_binding_is_not_resolved():
    result = topology(
        [device("r1", "r2"), device("r2", "r1"), device("r2", "r1", scope="other")],
        [binding("r1", "r2"), binding("r1", "r2", target_scope="other")],
    )
    assert result.adjacencies == ()
    assert any(claim.status == "ambiguous" for claim in result.unresolved)


def test_conflicting_neighbors_on_same_port_are_not_confirmed():
    result = topology(
        [device("r1", "r2", extra=[{"local_interface": "p1", "device_id": "r3", "port_id": "p1"}]),
         device("r2", "r1"), device("r3", "r1")],
        [binding("r1", "r2"), binding("r1", "r3"), binding("r2", "r1"), binding("r3", "r1")],
    )
    assert len(result.adjacencies) == 2
    assert all(edge.status == "conflicting" for edge in result.adjacencies)


def test_binding_to_unknown_scope_rejected():
    with pytest.raises(ValueError, match="unknown device scope"):
        topology([device("r1", "r2")], [binding("r1", "r2")])
