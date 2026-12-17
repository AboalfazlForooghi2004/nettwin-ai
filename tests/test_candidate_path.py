"""Synthetic modeled routes, with explicit limitations and no delivery claims."""
from datetime import UTC, datetime, timedelta

import pytest

from nettwin.collect.candidate_diagnosis import diagnose_candidate
from nettwin.collect.candidate_path import LinkFailure, TableSelection, trace_candidate
from nettwin.collect.evidence import EvidenceEnvelope, EvidenceSection, EvidenceStatus, from_linux
from nettwin.collect.scoped_topology import NeighborBinding, ScopedIdentity
from nettwin.collect.what_if import (
    NextHopChange,
    RouteRemoval,
    compare_link_failure,
    compare_next_hop_change,
    compare_route_removal,
    remove_route_copy,
)

NOW = datetime(2026, 12, 14, tzinfo=UTC)
AGE = timedelta(seconds=60)
DST = "203.0.113.7"


def identity(name):
    return ScopedIdentity(device_id=name, scope_id="lab")


def selection(name, table="0"):
    return TableSelection(device=identity(name), table=table)


def binding(a, b):
    return NeighborBinding(observer=identity(a), reported_name=b, target=identity(b))


def device(name, neighbor, address, next_hop, *, vendor="cisco_ios", timestamp=NOW):
    # Synthetic normalized input: real legacy IOS observations do not yet
    # carry explicit per-command timestamps or a table identifier.
    if vendor == "cisco_ios":
        iface, routes, neighbor_section = (
            "show ip interface brief", "show ip route", "show cdp neighbors",
        )
        payload = {
            "interfaces": [{"name": "p1", "ip_address": address}],
            "routes": [{"prefix": "203.0.113.0/24", "vrf": "0", "protocol": "static",
                        "next_hops": [{"next_hop": next_hop, "outgoing_interface": "p1"}]}],
            "cdp_neighbors": [{"local_interface": "p1", "device_id": neighbor, "port_id": "p1"}],
        }
    else:
        iface, routes, neighbor_section = (
            "get system interface", "get router info routing-table all", "get system lldp neighbors",
        )
        payload = {
            "interfaces": [{"name": "p1", "ip_addresses": [f"{address}/24"]}],
            "routes": [{"prefix": "203.0.113.0/24", "vrf": "0", "protocol": "static",
                        "next_hop": next_hop, "interface": "p1"}],
            "lldp_neighbors": [{"local_interface": "p1", "remote_device": neighbor,
                               "remote_interface": "p1"}],
        }
    return EvidenceEnvelope(
        vendor=vendor, device_id=name, scope_id="lab",
        sections={name: EvidenceSection(status=EvidenceStatus.OBSERVED, observed_at=timestamp)
                  for name in (iface, routes, neighbor_section)},
        source_payload=payload,
    )


def pair():
    return [
        device("r1", "fw1", "192.0.2.1", "192.0.2.2"),
        device("fw1", "r1", "192.0.2.2", "192.0.2.1", vendor="fortigate_fortios"),
    ]


def run(devices, *, selections=None, max_hops=16):
    return trace_candidate(
        devices, [binding("r1", "fw1"), binding("fw1", "r1")],
        [selection("r1"), selection("fw1")] if selections is None else selections,
        start=identity("r1"), destination=DST, evaluated_at=NOW, max_age=AGE, max_hops=max_hops,
    )


def test_modeled_loop_preserves_both_hops():
    result = run(pair())
    assert result.status == "candidate_loop"
    assert [s.device.device_id for s in result.steps] == ["r1", "fw1", "r1"]
    assert len(result.steps[0].neighbor_evidence) == 2
    assert result.steps[0].route.evidence.pointer == "/routes/0"


def test_destination_observed_is_not_reachability():
    devices = pair()
    devices[1].source_payload["interfaces"].append({"name": "p2", "ip_addresses": [f"{DST}/32"]})
    result = run(devices)
    assert result.status == "destination_observed"
    assert result.steps[-1].reason == "destination_address_observed_not_delivery"


def test_longest_prefix_and_table_filter():
    devices = pair()
    devices[0].source_payload["routes"].extend([
        {"prefix": "0.0.0.0/0", "vrf": "0", "next_hops": []},
        {"prefix": f"{DST}/32", "vrf": "other", "next_hops": []},
    ])
    result = run(devices)
    assert result.steps[0].route.prefix == "203.0.113.0/24"


def test_ambiguous_ecmp_stops():
    devices = pair()
    devices[0].source_payload["routes"][0]["next_hops"].append(
        {"next_hop": "192.0.2.3", "outgoing_interface": "p2"},
    )
    assert run(devices).status == "ambiguous_route"


def test_matching_unknown_table_is_not_assumed():
    devices = pair()
    del devices[0].source_payload["routes"][0]["vrf"]
    assert run(devices).steps[0].reason == "matching_route_has_unknown_table"


def test_stale_route_cannot_drive_path():
    devices = pair()
    devices[0].sections["show ip route"] = EvidenceSection(
        status=EvidenceStatus.OBSERVED, observed_at=NOW - AGE - AGE,
    )
    assert run(devices).steps[0].reason == "route_evidence_not_fresh"


def test_unresolved_next_hop_is_not_blackhole():
    devices = pair()
    devices[0].source_payload["routes"][0]["next_hops"][0]["next_hop"] = "192.0.2.99"
    result = run(devices)
    assert result.status == "insufficient_evidence"
    assert result.steps[0].reason == "next_hop_not_uniquely_observed_on_peer_port"


def test_no_observed_route_is_not_unreachable():
    devices = pair()
    devices[0].source_payload["routes"] = []
    assert run(devices).status == "no_observed_route"


def test_explicit_table_and_hop_bound():
    assert run(pair(), selections=[]).steps[0].reason == "no_explicit_table_selection"
    assert run(pair(), max_hops=1).status == "hop_limit"
    with pytest.raises(ValueError, match="positive"):
        run(pair(), max_hops=0)


@pytest.mark.parametrize("route_type", ["blackhole", "unreachable", "prohibit"])
def test_linux_explicit_discard_route(route_type):
    snapshot = {"schema_version": 1, "sections": {
        "links": {"status": "ok", "collected_at": NOW.isoformat(), "data": []},
        "routes_v4": {"status": "ok", "collected_at": NOW.isoformat(), "data": [
            {"dst": "203.0.113.0/24", "table": 200, "type": route_type},
        ]},
    }}
    envelope = from_linux(snapshot, device_id="linux", scope_id="lab")
    result = trace_candidate(
        [envelope], [], [selection("linux", "200")], start=identity("linux"),
        destination=DST, evaluated_at=NOW, max_age=AGE,
    )
    assert result.status == "explicit_discard_route"
    assert result.steps[0].route.table == "200"


def diagnose(devices, *, selections=None, max_hops=16):
    return diagnose_candidate(
        devices, [binding("r1", "fw1"), binding("fw1", "r1")],
        [selection("r1"), selection("fw1")] if selections is None else selections,
        start=identity("r1"), destination=DST, evaluated_at=NOW, max_age=AGE, max_hops=max_hops,
    )


def test_diagnosis_loop_references_are_attributed_to_each_owner():
    report = diagnose(pair())
    finding = report.findings[0]
    assert finding.code == "CANDIDATE_ROUTING_LOOP"
    assert finding.kind == "candidate_blocker"
    assert finding.step_indices == (0, 1, 2)
    assert {ref.device.device_id for ref in finding.evidence if ref.role == "route"} == {"r1", "fw1"}
    peer_addresses = [ref for ref in finding.evidence if ref.role == "address"]
    assert {(ref.step_index, ref.device.device_id) for ref in peer_addresses} == {(0, "fw1"), (1, "r1")}


def test_diagnosis_missing_route_is_evidence_gap():
    devices = pair()
    devices[0].source_payload["routes"] = []
    finding = diagnose(devices).findings[0]
    assert finding.code == "NO_OBSERVED_ROUTE"
    assert finding.kind == "evidence_gap"
    assert finding.evidence == ()


def test_diagnosis_stale_route_requests_recollection():
    devices = pair()
    devices[0].sections["show ip route"] = EvidenceSection(
        status=EvidenceStatus.OBSERVED, observed_at=NOW - AGE - AGE,
    )
    finding = diagnose(devices).findings[0]
    assert finding.code == "ROUTE_EVIDENCE_NOT_FRESH"
    assert finding.kind == "evidence_gap"


def test_diagnosis_destination_is_observation_only():
    devices = pair()
    devices[1].source_payload["interfaces"].append({"name": "p2", "ip_addresses": [f"{DST}/32"]})
    finding = diagnose(devices).findings[0]
    assert finding.code == "DESTINATION_ADDRESS_OBSERVED"
    assert finding.kind == "observation"
    assert finding.evidence[0].device.device_id == "fw1"


def test_diagnosis_hop_limit_is_not_a_network_failure():
    finding = diagnose(pair(), max_hops=1).findings[0]
    assert finding.kind == "analysis_limit"
    assert finding.code == "ANALYSIS_HOP_LIMIT"


def test_diagnosis_missing_table_requests_explicit_context():
    finding = diagnose(pair(), selections=[]).findings[0]
    assert finding.code == "ROUTING_CONTEXT_REQUIRED"
    assert finding.kind == "evidence_gap"


def test_diagnosis_ambiguous_route_retains_route_reference():
    devices = pair()
    devices[0].source_payload["routes"][0]["next_hops"].append(
        {"next_hop": "192.0.2.3", "outgoing_interface": "p2"},
    )
    finding = diagnose(devices).findings[0]
    assert finding.kind == "evidence_gap"
    assert finding.code == "AMBIGUOUS_ROUTE_SELECTION"
    assert finding.evidence[0].reference.pointer == "/routes/0"


def removal(device="r1", index=0, section="show ip route"):
    return RouteRemoval(
        device=identity(device),
        evidence={"section": section, "pointer": f"/routes/{index}"},
    )


def compare(devices, change):
    return compare_route_removal(
        devices, [binding("r1", "fw1"), binding("fw1", "r1")],
        [selection("r1"), selection("fw1")], change,
        start=identity("r1"), destination=DST, evaluated_at=NOW, max_age=AGE,
    )


def test_what_if_removal_compares_loop_with_no_observed_route_without_mutation():
    devices = pair()
    original = [item.model_dump_json() for item in devices]
    report = compare(devices, removal())
    assert report.before.path.status == "candidate_loop"
    assert report.hypothetical_after.path.status == "no_observed_route"
    assert report.status_changed and report.modeled_path_changed
    assert [item.model_dump_json() for item in devices] == original
    assert report.removed_route.prefix == "203.0.113.0/24"


def test_what_if_unrelated_route_removal_does_not_change_modeled_path():
    devices = pair()
    devices[0].source_payload["routes"].insert(0, {
        "prefix": "198.51.100.0/24", "vrf": "0", "next_hops": [],
    })
    report = compare(devices, removal())
    assert not report.status_changed
    assert not report.modeled_path_changed
    assert report.before.path.steps[0].route.evidence.pointer == "/routes/1"
    assert report.hypothetical_after.path.steps[0].route.evidence.pointer == "/routes/0"


def test_what_if_rejects_unknown_route_or_scope():
    with pytest.raises(ValueError, match="observed normalized route"):
        compare(pair(), removal(index=99))
    with pytest.raises(ValueError, match="one collected device scope"):
        compare(pair(), removal(device="missing"))


def test_what_if_copies_other_devices_and_nested_payloads():
    devices = pair()
    changed, _ = remove_route_copy(devices, removal())
    changed[1].source_payload["interfaces"][0]["name"] = "modified"
    assert devices[1].source_payload["interfaces"][0]["name"] == "p1"


def test_what_if_linux_native_pointer():
    envelope = from_linux({"schema_version": 1, "sections": {
        "routes_v4": {"status": "ok", "collected_at": NOW.isoformat(), "data": [
            {"dst": "203.0.113.0/24", "table": 200, "type": "blackhole"},
        ]},
    }}, device_id="linux", scope_id="lab")
    change = RouteRemoval(device=identity("linux"), evidence={
        "section": "routes_v4", "pointer": "/sections/routes_v4/data/0",
    })
    copies, removed = remove_route_copy([envelope], change)
    assert removed.table == "200"
    assert copies[0].source_payload["sections"]["routes_v4"]["data"] == []
    assert len(envelope.source_payload["sections"]["routes_v4"]["data"]) == 1


def outage(a="r1", b="fw1", port="p1"):
    return LinkFailure(
        a={"device": identity(a), "interface": port},
        b={"device": identity(b), "interface": "p1"},
    )


def compare_outage(devices, change, start="r1"):
    return compare_link_failure(
        devices, [binding("r1", "fw1"), binding("fw1", "r1")],
        [selection("r1"), selection("fw1")], change,
        start=identity(start), destination=DST, evaluated_at=NOW, max_age=AGE,
    )


@pytest.mark.parametrize("start", ["r1", "fw1"])
def test_hypothetical_link_failure_is_bidirectional_and_preserves_input(start):
    devices = pair()
    original = [item.model_dump_json() for item in devices]
    report = compare_outage(devices, outage(), start=start)
    assert report.before.path.status == "candidate_loop"
    assert report.hypothetical_after.path.status == "hypothetical_link_unavailable"
    finding = report.hypothetical_after.findings[0]
    assert finding.code == "HYPOTHETICAL_LINK_UNAVAILABLE"
    assert finding.kind == "analysis_limit"
    assert {ref.device.device_id for ref in finding.evidence} == {"r1", "fw1"}
    assert report.status_changed and report.modeled_path_changed
    assert [item.model_dump_json() for item in devices] == original


def test_hypothetical_link_failure_rejects_unknown_port():
    with pytest.raises(ValueError, match="reciprocal fresh adjacency"):
        compare_outage(pair(), outage(port="unknown"))


def test_hypothetical_link_failure_rejects_stale_adjacency():
    devices = pair()
    devices[0].sections["show cdp neighbors"] = EvidenceSection(
        status=EvidenceStatus.OBSERVED, observed_at=NOW - AGE - AGE,
    )
    with pytest.raises(ValueError, match="reciprocal fresh adjacency"):
        compare_outage(devices, outage())


def test_hypothetical_link_failure_unused_edge_does_not_change_path():
    devices = pair()
    devices[0].source_payload["routes"] = []
    report = compare_outage(devices, outage())
    assert report.hypothetical_after.path.status == "no_observed_route"
    assert not report.status_changed and not report.modeled_path_changed


def test_what_if_next_hop_change_preserves_baseline():
    devices = pair()
    original = [item.model_dump_json() for item in devices]
    change = NextHopChange(
        device=identity("r1"), evidence={"section": "show ip route", "pointer": "/routes/0"},
        address="192.0.2.99", interface="p1",
    )
    report = compare_next_hop_change(
        devices, [binding("r1", "fw1"), binding("fw1", "r1")],
        [selection("r1"), selection("fw1")], change,
        start=identity("r1"), destination=DST, evaluated_at=NOW, max_age=AGE,
    )
    assert report.before.path.status == "candidate_loop"
    assert report.hypothetical_after.path.status == "insufficient_evidence"
    assert report.hypothetical_route.next_hops[0].address == "192.0.2.99"
    assert report.status_changed and report.modeled_path_changed
    assert [item.model_dump_json() for item in devices] == original


@pytest.mark.parametrize("address,interface", [("::1", "p1"), ("192.0.2.99", "missing")])
def test_what_if_next_hop_rejects_invalid_context(address, interface):
    change = NextHopChange(
        device=identity("r1"), evidence={"section": "show ip route", "pointer": "/routes/0"},
        address=address, interface=interface,
    )
    with pytest.raises(ValueError):
        compare_next_hop_change(
            pair(), [binding("r1", "fw1"), binding("fw1", "r1")],
            [selection("r1"), selection("fw1")], change,
            start=identity("r1"), destination=DST, evaluated_at=NOW, max_age=AGE,
        )
