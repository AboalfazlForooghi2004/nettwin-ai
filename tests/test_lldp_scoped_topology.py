"""Offline cross-vendor LLDP snapshots with distinct chassis-qualified links."""
from datetime import UTC, datetime, timedelta

from nettwin.collect.evidence import EvidenceEnvelope, EvidenceSection, EvidenceStatus
from nettwin.collect.lldp_snapshot import (
    CISCO_LLDP_DETAIL,
    FORTIOS_LLDP_SUMMARY,
    LldpCommandEvidence,
    attach_lldp_snapshot,
)
from nettwin.collect.scoped_topology import (
    NeighborBinding,
    ScopedIdentity,
    build_scoped_topology,
)

NOW = datetime(2026, 12, 15, tzinfo=UTC)
AGE = timedelta(seconds=60)
ROUTER_CHASSIS = "020000000011"
FIREWALL_NAME = "FortiGate-VM64-KVM"
CISCO = """------------------------------------------------
Local Intf: Et0/0
Chassis id: 0200.0000.0001
Port id: port2
System Name: FortiGate-VM64-KVM
Management Addresses:
    IP: 192.0.2.2
------------------------------------------------
Local Intf: Et0/1
Chassis id: 0200.0000.0002
Port id: port2
System Name: FortiGate-VM64-KVM
Management Addresses:
    IP: 192.0.2.6
Total entries displayed: 2
"""
NETLINK = "if=port2 family=00 type=1 index=4 mtu=1500 link=0 master=0"


def identity(name):
    return ScopedIdentity(device_id=name, scope_id="lab")


def base(name, vendor, interfaces):
    section = "show ip interface brief" if vendor == "cisco_ios" else "get system interface"
    return EvidenceEnvelope(
        vendor=vendor, device_id=name, scope_id="lab",
        sections={section: EvidenceSection(status=EvidenceStatus.OBSERVED, observed_at=NOW)},
        source_payload={"interfaces": [{"name": port} for port in interfaces], "routes": []},
    )


def capture(output, timestamp=NOW, *, succeeded=True):
    return LldpCommandEvidence(output=output, succeeded=succeeded, observed_at=timestamp)


def router(text=CISCO, *, interfaces=("Ethernet0/0", "Ethernet0/1")):
    return attach_lldp_snapshot(base("r", "cisco_ios", interfaces), capture(text))


def firewall(number, *, netlink_timestamp=NOW, netlink_ok=True):
    summary = (
        "1 port 4 mac 02:00:00:00:00:10 chassis 02:00:00:00:00:11 "
        f"port 'Et0/{number - 1}' system 'router.example'"
    )
    return attach_lldp_snapshot(
        base(f"fw{number}", "fortigate_fortios", ["port2"]),
        capture(summary),
        netlink=capture(NETLINK, netlink_timestamp, succeeded=netlink_ok),
    )


def bindings(*, with_chassis=True):
    result = []
    for i in (1, 2):
        result.extend([
            NeighborBinding(
                observer=identity("r"), target=identity(f"fw{i}"),
                reported_name=FIREWALL_NAME,
                reported_chassis_id=f"02000000000{i}" if with_chassis else None,
            ),
            NeighborBinding(
                observer=identity(f"fw{i}"), target=identity("r"),
                reported_name="router.example",
                reported_chassis_id=ROUTER_CHASSIS if with_chassis else None,
            ),
        ])
    return result


def topology(devices, mappings=None):
    return build_scoped_topology(
        devices, bindings() if mappings is None else mappings, evaluated_at=NOW, max_age=AGE,
    )


def test_two_same_hostname_firewalls_remain_distinct():
    devices = [router(), firewall(1), firewall(2)]
    result = topology(devices)
    assert len(result.adjacencies) == 2
    assert not result.unresolved
    assert {edge.status for edge in result.adjacencies} == {"reciprocal_fresh"}
    assert {
        (edge.a.device.device_id, edge.a.interface, edge.b.device.device_id, edge.b.interface)
        for edge in result.adjacencies
    } == {
        ("fw1", "port2", "r", "Ethernet0/0"),
        ("fw2", "port2", "r", "Ethernet0/1"),
    }
    for edge in result.adjacencies:
        for claim in edge.claims:
            assert claim.protocol == "lldp"
            assert claim.reported_chassis_id
            assert claim.evidence.section in {CISCO_LLDP_DETAIL, FORTIOS_LLDP_SUMMARY}
            envelope = next(d for d in devices if d.device_id == claim.local.device.device_id)
            value = envelope.source_payload
            for part in claim.evidence.pointer.strip("/").split("/"):
                value = value[int(part)] if isinstance(value, list) else value[part]
            assert value["chassis_id"] == claim.reported_chassis_id


def test_name_only_bindings_do_not_resolve_detailed_lldp():
    result = topology([router(), firewall(1), firewall(2)], bindings(with_chassis=False))
    assert not result.adjacencies
    assert len(result.unresolved) == 4


def test_conflicting_chassis_binding_stays_ambiguous():
    mappings = bindings() + [
        NeighborBinding(
            observer=identity("r"), target=identity("fw2"),
            reported_name=FIREWALL_NAME, reported_chassis_id="020000000001",
        ),
    ]
    result = topology([router(), firewall(1), firewall(2)], mappings)
    assert any(claim.status == "ambiguous" for claim in result.unresolved)
    assert not any(
        edge.status == "reciprocal_fresh" and edge.a.device.device_id == "fw1"
        for edge in result.adjacencies
    )


def test_stale_future_or_unknown_netlink_cannot_promote_link():
    for timestamp in (NOW - AGE - AGE, NOW + AGE, None):
        result = topology([router(), firewall(1, netlink_timestamp=timestamp), firewall(2)])
        assert {edge.a.device.device_id: edge.status for edge in result.adjacencies} == {
            "fw1": "reciprocal_unverified_time", "fw2": "reciprocal_fresh",
        }


def test_failed_netlink_does_not_guess_port():
    result = topology([router(), firewall(1, netlink_ok=False), firewall(2)])
    assert {edge.a.device.device_id: edge.status for edge in result.adjacencies} == {
        "fw1": "one_sided", "fw2": "reciprocal_fresh",
    }


def test_partial_cisco_capture_never_promotes_reciprocal_fresh():
    result = topology([router(CISCO.replace("displayed: 2", "displayed: 3")), firewall(1), firewall(2)])
    assert {edge.status for edge in result.adjacencies} == {"reciprocal_unverified_time"}


def test_cisco_alias_collision_is_ambiguous():
    result = topology([router(interfaces=("Et0/0", "Ethernet0/0", "Ethernet0/1")), firewall(1), firewall(2)])
    assert any(claim.status == "ambiguous" for claim in result.unresolved)
    assert not any(
        edge.status == "reciprocal_fresh" and edge.a.device.device_id == "fw1"
        for edge in result.adjacencies
    )


def test_failed_and_empty_capture_preserve_provenance_without_claims():
    original = base("r", "cisco_ios", ["Ethernet0/0"])
    for text, status, coverage in (
        ("% Invalid input detected", EvidenceStatus.FAILED, "failed"),
        ("Total entries displayed: 0", EvidenceStatus.OBSERVED, "empty"),
    ):
        updated = attach_lldp_snapshot(original, capture(text))
        assert updated.sections[CISCO_LLDP_DETAIL].status == status
        assert updated.source_payload["lldp_capture"]["coverage"] == coverage
        assert updated.source_payload["lldp_capture"]["neighbor"]["output"] == text
        assert not updated.source_payload["lldp_capture"]["claims"]
        assert CISCO_LLDP_DETAIL not in original.sections
        assert "lldp_capture" not in original.source_payload


def test_round_trip_envelope_keeps_links():
    devices = [router(), firewall(1), firewall(2)]
    restored = [EvidenceEnvelope.model_validate_json(d.model_dump_json()) for d in devices]
    assert topology(devices) == topology(restored)
