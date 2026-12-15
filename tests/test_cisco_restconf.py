"""Synthetic IOS XE YANG JSON fixtures, not a live router capture."""
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta

from nettwin.collect.candidate_diagnosis import diagnose_candidate
from nettwin.collect.candidate_path import TableSelection
from nettwin.collect.cisco_restconf import (
    CISCO_RESTCONF_IDENTITY,
    CISCO_RESTCONF_INTERFACES,
    CISCO_RESTCONF_ROUTES,
    from_cisco_restconf,
)
from nettwin.collect.digital_twin import Freshness, build_twin
from nettwin.collect.evidence import EvidenceEnvelope, EvidenceStatus
from nettwin.collect.normalized_facts import normalize_facts
from nettwin.collect.rest_transport import YANG_JSON_MEDIA
from nettwin.collect.scoped_topology import ScopedIdentity
from nettwin.collect.transport import ReadResult, ReadStatus, TransportKind

NOW = datetime(2026, 12, 15, tzinfo=UTC)
AGE = timedelta(seconds=60)
SERIAL = "FIXTURE-XE-SERIAL"
ENDPOINT = ("192.0.2.10", 443)
SCOPE = ScopedIdentity(device_id="xe1", scope_id="lab")
HARDWARE = "Cisco-IOS-XE-device-hardware-oper:device-hardware-data"
INTERFACES = "Cisco-IOS-XE-interfaces-oper:interfaces"
ROUTING = "ietf-routing:routing-state"


def fixture(resource):
    if resource == "identity":
        return {HARDWARE: {"device-hardware": {
            "device-inventory": [
                {"hw-type": "hw-type-chassis", "hw-dev-index": 1,
                 "serial-number": SERIAL, "part-number": "FIXTURE-XE"},
                {"hw-type": "hw-type-cpu", "hw-dev-index": 2, "serial-number": "CPU"},
            ],
            "device-system-data": {"software-version": "IOS XE fixture 17.14.1"},
        }}}
    if resource == "interfaces":
        return {INTERFACES: {"interface": [
            {"name": "GigabitEthernet1", "oper-status": "if-oper-state-ready",
             "ipv4": "192.0.2.10", "ipv4-subnet-mask": "255.255.255.0", "vrf": "Global"},
            {"name": "GigabitEthernet2", "oper-status": "if-oper-state-no-pass",
             "ipv4": "0.0.0.0", "ipv4-subnet-mask": "0.0.0.0"},
            {"name": "GigabitEthernet3", "admin-status": "if-state-up"},
        ]}}
    return {ROUTING: {"routing-instance": [
        {"name": "default", "ribs": {"rib": [
            {"name": "ipv4-default", "address-family": "ietf-routing:ipv4", "routes": {"route": [
                {"destination-prefix": "0.0.0.0/0", "source-protocol": "ietf-routing:static",
                 "next-hop": {"next-hop-address": "192.0.2.1", "outgoing-interface": "GigabitEthernet1"}},
                {"destination-prefix": "198.51.100.0/24", "source-protocol": "ietf-routing:static",
                 "next-hop": {"next-hop-list": {"next-hop": [
                     {"index": 1, "next-hop-address": "192.0.2.2", "outgoing-interface": "GigabitEthernet1"},
                     {"index": 2, "next-hop-address": "192.0.2.3", "outgoing-interface": "GigabitEthernet1"},
                 ]}}},
                {"destination-prefix": "203.0.113.0/24", "next-hop": {"special-next-hop": "blackhole"}},
            ]}},
            {"name": "ipv6-default", "address-family": "ietf-routing:ipv6", "routes": {"route": []}},
        ]}},
        {"name": "blue", "ribs": {"rib": [
            {"name": "ipv4-default", "address-family": "ietf-routing:ipv4", "routes": {"route": [
                {"destination-prefix": "0.0.0.0/0",
                 "next-hop": {"next-hop-address": "192.0.2.4", "outgoing-interface": "GigabitEthernet1"}},
            ]}},
        ]}},
    ]}}


def record(resource, data=None, **changes):
    defaults = {
        "transport": TransportKind.REST_HTTPS, "resource_id": resource,
        "status": ReadStatus.OK, "started_at": NOW, "finished_at": NOW,
        "body": json.dumps(fixture(resource) if data is None else data).encode(),
        "media_type": YANG_JSON_MEDIA, "http_status": 200, "endpoint": ENDPOINT,
    }
    return ReadResult(**{**defaults, **changes})


def batch():
    return {name: record(name) for name in ("identity", "interfaces", "routes")}


def envelope(records=None):
    return from_cisco_restconf(
        batch() if records is None else records, device_id=SCOPE.device_id,
        scope_id=SCOPE.scope_id, expected_serial=SERIAL, expected_host=ENDPOINT[0],
    )


def first_route(data):
    return data[ROUTING]["routing-instance"][0]["ribs"]["rib"][0]["routes"]["route"][0]


def test_native_sections_and_operational_inventory():
    data = envelope()
    assert set(data.sections) == {CISCO_RESTCONF_IDENTITY, CISCO_RESTCONF_INTERFACES, CISCO_RESTCONF_ROUTES}
    assert all(item.status == EvidenceStatus.OBSERVED for item in data.sections.values())
    assert data.source_payload["status"]["serial"] == SERIAL
    facts = normalize_facts(data)
    assert [(i.name, i.oper_state) for i in facts.interfaces] == [
        ("GigabitEthernet1", "up"), ("GigabitEthernet2", "down"), ("GigabitEthernet3", "unknown"),
    ]
    assert len(facts.routes) == 4
    assert {route.table for route in facts.routes} == {"default/ipv4-default", "blue/ipv4-default"}
    assert facts.routes[1].prefix == "198.51.100.0/24"
    assert [hop.address for hop in facts.routes[1].next_hops] == ["192.0.2.2", "192.0.2.3"]
    assert not facts.routes[2].next_hops
    assert data.source_payload["routes"][2]["special_next_hop"] == "blackhole"
    for fact in (*facts.interfaces, *facts.routes):
        value = data.source_payload
        for part in fact.evidence.pointer.strip("/").split("/"):
            value = value[int(part)] if isinstance(value, list) else value[part]
        native = data.source_payload
        for part in value["source_pointer"].strip("/").split("/"):
            native = native[int(part)] if isinstance(native, list) else native[part]
        assert isinstance(native, dict)


def test_twin_preserves_prefix_and_native_vrf():
    twin = build_twin([envelope()], evaluated_at=NOW, max_age=AGE)
    address, = twin.devices[0].addresses
    assert address.address == ENDPOINT[0]
    assert address.prefix_length == 24
    assert address.native_context == "Global"
    assert address.evidence.section == CISCO_RESTCONF_INTERFACES
    assert all(row.status == Freshness.FRESH for row in twin.devices[0].freshness)


def test_route_inventory_is_not_candidate_forwarding():
    report = diagnose_candidate(
        [envelope()], [], [TableSelection(device=SCOPE, table="default/ipv4-default")],
        start=SCOPE, destination="198.51.100.1", evaluated_at=NOW, max_age=AGE,
    )
    assert report.path.status == "insufficient_evidence"
    assert report.findings[0].code == "REST_ROUTE_PROFILE_EXPERIMENTAL"


def test_rejects_mismatched_target_even_with_correct_resource():
    for target in (("192.0.2.11", 443), ("192.0.2.10", 8443), None):
        result = envelope({**batch(), "routes": record("routes", endpoint=target)})
        assert result.sections[CISCO_RESTCONF_ROUTES].status == EvidenceStatus.UNKNOWN
        assert not normalize_facts(result).routes


def test_wrong_or_ambiguous_chassis_gates_other_results():
    for mutate in ("wrong", "multiple"):
        data = fixture("identity")
        items = data[HARDWARE]["device-hardware"]["device-inventory"]
        if mutate == "wrong":
            items[0]["serial-number"] = "OTHER"
        else:
            items.append({"hw-type": "hw-type-chassis", "hw-dev-index": 3, "serial-number": "OTHER"})
        result = envelope({**batch(), "identity": record("identity", data)})
        assert all(row.status == EvidenceStatus.UNKNOWN for row in result.sections.values())
        assert not normalize_facts(result).interfaces


def test_missing_identity_gates_inventory():
    result = envelope({"interfaces": record("interfaces"), "routes": record("routes")})
    assert result.sections[CISCO_RESTCONF_IDENTITY].status == EvidenceStatus.MISSING
    assert not normalize_facts(result).routes
    assert result.source_payload["rest_records"]["routes"]["response"]


def test_transport_failure_and_restconf_error_are_distinct():
    result = envelope({
        **batch(),
        "interfaces": record("interfaces", status=ReadStatus.AUTH_FAILED, body=None),
        "routes": record("routes", {"ietf-restconf:errors": {"error": []}}),
    })
    assert all(result.sections[section].status == EvidenceStatus.FAILED
               for section in (CISCO_RESTCONF_INTERFACES, CISCO_RESTCONF_ROUTES))


def test_wrong_media_or_resource_is_unknown():
    for invalid in (
        record("routes", media_type="application/json"),
        record("interfaces"),
        record("routes", transport=TransportKind.DIRECT_SSH),
    ):
        result = envelope({**batch(), "routes": invalid})
        assert result.sections[CISCO_RESTCONF_ROUTES].status == EvidenceStatus.UNKNOWN


def test_invalid_interface_rows_fail_closed():
    for mutate in ("duplicate", "bad_mask", "wildcard_mask", "missing_mask"):
        data = fixture("interfaces")
        entries = data[INTERFACES]["interface"]
        if mutate == "duplicate":
            entries.append(dict(entries[0]))
        elif mutate == "bad_mask":
            entries[0]["ipv4-subnet-mask"] = "255.0.255.0"
        elif mutate == "wildcard_mask":
            entries[0]["ipv4-subnet-mask"] = "0.0.0.255"
        else:
            del entries[0]["ipv4-subnet-mask"]
        result = envelope({**batch(), "interfaces": record("interfaces", data)})
        assert result.sections[CISCO_RESTCONF_INTERFACES].status == EvidenceStatus.UNKNOWN


def test_qualified_ipv4_augment_and_direct_route():
    data = fixture("routes")
    route = first_route(data)
    route["ietf-ipv4-unicast-routing:destination-prefix"] = route.pop("destination-prefix")
    route["next-hop"] = {"outgoing-interface": "GigabitEthernet1"}
    result = envelope({**batch(), "routes": record("routes", data)})
    first = normalize_facts(result).routes[0]
    assert first.prefix == "0.0.0.0/0"
    assert first.next_hops[0].address is None


def test_mixed_next_hop_choices_and_ambiguous_prefix_are_rejected():
    for mutate in ("mixed", "duplicate_prefix"):
        data = fixture("routes")
        route = first_route(data)
        if mutate == "mixed":
            route["next-hop"]["special-next-hop"] = "blackhole"
        else:
            route["ietf-ipv4-unicast-routing:destination-prefix"] = "192.0.2.0/24"
        result = envelope({**batch(), "routes": record("routes", data)})
        assert result.sections[CISCO_RESTCONF_ROUTES].status == EvidenceStatus.UNKNOWN


def test_unknown_yang_shape_never_creates_empty_observed_table():
    result = envelope({**batch(), "routes": record("routes", {"ietf-routing:routing": {}})})
    assert result.sections[CISCO_RESTCONF_ROUTES].status == EvidenceStatus.UNKNOWN


def test_json_roundtrip_and_freshness():
    records = batch()
    records["interfaces"] = replace(records["interfaces"], started_at=NOW - 2 * AGE, finished_at=NOW - AGE)
    data = envelope(records)
    restored = EvidenceEnvelope.model_validate_json(data.model_dump_json())
    assert restored == data
    twin = build_twin([restored], evaluated_at=NOW, max_age=AGE)
    freshness = {f.section: f.status for f in twin.devices[0].freshness}
    assert freshness[CISCO_RESTCONF_INTERFACES] == Freshness.STALE
