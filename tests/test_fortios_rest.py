"""Synthetic monitor API fixtures, with no live devices or credentials."""
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta

from nettwin.collect.candidate_diagnosis import diagnose_candidate
from nettwin.collect.candidate_path import TableSelection, trace_candidate
from nettwin.collect.digital_twin import Freshness, build_twin
from nettwin.collect.evidence import EvidenceEnvelope, EvidenceStatus
from nettwin.collect.fortios_rest import (
    FORTIOS_REST_IDENTITY,
    FORTIOS_REST_INTERFACES,
    FORTIOS_REST_ROUTES,
    from_fortios_rest,
)
from nettwin.collect.normalized_facts import normalize_facts
from nettwin.collect.scoped_topology import ScopedIdentity
from nettwin.collect.transport import ReadResult, ReadStatus, TransportKind

NOW = datetime(2026, 12, 15, tzinfo=UTC)
SERIAL = "FIXTURE-SERIAL-1"
SCOPE = ScopedIdentity(device_id="fw1", scope_id="lab")
AGE = timedelta(seconds=60)


def payload(resource):
    path, name, results = {
        "identity": (
            "system", "status",
            {"model_name": "FortiGate-VM", "hostname": "fixture-fw"},
        ),
        "interfaces": (
            "system", "interface", {
                "port1": {"name": "port1", "ip": "192.0.2.2", "mask": 30, "link": True},
                "port2": {"name": "port2", "ip": "0.0.0.0", "mask": 0, "link": False},
            },
        ),
        "routes": (
            "router", "ipv4", [
                {"ip_mask": "0.0.0.0/0", "gateway": "192.0.2.1",
                 "interface": "port1", "type": "static", "ip_version": 4},
                {"ip_mask": "192.0.2.0/30", "gateway": "0.0.0.0",
                 "interface": "port1", "type": "connect", "ip_version": 4},
            ],
        ),
    }[resource]
    return {
        "http_method": "GET", "status": "success", "path": path, "name": name,
        "serial": SERIAL, "vdom": "root", "version": "v7.0.2", "build": 234,
        "results": results,
    }


def record(resource, data=None, **changes):
    defaults = {
        "transport": TransportKind.REST_HTTPS,
        "resource_id": resource, "status": ReadStatus.OK,
        "started_at": NOW, "finished_at": NOW,
        "body": json.dumps(payload(resource) if data is None else data).encode(),
        "media_type": "application/json", "http_status": 200,
    }
    return ReadResult(**{**defaults, **changes})


def batch():
    return {resource: record(resource) for resource in ("identity", "interfaces", "routes")}


def envelope(records=None):
    return from_fortios_rest(
        batch() if records is None else records,
        device_id=SCOPE.device_id, scope_id=SCOPE.scope_id,
        expected_serial=SERIAL, expected_vdom="root",
    )


def test_native_sections_and_facts():
    data = envelope()
    assert set(data.sections) == {FORTIOS_REST_IDENTITY, FORTIOS_REST_INTERFACES, FORTIOS_REST_ROUTES}
    assert all(item.status == EvidenceStatus.OBSERVED for item in data.sections.values())
    assert data.source_payload["status"]["serial"] == SERIAL
    assert data.started_at == data.finished_at == NOW
    facts = normalize_facts(data)
    assert [(i.name, i.oper_state) for i in facts.interfaces] == [("port1", "up"), ("port2", "down")]
    assert len(facts.routes) == 2
    assert facts.routes[0].prefix == "0.0.0.0/0"
    assert facts.routes[0].next_hops[0].address == "192.0.2.1"
    assert facts.routes[1].protocol == "connected"
    assert facts.routes[1].next_hops[0].address is None
    assert all(r.table is None for r in facts.routes)
    for fact in (*facts.interfaces, *facts.routes):
        value = data.source_payload
        for part in fact.evidence.pointer.strip("/").split("/"):
            value = value[int(part)] if isinstance(value, list) else value[part]
        pointer = value["source_pointer"]
        native = data.source_payload
        for part in pointer.strip("/").split("/"):
            key = part.replace("~1", "/").replace("~0", "~")
            native = native[int(key)] if isinstance(native, list) else native[key]
        assert isinstance(native, dict)


def test_twin_preserves_native_vdom_and_ip():
    item = build_twin([envelope()], evaluated_at=NOW, max_age=AGE).devices[0]
    assert len(item.addresses) == 1
    address = item.addresses[0]
    assert address.address == "192.0.2.2"
    assert address.prefix_length == 30
    assert address.native_context == "root"
    assert address.evidence.section == FORTIOS_REST_INTERFACES
    assert all(row.status == Freshness.FRESH for row in item.freshness)


def test_no_route_candidate_from_unverified_rest_profile():
    result = trace_candidate(
        [envelope()], [], [TableSelection(device=SCOPE, table="0")],
        start=SCOPE, destination="198.51.100.1", evaluated_at=NOW, max_age=AGE,
    )
    assert result.status == "insufficient_evidence"
    assert result.steps[0].reason == "rest_route_candidate_not_supported"
    report = diagnose_candidate(
        [envelope()], [], [TableSelection(device=SCOPE, table="0")],
        start=SCOPE, destination="198.51.100.1", evaluated_at=NOW, max_age=AGE,
    )
    assert report.findings[0].code == "REST_ROUTE_PROFILE_EXPERIMENTAL"


def test_api_error_inside_http_success_is_failed():
    records = batch()
    value = payload("routes")
    value["status"] = "error"
    records["routes"] = record("routes", value)
    result = envelope(records)
    assert result.sections[FORTIOS_REST_ROUTES].status == EvidenceStatus.FAILED
    assert not normalize_facts(result).routes
    assert normalize_facts(result).interfaces


def test_serial_or_vdom_or_firmware_mismatch_is_not_observed():
    for field, value in (("serial", "OTHER"), ("vdom", "tenant-b"), ("version", "v7.4.8"), ("build", 99)):
        records = batch()
        data = payload("routes")
        data[field] = value
        records["routes"] = record("routes", data)
        result = envelope(records)
        assert result.sections[FORTIOS_REST_ROUTES].status == EvidenceStatus.UNKNOWN
        assert not normalize_facts(result).routes


def test_missing_identity_gates_other_results():
    records = batch()
    del records["identity"]
    result = envelope(records)
    assert result.sections[FORTIOS_REST_IDENTITY].status == EvidenceStatus.MISSING
    assert not normalize_facts(result).interfaces
    assert not normalize_facts(result).routes
    assert result.source_payload["rest_records"]["interfaces"]["response"]


def test_missing_resource_and_transport_failure_are_distinct():
    records = {"identity": record("identity"), "interfaces": record("interfaces", status=ReadStatus.TIMEOUT, body=None)}
    result = envelope(records)
    assert result.sections[FORTIOS_REST_INTERFACES].status == EvidenceStatus.FAILED
    assert result.sections[FORTIOS_REST_ROUTES].status == EvidenceStatus.MISSING


def test_wrong_vendor_identity_gates_other_results():
    data = payload("identity")
    data["results"]["model_name"] = "SomeOtherProduct"
    result = envelope({**batch(), "identity": record("identity", data)})
    assert all(row.status == EvidenceStatus.UNKNOWN for row in result.sections.values())
    assert not normalize_facts(result).interfaces


def test_partial_or_malformed_rows_fail_closed():
    for resource, section in (("interfaces", FORTIOS_REST_INTERFACES), ("routes", FORTIOS_REST_ROUTES)):
        for override in ({"limit_reached": True}, {"matched_count": 3}, {"results": "unexpected"}):
            result = envelope({**batch(), resource: record(resource, {**payload(resource), **override})})
            assert result.sections[section].status == EvidenceStatus.UNKNOWN
            assert not result.source_payload[resource]
    data = payload("interfaces")
    data["results"]["port1"]["q_limited_permission"] = True
    result = envelope({**batch(), "interfaces": record("interfaces", data)})
    assert result.sections[FORTIOS_REST_INTERFACES].status == EvidenceStatus.UNKNOWN


def test_unknown_link_does_not_infer_up_and_invalid_address_rejects():
    data = payload("interfaces")
    del data["results"]["port1"]["link"]
    result = envelope({**batch(), "interfaces": record("interfaces", data)})
    assert normalize_facts(result).interfaces[0].oper_state == "unknown"
    data["results"]["port1"]["mask"] = 33
    result = envelope({**batch(), "interfaces": record("interfaces", data)})
    assert result.sections[FORTIOS_REST_INTERFACES].status == EvidenceStatus.UNKNOWN


def test_ambiguous_raw_json_and_mismatched_resource_rejected():
    records = batch()
    records["interfaces"] = replace(records["interfaces"], body=b'{"status":"success","status":"error"}')
    assert envelope(records).sections[FORTIOS_REST_INTERFACES].status == EvidenceStatus.UNKNOWN
    records["interfaces"] = record("routes")
    assert envelope(records).sections[FORTIOS_REST_INTERFACES].status == EvidenceStatus.UNKNOWN
    records["interfaces"] = record("interfaces", transport=TransportKind.DIRECT_SSH)
    assert envelope(records).sections[FORTIOS_REST_INTERFACES].status == EvidenceStatus.UNKNOWN


def test_capture_time_stale_and_roundtrip():
    records = batch()
    records["interfaces"] = record("interfaces", started_at=NOW - 2 * AGE, finished_at=NOW - 2 * AGE)
    result = envelope(records)
    restored = EvidenceEnvelope.model_validate_json(result.model_dump_json())
    assert restored == result
    twin = build_twin([restored], evaluated_at=NOW, max_age=AGE)
    freshness = {f.section: f.status for f in twin.devices[0].freshness}
    assert freshness[FORTIOS_REST_INTERFACES] == Freshness.STALE


def test_explicit_vrf_and_multiple_route_rows_are_preserved():
    data = payload("routes")
    first = data["results"][0]
    first["vrf"] = 7
    data["results"].append({**first, "gateway": "192.0.2.3"})
    facts = normalize_facts(envelope({**batch(), "routes": record("routes", data)}))
    assert len(facts.routes) == 3
    assert [r.table for r in facts.routes] == ["7", None, "7"]
    assert facts.routes[2].next_hops[0].address == "192.0.2.3"
