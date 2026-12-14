"""Offline adapters must preserve native evidence and never invent coverage."""
from dataclasses import asdict
from datetime import UTC, datetime

import pytest

from nettwin.collect.cisco_ios import CommandResult, DeviceObservations
from nettwin.collect.evidence import (
    EvidenceEnvelope,
    EvidenceStatus,
    from_cisco,
    from_fortios,
    from_linux,
)
from nettwin.collect.fortios import FortiosObservations
from nettwin.collect.ios_parsers import parse_show_ip_route
from nettwin.collect.normalized_facts import normalize_facts

STAMP = "2026-01-01T00:00:00+00:00"


def test_linux_preserves_tables_and_marks_missing_or_failed():
    snapshot = {
        "schema_version": 1, "started_at": STAMP, "finished_at": STAMP,
        "sections": {
            "routes_v4": {"status": "ok", "collected_at": STAMP,
                          "data": [{"dst": "default", "table": 200}]},
            "nftables": {"status": "error", "error": "permission denied"},
            "rules_v4": {"status": "ok", "data": {}},
        },
    }
    evidence = from_linux(snapshot, device_id="host-a", scope_id="ns-a")
    assert evidence.sections["routes_v4"].status == EvidenceStatus.OBSERVED
    assert evidence.sections["routes_v4"].observed_at == datetime(2026, 1, 1, tzinfo=UTC)
    assert evidence.sections["nftables"].status == EvidenceStatus.FAILED
    assert evidence.sections["rules_v4"].status == EvidenceStatus.UNKNOWN
    assert evidence.sections["routes_v6"].status == EvidenceStatus.MISSING
    assert evidence.source_payload == snapshot
    snapshot["sections"]["routes_v4"]["data"][0]["table"] = 99
    assert evidence.source_payload["sections"]["routes_v4"]["data"][0]["table"] == 200
    assert EvidenceEnvelope.model_validate_json(evidence.model_dump_json()) == evidence


@pytest.mark.parametrize("version", [None, 2, True, "1"])
def test_linux_rejects_unknown_version(version):
    with pytest.raises(ValueError, match="version"):
        from_linux({"schema_version": version, "sections": {}}, device_id="a", scope_id="ns")


def test_naive_time_not_assumed_utc():
    evidence = from_linux({
        "schema_version": 1, "started_at": "2026-01-01T00:00:00",
        "sections": {"links": {"status": "ok", "data": []}},
    }, device_id="a", scope_id="ns")
    assert evidence.started_at is None
    assert evidence.sections["links"].status == EvidenceStatus.OBSERVED
    assert evidence.sections["links"].observed_at is None


def test_cisco_command_provenance_and_duplicates():
    obs = DeviceObservations(host="192.0.2.1", device_id="r1", collected_at=STAMP, status="partial",
        commands=[
            CommandResult("show version", "ok", "Cisco IOS Software"),
            CommandResult("show ip route", "timeout"),
            CommandResult("show cdp neighbors", "ok", ""),
            CommandResult("show ip interface brief", "ok", "first"),
            CommandResult("show ip interface brief", "ok", "second"),
        ])
    evidence = from_cisco(obs, device_id="r1", scope_id="lab")
    assert evidence.sections["show version"].status == EvidenceStatus.OBSERVED
    assert evidence.sections["show ip route"].status == EvidenceStatus.FAILED
    assert evidence.sections["show cdp neighbors"].status == EvidenceStatus.UNKNOWN
    assert evidence.sections["show ip interface brief"].status == EvidenceStatus.UNKNOWN
    assert evidence.sections["show ip ospf neighbor"].status == EvidenceStatus.MISSING
    assert evidence.finished_at is None
    assert evidence.source_payload == obs.to_dict()


def test_fortios_missing_provenance_is_not_complete():
    obs = FortiosObservations(host="192.0.2.2")
    evidence = from_fortios(obs, device_id="fw1", scope_id="vdom-root")
    assert evidence.vendor == "fortigate_fortios"
    assert all(s.status == EvidenceStatus.UNKNOWN for s in evidence.sections.values())
    assert evidence.finished_at is None
    assert evidence.source_payload == obs.to_dict()


def test_explicit_scope_and_identity_required():
    obs = FortiosObservations(host="192.0.2.2", device_id="fw1")
    with pytest.raises(ValueError, match="identity mismatch"):
        from_fortios(obs, device_id="fw2", scope_id="lab")
    with pytest.raises(ValueError, match="canonical"):
        from_fortios(obs, device_id="fw1", scope_id=" ")


@pytest.mark.parametrize("start,end", [
    (None, STAMP),
    ("2026-01-01T00:00:00", STAMP),
    ("2026-01-02T00:00:00+00:00", STAMP),
])
def test_cisco_invalid_capture_interval_remains_unknown(start, end):
    obs = DeviceObservations(
        host="192.0.2.1", device_id="r1", collected_at=STAMP, status="ok",
        commands=[CommandResult("show version", "ok", "Cisco IOS Software",
                                started_at=start, finished_at=end)],
    )
    evidence = from_cisco(obs, device_id="r1", scope_id="lab")
    assert evidence.sections["show version"].observed_at is None


@pytest.mark.parametrize("header,expected", [
    ("Routing Table: BLUE\n", "BLUE"),
    ("", None),
    ("Routing Table: BLUE\nRouting Table: GREEN\n", None),
])
def test_cisco_explicit_single_table_header_only(header, expected):
    output = header + "S    203.0.113.0/24 [1/0] via 192.0.2.1, Ethernet0/1\n"
    parsed, _ = parse_show_ip_route(output)
    assert parsed
    obs = DeviceObservations(
        host="192.0.2.1", device_id="r1", collected_at=STAMP, status="ok",
        commands=[CommandResult("show ip route", "ok", output)],
        routes=[asdict(row) for row in parsed],
    )
    envelope = from_cisco(obs, device_id="r1", scope_id="lab")
    assert normalize_facts(envelope).routes[0].table == expected
    assert "vrf" not in obs.routes[0]
