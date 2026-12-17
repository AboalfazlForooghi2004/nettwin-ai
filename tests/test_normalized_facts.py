"""Offline normalization with conservative coverage and row provenance."""
from datetime import UTC, datetime

from nettwin.collect.cisco_ios import CommandResult, DeviceObservations
from nettwin.collect.evidence import (
    EvidenceStatus,
    FortiosCommandRecord,
    from_cisco,
    from_fortios_commands,
    from_linux,
)
from nettwin.collect.fortios import CMD_INTERFACE, CMD_ROUTES, CMD_STATUS
from nettwin.collect.normalized_facts import normalize_facts


def test_linux_scope_tables_and_ecmp_are_preserved():
    envelope = from_linux({
        "schema_version": 1,
        "sections": {
            "links": {"status": "ok", "data": [{"ifname": "eth0", "operstate": "UP"}]},
            "routes_v4": {"status": "ok", "data": [
                {"dst": "default", "table": 200, "nexthops": [
                    {"gateway": "192.0.2.1", "dev": "eth0"},
                    {"gateway": "192.0.2.2", "dev": "eth1"},
                ]},
                {"dst": "198.51.100.0/24", "table": 100},
            ]},
            "routes_v6": {"status": "error", "data": [{"dst": "default"}]},
        },
    }, device_id="linux-a", scope_id="ns-blue")
    facts = normalize_facts(envelope)
    assert facts.scope_id == "ns-blue"
    assert facts.interfaces[0].oper_state == "up"
    assert facts.routes[0].prefix == "0.0.0.0/0"
    assert facts.routes[0].table == "200"
    assert len(facts.routes[0].next_hops) == 2
    assert facts.routes[0].evidence.pointer == "/sections/routes_v4/data/0"
    assert facts.routes[1].table == "100"
    assert len(facts.routes) == 2
    assert "routes_v6: not observed" in facts.limitations


def test_cisco_keeps_all_hops_and_does_not_invent_table():
    obs = DeviceObservations(
        host="192.0.2.3", device_id="r1", collected_at="", status="ok",
        commands=[CommandResult("show ip route", "ok", "route output")],
        routes=[{"prefix": "203.0.113.0/24", "protocol": "ospf", "next_hops": [
            {"next_hop": "192.0.2.1", "outgoing_interface": "Gi0/1"},
            {"next_hop": "192.0.2.2", "outgoing_interface": "Gi0/2"},
        ]}],
    )
    facts = normalize_facts(from_cisco(obs, device_id="r1", scope_id="lab"))
    assert facts.routes[0].table is None
    assert len(facts.routes[0].next_hops) == 2
    assert facts.routes[0].evidence.pointer == "/routes/0"
    assert facts.interfaces == ()


def test_fortios_explicit_provenance_and_failed_command():
    stamp = datetime(2026, 1, 1, tzinfo=UTC)
    envelope = from_fortios_commands("192.0.2.4", [
        FortiosCommandRecord(command=CMD_STATUS, status="ok", observed_at=stamp,
                             output="Version: FortiGate-100F v7.4.4,build2662\n"),
        FortiosCommandRecord(command=CMD_INTERFACE, status="timeout"),
        FortiosCommandRecord(command=CMD_ROUTES, status="ok", output=(
            "Codes: K - kernel\nRouting table for VRF=0\n"
            "S       10.99.0.0/16 [10/0] via 192.0.2.1, port1\n"
        )),
    ], device_id="fw1", scope_id="root")
    assert envelope.sections[CMD_STATUS].observed_at == stamp
    assert envelope.sections[CMD_INTERFACE].status == EvidenceStatus.FAILED
    assert len(envelope.source_payload["command_records"]) == 3
    facts = normalize_facts(envelope)
    assert facts.interfaces == ()
    assert facts.routes[0].prefix == "10.99.0.0/16"
    assert facts.routes[0].evidence.pointer == "/routes/0"


def test_duplicate_fortios_records_not_parsed_as_success():
    row = FortiosCommandRecord(command=CMD_ROUTES, status="ok", output="route")
    evidence = from_fortios_commands("192.0.2.4", [row, row], device_id="fw1", scope_id="root")
    assert evidence.sections[CMD_ROUTES].status == EvidenceStatus.UNKNOWN
    assert normalize_facts(evidence).routes == ()
