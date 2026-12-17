"""Synthetic scoped Linux routing observations; no namespace or device changes."""
import json
import subprocess
import unittest
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from nettwin.collect.digital_twin import Freshness, build_twin
from nettwin.collect.evidence import EvidenceEnvelope, from_linux
from nettwin.collect.linux_context import linux_routing_context
from nettwin.linux_snapshot import COMMANDS, collect_snapshot

NOW = datetime(2026, 12, 16, tzinfo=UTC)
AGE = timedelta(seconds=60)


def vrf(name, index, table):
    return {
        "ifname": name, "ifindex": index, "operstate": "UP",
        "linkinfo": {"info_kind": "vrf", "info_data": {"table": table}},
    }


def record(data, status="ok", at=NOW):
    return {"status": status, "collected_at": at.isoformat(), "data": data}


def capture(*, links=None, rules_v4=None, rules_v6=None, scope="ns-blue", section_overrides=None):
    sections = {
        "links": record(links if links is not None else [
            vrf("blue", 10, 1001), vrf("red", 11, 1002),
            {"ifname": "eth0", "ifindex": 12, "master": "blue", "operstate": "UP"},
            {"ifname": "eth1", "ifindex": 13, "master": "red", "operstate": "UP"},
            {"ifname": "br0", "ifindex": 14, "linkinfo": {"info_kind": "bridge"}},
            {"ifname": "eth2", "ifindex": 15, "master": "br0"},
        ]),
        "rules_v4": record(rules_v4 if rules_v4 is not None else [
            {"priority": 0, "src": "all", "table": "local"},
            {"priority": 100, "src": "192.0.2.0", "srclen": 24, "dst": "198.51.100.0/24",
             "fwmark": "0x10", "fwmask": "0xff", "iif": "eth0", "table": "1001"},
            {"priority": 100, "src": "all", "fwmark": 32, "table": 1002},
            {"priority": 1000, "src": "all", "l3mdev": None},
            {"priority": 32766, "src": "all", "table": "main"},
        ]),
        "rules_v6": record(rules_v6 if rules_v6 is not None else [
            {"priority": 5, "src": "2001:db8::", "srclen": 64, "dst": "0", "dstlen": 0,
             "not": None, "oif": "eth1", "table": "red-table", "suppress_prefixlen": 64},
        ]),
    }
    sections.update(section_overrides or {})
    return from_linux({"schema_version": 1, "sections": sections}, device_id="host1", scope_id=scope)


class TestLinuxRoutingContext(unittest.TestCase):
    def test_explicit_vrf_and_direct_membership(self):
        context = linux_routing_context(capture())
        assert [(vrf.interface, vrf.table_id) for vrf in context.vrfs] == [("blue", 1001), ("red", 1002)]
        assert [(member.interface, member.vrf, member.table_id) for member in context.memberships] == [
            ("eth0", "blue", 1001), ("eth1", "red", 1002),
        ]
        assert context.memberships[0].evidence.pointer == "/sections/links/data/2"
        assert context.memberships[0].vrf_evidence.pointer == "/sections/links/data/0"

    def test_preserves_rule_order_duplicate_priorities_and_marks(self):
        rules = linux_routing_context(capture()).policy_rules
        assert [rule.priority for rule in rules] == [0, 100, 100, 1000, 32766, 5]
        mark = rules[1]
        assert mark.source_prefix == "192.0.2.0/24"
        assert mark.destination_prefix == "198.51.100.0/24"
        assert (mark.fwmark, mark.fwmask, mark.iif, mark.table) == (16, 255, "eth0", "1001")
        assert mark.evidence.pointer == "/sections/rules_v4/data/1"
        assert rules[2].fwmark == 32 and rules[2].fwmask is None
        assert rules[3].l3mdev is True and rules[3].table is None
        assert rules[4].table == "main"
        assert rules[0].source_prefix == "0.0.0.0/0" and rules[0].destination_prefix is None

    def test_ipv6_split_prefix_inversion_and_suppressor(self):
        rule = linux_routing_context(capture()).policy_rules[-1]
        assert rule.family == 6
        assert rule.source_prefix == "2001:db8::/64" and rule.destination_prefix == "::/0"
        assert rule.inverted is True and rule.oif == "eth1"
        assert rule.suppress_prefixlen == 64 and rule.table == "red-table"
        assert rule.action == "lookup"

    def test_goto_discard_and_unknown_fields_stay_inventory(self):
        context = linux_routing_context(capture(rules_v4=[
            {"priority": 10, "src": "all", "goto": 100},
            {"priority": 20, "src": "192.0.2.1", "action": "blackhole"},
            {"priority": 30, "src": "all", "table": "main", "uid_start": 1, "uid_end": 5},
            {"priority": 40, "src": "all", "table": "main", "nop": None},
        ], rules_v6=[]))
        goto, discard, extra, nop = context.policy_rules
        assert goto.action == "goto" and goto.goto_priority == 100
        assert discard.action == "blackhole" and discard.source_prefix == "192.0.2.1/32"
        assert extra.unmodeled_fields == ("uid_end", "uid_start")
        assert nop.action is None and nop.unmodeled_fields == ("nop",)
        assert any("additional native rule fields" in line for line in context.limitations)

    def test_malformed_rule_rows_are_not_facts(self):
        base = {"priority": 100, "src": "all", "table": "main"}
        variants = [
            {"priority": True}, {"priority": -1}, {"src": "2001:db8::/64"},
            {"src": "192.0.2.0/24", "srclen": 16}, {"src": "0", "srclen": 33},
            {"fwmark": "0x100000000"}, {"fwmark": True}, {"fwmask": "0xff"},
            {"table": "4294967296"}, {"table": False}, {"l3mdev": "yes"},
            {"goto": 200}, {"deleted": True}, {"suppress_prefixlen": 33},
        ]
        context = linux_routing_context(capture(
            rules_v4=[{**base, **variant} for variant in variants] + [base], rules_v6=[],
        ))
        assert len(context.policy_rules) == 1
        assert context.policy_rules[0].evidence.pointer == f"/sections/rules_v4/data/{len(variants)}"
        assert sum("malformed or unsupported policy rule" in line for line in context.limitations) == len(variants)

    def test_ambiguous_link_or_missing_table_does_not_bind(self):
        for links in (
            [vrf("blue", 10, 1001), vrf("blue", 11, 1002), {"ifname": "eth0", "ifindex": 12, "master": "blue"}],
            [vrf("blue", 10, 1001), {"ifname": "eth0", "ifindex": 10, "master": "blue"}],
            [vrf("blue", 10, False), {"ifname": "eth0", "ifindex": 12, "master": "blue"}],
        ):
            with self.subTest(links=links):
                context = linux_routing_context(capture(links=links))
                assert not context.vrfs and not context.memberships

    def test_failed_sections_and_legacy_links_do_not_create_context(self):
        legacy = [{"ifname": "blue", "ifindex": 10}, {"ifname": "eth0", "ifindex": 11, "master": "blue"}]
        context = linux_routing_context(capture(
            links=legacy, rules_v6=[], rules_v4=[],
        ))
        assert not context.vrfs and not context.memberships
        assert any("detailed link type metadata unavailable" in item for item in context.limitations)
        context = linux_routing_context(capture(
            rules_v6=[], section_overrides={
                "links": record([vrf("blue", 10, 1001)], status="error"),
                "rules_v4": record([{"priority": 1, "table": "main"}], status="timeout"),
            },
        ))
        assert not context.vrfs and not context.policy_rules
        assert "links: not observed" in context.limitations
        assert "rules_v4: not observed" in context.limitations

    def test_namespaces_remain_separate_and_freshness_remains_per_section(self):
        a, b = capture(), capture(scope="ns-red", links=[vrf("blue", 10, 2001)])
        twin = build_twin([b, a], evaluated_at=NOW + AGE * 2, max_age=AGE)
        assert [device.facts.scope_id for device in twin.devices] == ["ns-blue", "ns-red"]
        assert twin.devices[0].linux_routing.vrfs[0].table_id == 1001
        assert twin.devices[1].linux_routing.vrfs[0].table_id == 2001
        assert all(next(s for s in d.freshness if s.section == "links").status == Freshness.STALE for d in twin.devices)
        decoded = EvidenceEnvelope.model_validate_json(a.model_dump_json())
        assert linux_routing_context(decoded) == linux_routing_context(a)

    def test_non_linux_twin_has_no_linux_routing_context(self):
        envelope = EvidenceEnvelope(
            vendor="cisco_ios", device_id="r1", scope_id="lab", sections={}, source_payload={},
        )
        twin = build_twin([envelope], evaluated_at=NOW, max_age=AGE)
        assert twin.devices[0].linux_routing is None
        with self.assertRaises(ValueError):
            linux_routing_context(envelope)

    def test_collector_requests_details_with_existing_read_only_section(self):
        def runner(args, **kwargs):
            payload = {"nftables": []} if args[0] == "nft" else []
            return subprocess.CompletedProcess(args, 0, json.dumps(payload), "")

        with patch("nettwin.linux_snapshot.subprocess.run", side_effect=runner) as run:
            result = collect_snapshot()
        assert COMMANDS["links"] == ("ip", "-j", "-d", "link", "show")
        assert [call.args[0] for call in run.call_args_list] == list(COMMANDS.values())
        assert result["complete"] and result["atomic"] is False
        assert result["schema_version"] == 1
