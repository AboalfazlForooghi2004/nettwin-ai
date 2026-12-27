"""Synthetic Linux bridge/VLAN observations; no privileges or live network required."""
import json
import subprocess
import unittest
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from nettwin.collect.digital_twin import Freshness, build_twin
from nettwin.collect.evidence import EvidenceEnvelope, EvidenceStatus, from_linux
from nettwin.collect.linux_l2 import linux_l2_context
from nettwin.linux_snapshot import COMMANDS, collect_snapshot
from nettwin.snapshot_diff import compare_snapshots

NOW = datetime(2026, 12, 16, tzinfo=UTC)
AGE = timedelta(seconds=60)


def link(name, index, **extra):
    return {"ifname": name, "ifindex": index, **extra}


def bridge(name="br0", index=10, **extra):
    return link(name, index, linkinfo={"info_kind": "bridge", "info_data": {
        "vlan_filtering": 1, "vlan_protocol": "802.1Q", "vlan_default_pvid": 0, "stp_state": 0,
        **extra,
    }})


def vlan(name="eth0.120", index=14, **extra):
    return link(name, index, linkinfo={"info_kind": "vlan", "info_data": {"id": 120, "protocol": "802.1Q"}}, **extra)


def fixture_links():
    return [
        bridge(), link("eth0", 11, master="br0", linkinfo={
            "info_slave_kind": "bridge", "info_slave_data": {"state": "forwarding"},
        }),
        link("eth1", 12, master="br0"), link("unrelated", 13),
        vlan(link="eth0", link_index=11),
        link("ovs-system", 15), link("ovs-port", 16, master="ovs-system"),
    ]


def fixture_vlans():
    return [
        {"ifname": "br0", "vlans": [{"vlan": 120}]},
        {"ifname": "eth0", "vlans": [
            {"vlan": 120, "flags": ["PVID", "Egress Untagged"]},
            {"vlan": 130, "vlanEnd": 139},
        ]},
        {"ifname": "eth1", "vlans": [{"vlan": 120, "flags": []}]},
    ]


def record(data, status="ok"):
    return {"status": status, "collected_at": NOW.isoformat(), "data": data}


def snapshot(*, links=None, vlans=None, **section_overrides):
    sections = {name: record({"nftables": []} if name == "nftables" else []) for name in COMMANDS}
    sections["links"] = record(fixture_links() if links is None else links)
    sections["bridge_vlans"] = record(fixture_vlans() if vlans is None else vlans)
    sections.update(section_overrides)
    return {"schema_version": 1, "scope": "current-network-namespace", "sections": sections}


def evidence(snap=None, scope="ns-blue"):
    return from_linux(snapshot() if snap is None else snap, device_id="host1", scope_id=scope)


class TestLinuxL2Context(unittest.TestCase):
    def test_bridge_configuration_and_direct_ports(self):
        result = linux_l2_context(evidence())
        assert len(result.bridges) == 1
        br = result.bridges[0]
        assert (br.interface, br.vlan_filtering, br.vlan_protocol, br.default_pvid, br.stp_state) == (
            "br0", True, "802.1q", 0, 0,
        )
        assert [(p.interface, p.bridge, p.state) for p in result.ports] == [
            ("eth0", "br0", "forwarding"), ("eth1", "br0", None),
        ]
        assert result.ports[0].bridge_evidence.pointer == "/sections/links/data/0"
        assert result.ports[0].evidence.pointer == "/sections/links/data/1"

    def test_vlan_interface_is_distinct_from_filter_entries(self):
        result = linux_l2_context(evidence())
        assert len(result.vlan_interfaces) == 1
        v = result.vlan_interfaces[0]
        assert (v.interface, v.vlan_id, v.protocol, v.lower_interface) == ("eth0.120", 120, "802.1q", "eth0")
        assert v.lower_evidence.pointer == "/sections/links/data/1"
        assert all(row.interface != "eth0.120" for row in result.bridge_vlans)

    def test_flag_and_range_provenance(self):
        members = linux_l2_context(evidence()).bridge_vlans
        assert [(m.interface, m.vlan_start, m.vlan_end) for m in members] == [
            ("br0", 120, 120), ("eth0", 120, 120), ("eth0", 130, 139), ("eth1", 120, 120),
        ]
        assert members[0].role == "bridge_device"
        assert members[1].role == "bridge_port" and members[1].bridge == "br0"
        assert members[1].pvid is True and members[1].egress_untagged is True
        assert not members[2].pvid and not members[2].egress_untagged
        assert members[2].evidence.pointer == "/sections/bridge_vlans/data/1/vlans/1"
        assert members[2].link_evidence.pointer == "/sections/links/data/1"
        assert members[2].bridge_evidence.pointer == "/sections/links/data/0"

    def test_do_not_guess_lower_link_across_namespaces_or_indices(self):
        for extra in ({"link": "eth0", "link_netnsid": 2}, {"link": "eth0", "link_index": 99}, {}, {"link": "eth0.120"}):
            with self.subTest(extra=extra):
                result = linux_l2_context(evidence(snapshot(links=[link("eth0", 11), vlan(**extra)], vlans=[])))
                assert result.vlan_interfaces[0].lower_interface is None
                assert result.vlan_interfaces[0].lower_evidence is None

    def test_ambiguous_link_or_conflicting_master_never_binds(self):
        candidates = [
            [bridge(), bridge(index=20), link("eth0", 11, master="br0")],
            [bridge(), link("eth0", 10, master="br0")],
            [bridge(), link("eth0", 11, master="br0", linkinfo={"info_slave_kind": "vrf"})],
        ]
        for links in candidates:
            with self.subTest(links=links):
                result = linux_l2_context(evidence(snapshot(links=links, vlans=fixture_vlans()[1:2])))
                assert not result.ports
                assert all(row.role == "unbound" and row.bridge is None for row in result.bridge_vlans)

    def test_bridge_vlan_dump_retained_without_observed_link_binding(self):
        snap = snapshot()
        snap["sections"]["links"] = record(fixture_links(), status="error")
        result = linux_l2_context(evidence(snap))
        assert not result.bridges and not result.ports and not result.vlan_interfaces
        assert len(result.bridge_vlans) == 4
        assert all(row.role == "unbound" and row.link_evidence is None for row in result.bridge_vlans)

    def test_explicit_mismatching_ifindex_does_not_bind_filter_entry(self):
        rows = [{"ifname": "eth0", "ifindex": 999, "vlans": [{"vlan": 120}]}]
        result = linux_l2_context(evidence(snapshot(vlans=rows)))
        assert len(result.bridge_vlans) == 1
        assert result.bridge_vlans[0].role == "unbound"
        assert result.bridge_vlans[0].link_evidence is None

    def test_duplicate_and_overlapping_vlan_rows_are_ambiguous(self):
        for rows in (
            [{"ifname": "eth0", "vlans": [{"vlan": 120}]}] * 2,
            [{"ifname": "eth0", "vlans": [{"vlan": 120, "vlanEnd": 130}, {"vlan": 125}]}],
            [{"ifname": "eth0", "vlans": [{"vlan": 120, "flags": ["PVID"]},
                                         {"vlan": 130, "flags": ["PVID"]}]}],
        ):
            with self.subTest(rows=rows):
                result = linux_l2_context(evidence(snapshot(vlans=rows)))
                assert not result.bridge_vlans
                assert any("ambiguous" in item or "overlapping" in item for item in result.limitations)

    def test_malformed_entries_do_not_erase_independent_rows(self):
        vlans = [{"ifname": "eth0", "vlans": [
            {"vlan": True}, {"vlan": 0}, {"vlan": 4095}, {"vlan": 130, "vlanEnd": 120},
            {"vlan": 130, "vlanEnd": 139, "flags": ["PVID"]}, {"vlan": 120, "flags": "PVID"},
            {"vlan": 120, "vlan_end": 139}, {"vlan": 120, "flags": ["future-flag"]},
        ]}]
        result = linux_l2_context(evidence(snapshot(vlans=vlans)))
        assert len(result.bridge_vlans) == 1
        assert result.bridge_vlans[0].unmodeled_flags == ("future-flag",)
        assert sum("malformed VLAN-filter entry" in line for line in result.limitations) == 7

    def test_failed_or_missing_vlan_section_is_not_an_empty_filter_table(self):
        for status in ("error", "timeout", "missing"):
            snap = snapshot()
            if status == "missing":
                del snap["sections"]["bridge_vlans"]
            else:
                snap["sections"]["bridge_vlans"] = record(fixture_vlans(), status=status)
            result = linux_l2_context(evidence(snap))
            assert result.bridges and not result.bridge_vlans
            assert "bridge_vlans: not observed" in result.limitations

    def test_bridge_filtering_disabled_or_missing_not_inferred(self):
        snap = snapshot(links=[bridge(vlan_filtering=0), link("br1", 19, linkinfo={"info_kind": "bridge"})], vlans=[])
        result = linux_l2_context(evidence(snap))
        assert result.bridges[0].vlan_filtering is False
        assert result.bridges[1].vlan_filtering is None
        assert result.bridges[1].vlan_protocol is None

    def test_twin_separates_same_vlan_ids_across_namespace_captures(self):
        a, b = evidence(), evidence(scope="ns-red")
        twin = build_twin([b, a], evaluated_at=NOW + 2 * AGE, max_age=AGE)
        assert [d.facts.scope_id for d in twin.devices] == ["ns-blue", "ns-red"]
        for device in twin.devices:
            assert device.linux_l2.bridges[0].interface == "br0"
            assert device.linux_l2.bridge_vlans[1].vlan_start == 120
            assert next(item for item in device.freshness if item.section == "bridge_vlans").status == Freshness.STALE
        decoded = EvidenceEnvelope.model_validate_json(a.model_dump_json())
        assert linux_l2_context(decoded) == linux_l2_context(a)

    def test_non_linux_has_no_l2_context(self):
        envelope = EvidenceEnvelope(vendor="cisco_ios", device_id="r1", scope_id="lab", sections={}, source_payload={})
        twin = build_twin([envelope], evaluated_at=NOW, max_age=AGE)
        assert twin.devices[0].linux_l2 is None
        with self.assertRaises(ValueError):
            linux_l2_context(envelope)

    def test_snapshot_adds_read_only_vlan_dump_and_reports_failure(self):
        def runner(args, **kwargs):
            if args[0] == "bridge":
                return subprocess.CompletedProcess(args, 1, "", "permission denied")
            payload = {"nftables": []} if args[0] == "nft" else []
            return subprocess.CompletedProcess(args, 0, json.dumps(payload), "")

        with patch("nettwin.linux_snapshot.subprocess.run", side_effect=runner) as run:
            snap = collect_snapshot()
        assert COMMANDS["bridge_vlans"] == ("bridge", "-j", "vlan", "show")
        assert [call.args[0] for call in run.call_args_list] == list(COMMANDS.values())
        assert not snap["complete"]
        assert evidence(snap).sections["bridge_vlans"].status == EvidenceStatus.FAILED

    def test_vlan_drift_and_historical_compatibility(self):
        before, after = snapshot(), snapshot()
        after["sections"]["bridge_vlans"]["data"][1]["vlans"].append({"vlan": 200})
        diff = compare_snapshots(before, after)
        assert diff["complete"] and diff["sections"]["bridge_vlans"]["status"] == "changed"
        old = deepcopy(before)
        del old["sections"]["bridge_vlans"]
        diff = compare_snapshots(old, deepcopy(old))
        assert diff["complete"] and not diff["changed"] and "bridge_vlans" not in diff["sections"]
        assert compare_snapshots(old, after)["sections"]["bridge_vlans"]["status"] == "unknown"
