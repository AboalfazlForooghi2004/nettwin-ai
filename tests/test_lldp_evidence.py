"""Sanitized fixtures for the observed Cisco and FortiOS 7.0 formats."""
from nettwin.collect.fortios_parsers import parse_system_interface
from nettwin.collect.lldp_evidence import (
    parse_cisco_lldp_detail,
    parse_fortios_lldp_summary,
)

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
FORTI = "1 port 4 mac 02:00:00:00:00:10 chassis 02:00:00:00:00:11 port 'Et0/1' system 'router.example'"
NETLINK = "if=port2 family=00 type=1 index=4 mtu=1500 link=0 master=0"


def test_same_hostname_different_chassis():
    result = parse_cisco_lldp_detail(CISCO, command_succeeded=True)
    assert result.coverage == "parsed"
    a, b = result.claims
    assert a.system_name == b.system_name
    assert a.chassis_id != b.chassis_id
    assert a.management_addresses == ("192.0.2.2",)
    assert b.management_addresses == ("192.0.2.6",)
    assert a.local_interface == "Ethernet0/0"
    assert b.local_interface == "Ethernet0/1"


def test_cisco_truncated_table_is_partial():
    result = parse_cisco_lldp_detail(CISCO.replace("displayed: 2", "displayed: 3"), command_succeeded=True)
    assert result.coverage == "partial"
    assert len(result.claims) == 2


def test_cisco_confirmed_empty_and_failure():
    assert parse_cisco_lldp_detail("Total entries displayed: 0", command_succeeded=True).coverage == "empty"
    assert parse_cisco_lldp_detail("", command_succeeded=True).coverage == "unrecognized"
    assert parse_cisco_lldp_detail("% Invalid input detected", command_succeeded=True).coverage == "failed"


def test_forti_index_mapping():
    result = parse_fortios_lldp_summary(FORTI, command_succeeded=True, netlink_text=NETLINK)
    assert result.coverage == "parsed"
    claim, = result.claims
    assert claim.local_index == 4
    assert claim.local_interface == "port2"
    assert claim.remote_port == "Et0/1"
    assert claim.chassis_id == "020000000011"
    assert not claim.management_addresses


def test_forti_no_mapping_no_guessed_port():
    result = parse_fortios_lldp_summary(FORTI, command_succeeded=True)
    assert result.coverage == "partial"
    assert result.claims[0].local_interface is None


def test_forti_conflicting_index_mapping():
    result = parse_fortios_lldp_summary(
        FORTI, command_succeeded=True,
        netlink_text=NETLINK + "\n" + NETLINK.replace("port2", "port3"),
    )
    assert result.coverage == "partial"
    assert result.claims[0].local_interface is None


def test_forti_same_name_multiple_indices():
    result = parse_fortios_lldp_summary(
        FORTI, command_succeeded=True,
        netlink_text=NETLINK + "\n" + NETLINK.replace("index=4", "index=5"),
    )
    assert result.coverage == "partial"
    assert result.claims[0].local_interface is None


def test_forti_empty_error_and_unknown_are_distinct():
    assert parse_fortios_lldp_summary("", command_succeeded=True).coverage == "empty"
    assert parse_fortios_lldp_summary("", command_succeeded=False).coverage == "failed"
    assert parse_fortios_lldp_summary("Command fail. Return code -61", command_succeeded=True).coverage == "failed"
    assert parse_fortios_lldp_summary("unexpected format", command_succeeded=True).coverage == "unrecognized"


def test_forti_inline_interface_fields():
    text = """== [ port2 ]
name: port2   mode: static    ip: 192.0.2.2 255.255.255.252   status: up    type: physical   src-check: enable
== [ port3 ]
name: port3   mode: dhcp    ip: 0.0.0.0 0.0.0.0   status: down    type: physical
"""
    interfaces, warnings = parse_system_interface(text)
    assert not warnings
    first, second = interfaces
    assert first.name == "port2"
    assert first.ip_addresses == ["192.0.2.2/30"]
    assert first.admin_state == "up"
    assert first.mode == "static"
    assert first.iface_type == "physical"
    assert second.name == "port3"
    assert not second.ip_addresses
    assert second.admin_state == "down"
