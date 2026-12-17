"""Parse observed LLDP text without opening a session or inferring identity.

Cisco detailed output and the FortiOS 7.0 numeric-index summary are distinct
formats. A neighbor advertisement is a claim, not authenticated identity.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Literal

from nettwin.collect.discovery.identity import canonical_interface_display

Coverage = Literal["parsed", "empty", "partial", "unrecognized", "failed", "unknown"]


@dataclass(frozen=True)
class LldpClaim:
    local_interface: str | None
    local_index: int | None
    chassis_id: str | None
    remote_port: str
    system_name: str | None
    management_addresses: tuple[str, ...] = ()


@dataclass(frozen=True)
class LldpParseResult:
    claims: tuple[LldpClaim, ...]
    coverage: Coverage
    warnings: tuple[str, ...] = ()


_ERROR = re.compile(
    r"^\s*(?:command parse error\b|command fail\b|unknown action\b|"
    r"permission denied\b|%\s*(?:invalid input|incomplete command|ambiguous command))",
    re.IGNORECASE | re.MULTILINE,
)
_MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}|(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}", re.I)
_SUMMARY = re.compile(
    r"^\d+\s+port\s+(?P<index>\d+)\s+mac\s+(?P<mac>\S+)\s+"
    r"chassis\s+(?P<chassis>\S+)\s+port\s+'(?P<port>[^']+)'\s+"
    r"system\s+'(?P<name>[^']*)'\s*$"
)
_NETLINK = re.compile(r"^if=(?P<name>\S+)\s+.*?\bindex=(?P<index>\d+)(?:\s|$)")
_TOTAL = re.compile(r"^Total entries displayed:\s*(\d+)\s*$", re.M)


def _chassis(value: str) -> str:
    if _MAC.fullmatch(value):
        return value.replace(".", "").replace(":", "").lower()
    return value


def _result(
    claims: list[LldpClaim], warnings: list[str], *, empty: bool = False,
) -> LldpParseResult:
    if warnings:
        coverage: Coverage = "partial" if claims else "unrecognized"
    elif claims:
        coverage = "parsed"
    else:
        coverage = "empty" if empty else "unknown"
    return LldpParseResult(tuple(claims), coverage, tuple(warnings))


def parse_cisco_lldp_detail(text: str, *, command_succeeded: bool) -> LldpParseResult:
    """Preserve distinct chassis and management addresses even for equal names."""
    if not command_succeeded or _ERROR.search(text):
        return LldpParseResult((), "failed")
    claims: list[LldpClaim] = []
    warnings: list[str] = []
    blocks = re.split(r"(?m)^\s*-{5,}\s*$", text)
    for block in blocks:
        fields: dict[str, list[str]] = {}
        addresses: list[str] = []
        in_management = False
        for line in block.splitlines():
            line = line.strip()
            if line == "Management Addresses:":
                in_management = True
                continue
            key, sep, value = line.partition(":")
            if not sep:
                continue
            value = value.strip()
            if in_management and key in {"IP", "IPv6"}:
                try:
                    address = str(ip_address(value))
                except ValueError:
                    warnings.append("invalid LLDP management address")
                else:
                    if address not in addresses:
                        addresses.append(address)
                continue
            in_management = False
            if key in {"Local Intf", "Chassis id", "Port id", "System Name"}:
                fields.setdefault(key, []).append(value)
        if not fields:
            continue
        required = ("Local Intf", "Chassis id", "Port id")
        if any(len(fields.get(key, [])) != 1 or not fields[key][0] for key in required):
            warnings.append("incomplete or conflicting Cisco LLDP block")
            continue
        names = fields.get("System Name", [])
        if len(names) > 1:
            warnings.append("conflicting Cisco LLDP system name")
        claims.append(LldpClaim(
            local_interface=canonical_interface_display(fields["Local Intf"][0]),
            local_index=None,
            chassis_id=_chassis(fields["Chassis id"][0]),
            remote_port=fields["Port id"][0],
            system_name=names[0] if len(names) == 1 and names[0] else None,
            management_addresses=tuple(addresses),
        ))
    totals = _TOTAL.findall(text)
    if len(totals) != 1:
        warnings.append("Cisco LLDP total missing or repeated")
    elif int(totals[0]) != len(claims):
        warnings.append("Cisco LLDP total does not match parsed claims")
    return _result(claims, warnings, empty=totals == ["0"])


def parse_fortios_lldp_summary(
    text: str, *, command_succeeded: bool, netlink_text: str = "",
) -> LldpParseResult:
    """Resolve numeric local indices only from a unique observed netlink row.

    Pass netlink text from the same device/scope/capture; this parser cannot
    attest that provenance itself. Empty successful summary differs from
    failure or unknown syntax. The summary has no management address field.
    """
    if not command_succeeded or _ERROR.search(text):
        return LldpParseResult((), "failed")
    index_names: dict[int, set[str]] = {}
    name_indices: dict[str, set[int]] = {}
    if not _ERROR.search(netlink_text):
        for line in netlink_text.splitlines():
            match = _NETLINK.match(line.strip())
            if match:
                name, index = match["name"], int(match["index"])
                index_names.setdefault(index, set()).add(name)
                name_indices.setdefault(name, set()).add(index)

    claims: list[LldpClaim] = []
    warnings: list[str] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        match = _SUMMARY.fullmatch(line.strip())
        if not match:
            warnings.append("unrecognized FortiOS LLDP summary row")
            continue
        index = int(match["index"])
        names = index_names.get(index, set())
        name = next(iter(names)) if len(names) == 1 else None
        if name is None or len(name_indices[name]) != 1:
            name = None
            warnings.append("unresolved or conflicting local interface index")
        claims.append(LldpClaim(
            local_interface=name, local_index=index,
            chassis_id=_chassis(match["chassis"]),
            remote_port=match["port"], system_name=match["name"] or None,
        ))
    return _result(claims, warnings, empty=not text.strip())
