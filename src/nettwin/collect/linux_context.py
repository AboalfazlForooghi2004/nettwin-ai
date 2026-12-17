"""Offline Linux VRF and routing policy database inventory.

These are scoped observations, not an RPDB interpreter or proof of packet
forwarding. No commands are run by this module. Native rows remain authoritative.
"""
from __future__ import annotations

import re
from collections import Counter
from ipaddress import ip_network
from typing import Literal

from pydantic import BaseModel, ConfigDict

from nettwin.collect.evidence import EvidenceEnvelope, EvidenceStatus
from nettwin.collect.normalized_facts import EvidenceRef

_U32 = 2**32 - 1
_DECIMAL = re.compile(r"[0-9]{1,10}")
_HEX = re.compile(r"0[xX][0-9a-fA-F]{1,8}")
_TABLE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*")
_RULE_FIELDS = frozenset({
    "priority", "src", "srclen", "dst", "dstlen", "table", "fwmark", "fwmask",
    "iif", "oif", "l3mdev", "not", "action", "goto", "suppress_prefixlen", "protocol",
})


class LinuxVrfFact(BaseModel):
    model_config = ConfigDict(frozen=True)
    interface: str
    ifindex: int
    table_id: int
    evidence: EvidenceRef


class LinuxVrfMembership(BaseModel):
    """Direct master relation only, not a recursive bridge/VLAN association."""

    model_config = ConfigDict(frozen=True)
    interface: str
    ifindex: int
    vrf: str
    table_id: int
    evidence: EvidenceRef
    vrf_evidence: EvidenceRef


class LinuxPolicyRule(BaseModel):
    """One reported RPDB entry; missing selector fields stay unspecified."""

    model_config = ConfigDict(frozen=True)
    family: Literal[4, 6]
    priority: int
    source_prefix: str | None = None
    destination_prefix: str | None = None
    table: str | None = None
    fwmark: int | None = None
    fwmask: int | None = None
    iif: str | None = None
    oif: str | None = None
    l3mdev: bool | None = None
    inverted: bool | None = None
    action: str | None = None
    goto_priority: int | None = None
    suppress_prefixlen: int | None = None
    protocol: str | None = None
    unmodeled_fields: tuple[str, ...] = ()
    evidence: EvidenceRef


class LinuxRoutingContext(BaseModel):
    model_config = ConfigDict(frozen=True)
    vrfs: tuple[LinuxVrfFact, ...]
    memberships: tuple[LinuxVrfMembership, ...]
    policy_rules: tuple[LinuxPolicyRule, ...]
    limitations: tuple[str, ...]


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value.strip() and value == value.strip() else None


def _integer(value: object, *, minimum: int = 0, maximum: int = _U32) -> int | None:
    if type(value) is int and minimum <= value <= maximum:
        return value
    return None


def _mark(value: object) -> int | None:
    if isinstance(value, str):
        if _HEX.fullmatch(value):
            value = int(value, 16)
        elif _DECIMAL.fullmatch(value):
            value = int(value, 10)
        else:
            return None
    return _integer(value)


def _prefix(row: dict, key: str, family: Literal[4, 6]) -> str | None:
    value = row.get(key)
    length_key = f"{key}len"
    length = row.get(length_key)
    if value is None and key not in row and length_key not in row:
        return None
    if not isinstance(value, str):
        raise ValueError("invalid rule selector")
    if value == "all" and length_key not in row:
        value = "0.0.0.0/0" if family == 4 else "::/0"
    if length_key in row:
        if "/" in value or _integer(length, maximum=32 if family == 4 else 128) is None:
            raise ValueError("invalid rule selector length")
        if value == "0":  # iproute2's native zero-prefix representation
            value = "0.0.0.0" if family == 4 else "::"
        value = f"{value}/{length}"
    network = ip_network(value, strict=True)
    if network.version != family:
        raise ValueError("rule selector address-family mismatch")
    return str(network)


def _flag(row: dict, key: str) -> bool | None:
    if key not in row:
        return None
    value = row[key]
    # iproute2 has presence-only JSON markers (null); preserve explicit bools.
    if value is None:
        return True
    if type(value) is bool:
        return value
    raise ValueError("invalid rule flag")


def _optional(row: dict, name: str, parser):
    if name not in row:
        return None
    value = parser(row[name])
    if value is None:
        raise ValueError("invalid rule field")
    return value


def _table(value: object) -> str | None:
    if _integer(value, minimum=1) is not None:
        return str(value)
    value = _text(value)
    if value is None:
        return None
    if value.isascii() and value.isdecimal():
        parsed = _mark(value)
        return str(parsed) if parsed is not None and parsed > 0 else None
    # Native named tables are not mapped to guessed numerical IDs.
    return value if _TABLE_NAME.fullmatch(value) else None


def _rule(row: dict, ref: EvidenceRef, family: Literal[4, 6]) -> LinuxPolicyRule:
    priority = _integer(row.get("priority"))
    if priority is None or row.get("deleted") is True:
        raise ValueError("invalid or deleted rule")
    table = _optional(row, "table", _table)
    mark = _optional(row, "fwmark", _mark)
    mask = _optional(row, "fwmask", _mark)
    if mask is not None and mark is None:
        raise ValueError("mask without mark")
    l3mdev = _flag(row, "l3mdev")
    action = _optional(row, "action", _text)
    goto = _optional(row, "goto", _integer)
    # The emitter omits action for table lookups; a native table or l3mdev
    # marker supplies that evidence, but unknown extra semantics are not run.
    if goto is not None:
        if action is not None or table is not None or l3mdev is True:
            raise ValueError("ambiguous rule action")
        action = "goto"
    elif (
        action is None and (table is not None or l3mdev is True)
        and not any(key in row for key in ("nat_gateway", "masquerade", "nop"))
    ):
        action = "lookup"
    return LinuxPolicyRule(
        family=family, priority=priority,
        source_prefix=_prefix(row, "src", family), destination_prefix=_prefix(row, "dst", family),
        table=table, fwmark=mark, fwmask=mask,
        iif=_optional(row, "iif", _text), oif=_optional(row, "oif", _text),
        l3mdev=l3mdev, inverted=_flag(row, "not"), action=action, goto_priority=goto,
        suppress_prefixlen=_optional(
            row, "suppress_prefixlen", lambda v: _integer(v, maximum=32 if family == 4 else 128),
        ),
        protocol=_optional(row, "protocol", _text),
        unmodeled_fields=tuple(sorted(set(row) - _RULE_FIELDS)), evidence=ref,
    )


def linux_routing_context(envelope: EvidenceEnvelope) -> LinuxRoutingContext:
    """Derive scoped VRFs/direct memberships and reported policy rule rows."""
    if envelope.vendor != "linux":
        raise ValueError("Linux routing context requires Linux evidence")
    limitations = [
        "scope is the caller-selected namespace observation, not an attested namespace identity",
        "VRF and policy inventory does not select a routing table or evaluate packet forwarding",
        "missing metadata is unknown; native evidence and freshness remain authoritative",
    ]

    def rows(section: str):
        status = envelope.sections.get(section)
        if status is None or status.status != EvidenceStatus.OBSERVED:
            limitations.append(f"{section}: not observed")
            return
        payload = envelope.source_payload.get("sections", {})
        record = payload.get(section) if isinstance(payload, dict) else None
        data = record.get("data") if isinstance(record, dict) else None
        if not isinstance(data, list):
            limitations.append(f"{section}: invalid row container")
            return
        for index, row in enumerate(data):
            ref = EvidenceRef(section=section, pointer=f"/sections/{section}/data/{index}")
            if isinstance(row, dict):
                yield row, ref
            else:
                limitations.append(f"{ref.pointer}: invalid row")

    link_rows = list(rows("links"))
    names = Counter(_text(row.get("ifname")) for row, _ in link_rows)
    indices = Counter(_integer(row.get("ifindex"), minimum=1) for row, _ in link_rows)
    links = {}
    vrfs = {}
    for row, ref in link_rows:
        name = _text(row.get("ifname"))
        index = _integer(row.get("ifindex"), minimum=1)
        if name is None or index is None or names[name] != 1 or indices[index] != 1:
            limitations.append(f"{ref.pointer}: missing or ambiguous link identity")
            continue
        links[name] = (row, index, ref)
        info = row.get("linkinfo")
        if not isinstance(info, dict) or info.get("info_kind") != "vrf":
            continue
        data = info.get("info_data")
        table = _integer(data.get("table"), minimum=1) if isinstance(data, dict) else None
        if table is None:
            limitations.append(f"{ref.pointer}: VRF table ID not established")
            continue
        vrfs[name] = LinuxVrfFact(interface=name, ifindex=index, table_id=table, evidence=ref)
    if not any(isinstance(row.get("linkinfo"), dict) for row, _ in link_rows):
        limitations.append("links: detailed link type metadata unavailable; VRF inventory may be unknown")

    memberships = []
    for name, (row, index, ref) in links.items():
        master = _text(row.get("master"))
        if master is None:
            continue
        if master not in links or master == name:
            limitations.append(f"{ref.pointer}: master link identity not established")
            continue
        if master in vrfs and name not in vrfs:
            vrf = vrfs[master]
            memberships.append(LinuxVrfMembership(
                interface=name, ifindex=index, vrf=master, table_id=vrf.table_id,
                evidence=ref, vrf_evidence=vrf.evidence,
            ))

    rules = []
    for section, family in (("rules_v4", 4), ("rules_v6", 6)):
        for row, ref in rows(section):
            try:
                rule = _rule(row, ref, family)
            except (ValueError, TypeError):
                limitations.append(f"{ref.pointer}: malformed or unsupported policy rule")
                continue
            rules.append(rule)
            if rule.unmodeled_fields:
                limitations.append(f"{ref.pointer}: additional native rule fields not modeled")
    return LinuxRoutingContext(
        vrfs=tuple(vrfs.values()), memberships=tuple(memberships),
        policy_rules=tuple(rules), limitations=tuple(limitations),
    )
