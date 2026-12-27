"""Scoped Linux bridge and VLAN inventory; no Ethernet forwarding simulation."""
from __future__ import annotations

from collections import Counter
from itertools import pairwise
from typing import Literal

from pydantic import BaseModel, ConfigDict

from nettwin.collect.evidence import EvidenceEnvelope, EvidenceStatus
from nettwin.collect.normalized_facts import EvidenceRef

_MAX_VID = 4094
_MAX_IFINDEX = 2**31 - 1


class LinuxBridge(BaseModel):
    model_config = ConfigDict(frozen=True)
    interface: str
    ifindex: int
    vlan_filtering: bool | None = None
    vlan_protocol: str | None = None
    default_pvid: int | None = None
    stp_state: int | None = None
    evidence: EvidenceRef


class LinuxBridgePort(BaseModel):
    model_config = ConfigDict(frozen=True)
    interface: str
    ifindex: int
    bridge: str
    state: str | None = None
    evidence: EvidenceRef
    bridge_evidence: EvidenceRef


class LinuxVlanInterface(BaseModel):
    model_config = ConfigDict(frozen=True)
    interface: str
    ifindex: int
    vlan_id: int
    protocol: str | None = None
    lower_interface: str | None = None
    lower_evidence: EvidenceRef | None = None
    evidence: EvidenceRef


class LinuxBridgeVlan(BaseModel):
    """One native VLAN-filter entry or compressed inclusive range."""

    model_config = ConfigDict(frozen=True)
    interface: str
    vlan_start: int
    vlan_end: int
    pvid: bool
    egress_untagged: bool
    unmodeled_flags: tuple[str, ...] = ()
    bridge: str | None = None
    role: Literal["bridge_port", "bridge_device", "unbound"] = "unbound"
    link_evidence: EvidenceRef | None = None
    bridge_evidence: EvidenceRef | None = None
    evidence: EvidenceRef


class LinuxL2Context(BaseModel):
    model_config = ConfigDict(frozen=True)
    bridges: tuple[LinuxBridge, ...]
    ports: tuple[LinuxBridgePort, ...]
    vlan_interfaces: tuple[LinuxVlanInterface, ...]
    bridge_vlans: tuple[LinuxBridgeVlan, ...]
    limitations: tuple[str, ...]


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value and value == value.strip() else None


def _integer(value: object, minimum: int, maximum: int) -> int | None:
    return value if type(value) is int and minimum <= value <= maximum else None


def _boolean(value: object) -> bool | None:
    if type(value) is bool:
        return value
    if type(value) is int and value in (0, 1):
        return bool(value)
    return None


def _protocol(value: object) -> str | None:
    if isinstance(value, str) and value.lower() in ("802.1q", "802.1ad"):
        return value.lower()
    return None


def _vlan_entry(row: dict) -> tuple[int, int, bool, bool, tuple[str, ...]]:
    if set(row) - {"vlan", "vlanEnd", "flags"}:
        raise ValueError("unsupported VLAN entry fields")
    start = _integer(row.get("vlan"), 1, _MAX_VID)
    end = _integer(row.get("vlanEnd", start), 1, _MAX_VID)
    # The iproute2 VLAN emitter omits the flags array when no flags are set.
    # Presence of this supported entry shape, not link mode, is the evidence.
    flags = row.get("flags", [])
    if (
        start is None or end is None or start > end or not isinstance(flags, list)
        or any(_text(flag) is None for flag in flags) or len(set(flags)) != len(flags)
    ):
        raise ValueError("unsupported VLAN entry")
    pvid = "PVID" in flags
    if pvid and start != end:
        raise ValueError("PVID range is ambiguous")
    return start, end, pvid, "Egress Untagged" in flags, tuple(
        flag for flag in flags if flag not in ("PVID", "Egress Untagged")
    )


def linux_l2_context(envelope: EvidenceEnvelope) -> LinuxL2Context:
    """Normalize detailed link rows and bridge VLAN dump independently."""
    if envelope.vendor != "linux":
        raise ValueError("Linux L2 context requires Linux evidence")
    limitations = [
        "scope is a caller-selected namespace observation, not an attested namespace identity",
        "bridge and VLAN inventory is not proof of Ethernet forwarding, isolation or reachability",
        "cross-section interface-name associations are non-atomic and may be stale",
        "OVS, FDB, STP transitions, filtering rules and packet delivery are not evaluated",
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
    indices = Counter(_integer(row.get("ifindex"), 1, _MAX_IFINDEX) for row, _ in link_rows)
    links = {}
    for row, ref in link_rows:
        name = _text(row.get("ifname"))
        index = _integer(row.get("ifindex"), 1, _MAX_IFINDEX)
        if name is None or index is None or names[name] != 1 or indices[index] != 1:
            limitations.append(f"{ref.pointer}: missing or ambiguous link identity")
            continue
        links[name] = (row, index, ref)
    if not any(isinstance(row.get("linkinfo"), dict) for row, _ in link_rows):
        limitations.append("links: detailed link type metadata unavailable; L2 inventory may be unknown")

    bridges = {}
    vlan_interfaces = []
    for name, (row, index, ref) in links.items():
        info = row.get("linkinfo")
        if not isinstance(info, dict):
            continue
        kind, data = info.get("info_kind"), info.get("info_data")
        if kind == "bridge":
            details = data if isinstance(data, dict) else {}
            filtering = _boolean(details.get("vlan_filtering"))
            protocol = _protocol(details.get("vlan_protocol"))
            default_pvid = _integer(details.get("vlan_default_pvid"), 0, _MAX_VID)
            stp = _integer(details.get("stp_state"), 0, 2)
            if any(value is None for value in (filtering, protocol, default_pvid, stp)):
                limitations.append(f"{ref.pointer}: some bridge configuration metadata is unknown")
            bridges[name] = LinuxBridge(
                interface=name, ifindex=index, vlan_filtering=filtering, vlan_protocol=protocol,
                default_pvid=default_pvid, stp_state=stp, evidence=ref,
            )
        elif kind == "vlan":
            vlan_id = _integer(data.get("id"), 0, _MAX_VID) if isinstance(data, dict) else None
            if vlan_id is None:
                limitations.append(f"{ref.pointer}: VLAN interface ID not established")
                continue
            protocol = _protocol(data.get("protocol"))
            parent = _text(row.get("link"))
            lower = links.get(parent) if parent is not None and parent != name else None
            # Never resolve a lower device across a namespace boundary or
            # contradict an explicit lower ifindex; names alone are not global.
            if lower is not None and (
                "link_netnsid" in row or ("link_index" in row and (
                    _integer(row["link_index"], 1, _MAX_IFINDEX) != lower[1]
                ))
            ):
                lower = None
            if lower is None:
                limitations.append(f"{ref.pointer}: local lower interface not established")
            if protocol is None:
                limitations.append(f"{ref.pointer}: VLAN interface protocol unknown")
            vlan_interfaces.append(LinuxVlanInterface(
                interface=name, ifindex=index, vlan_id=vlan_id, protocol=protocol,
                lower_interface=parent if lower is not None else None,
                lower_evidence=lower[2] if lower is not None else None, evidence=ref,
            ))

    ports = {}
    for name, (row, index, ref) in links.items():
        master = _text(row.get("master"))
        if master is None or master not in bridges or master == name:
            continue
        info = row.get("linkinfo")
        if isinstance(info, dict) and info.get("info_slave_kind") not in (None, "bridge"):
            limitations.append(f"{ref.pointer}: conflicting native master type")
            continue
        slave_data = info.get("info_slave_data") if isinstance(info, dict) else None
        state = _text(slave_data.get("state")) if isinstance(slave_data, dict) else None
        ports[name] = LinuxBridgePort(
            interface=name, ifindex=index, bridge=master, state=state,
            evidence=ref, bridge_evidence=bridges[master].evidence,
        )

    vlan_rows = list(rows("bridge_vlans"))
    vlan_names = Counter(_text(row.get("ifname")) for row, _ in vlan_rows)
    bridge_vlans = []
    for row, ref in vlan_rows:
        name = _text(row.get("ifname"))
        entries = row.get("vlans")
        if name is None or vlan_names[name] != 1 or not isinstance(entries, list):
            limitations.append(f"{ref.pointer}: invalid or ambiguous VLAN-filter interface")
            continue
        role: Literal["bridge_port", "bridge_device", "unbound"] = "unbound"
        bridge = None
        bridge_ref = None
        link = links.get(name)
        if link is not None and "ifindex" in row and _integer(row["ifindex"], 1, _MAX_IFINDEX) != link[1]:
            link = None
        if link is not None and name in bridges:
            role, bridge, bridge_ref = "bridge_device", name, bridges[name].evidence
        elif link is not None and name in ports:
            role, bridge, bridge_ref = "bridge_port", ports[name].bridge, ports[name].bridge_evidence
        else:
            limitations.append(f"{ref.pointer}: bridge association not established")

        parsed = []
        for index, entry in enumerate(entries):
            entry_ref = EvidenceRef(section="bridge_vlans", pointer=f"{ref.pointer}/vlans/{index}")
            try:
                if not isinstance(entry, dict):
                    raise ValueError("invalid entry")
                start, end, pvid, untagged, unknown = _vlan_entry(entry)
            except (TypeError, ValueError):
                limitations.append(f"{entry_ref.pointer}: malformed VLAN-filter entry")
                continue
            parsed.append(LinuxBridgeVlan(
                interface=name, vlan_start=start, vlan_end=end, pvid=pvid,
                egress_untagged=untagged, unmodeled_flags=unknown,
                bridge=bridge, role=role, link_evidence=link[2] if link is not None else None,
                bridge_evidence=bridge_ref, evidence=entry_ref,
            ))
            if unknown:
                limitations.append(f"{entry_ref.pointer}: unmodeled VLAN flags")
        # Conflicting same-interface range/PVID observations are ambiguous.
        # Do not expand ranges into individual VLANs or silently select a row.
        ordered = sorted(parsed, key=lambda value: value.vlan_start)
        if sum(item.pvid for item in ordered) > 1 or any(
            a.vlan_end >= b.vlan_start for a, b in pairwise(ordered)
        ):
            limitations.append(f"{ref.pointer}: overlapping VLAN ranges or multiple PVIDs")
            continue
        bridge_vlans.extend(parsed)
    return LinuxL2Context(
        bridges=tuple(bridges.values()), ports=tuple(ports.values()),
        vlan_interfaces=tuple(vlan_interfaces), bridge_vlans=tuple(bridge_vlans),
        limitations=tuple(limitations),
    )
