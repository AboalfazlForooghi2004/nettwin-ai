"""Offline Open_vSwitch database inventory and scoped UUID references.

An OVS database is not a Linux namespace. These observations do not establish
kernel interface identity, flow-table behavior, forwarding or delivery.
"""
from __future__ import annotations

from collections import Counter
from copy import deepcopy
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

from nettwin.collect.evidence import EvidenceStatus
from nettwin.collect.normalized_facts import EvidenceRef
from nettwin.collect.ovs_topology import PatchPair, patch_pairs
from nettwin.collect.ovs_tunnels import TunnelOptions, interpret_options
from nettwin.ovs_snapshot import valid_ovs_tables

_MODES = {"access", "trunk", "native-tagged", "native-untagged", "dot1q-tunnel"}


class OvsEvidence(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    schema_version: Literal[1] = 1
    device_id: str = Field(min_length=1)
    database_scope_id: str = Field(min_length=1)
    status: EvidenceStatus
    observed_at: AwareDatetime | None = None
    source_payload: dict[str, Any] = Field(repr=False)

    @field_validator("device_id", "database_scope_id")
    @classmethod
    def canonical_identity(cls, value: str) -> str:
        if not value.strip() or value != value.strip():
            raise ValueError("canonical device and database scope required")
        return value


class OvsBridge(BaseModel):
    model_config = ConfigDict(frozen=True)
    uuid: str
    name: str
    datapath_type: str
    port_ids: tuple[str, ...]
    evidence: EvidenceRef


class OvsPort(BaseModel):
    model_config = ConfigDict(frozen=True)
    uuid: str
    name: str
    interface_ids: tuple[str, ...]
    vlan_mode: str | None = None
    schema_default_mode: Literal["access", "trunk"] | None = None
    tag: int | None = None
    trunks: tuple[int, ...]
    cvlans: tuple[int, ...]
    evidence: EvidenceRef


class OvsInterface(BaseModel):
    model_config = ConfigDict(frozen=True)
    uuid: str
    name: str
    interface_type: str  # empty is the reported OVS default system interface type
    ofport: int | None = None
    admin_state: Literal["up", "down"] | None = None
    link_state: Literal["up", "down"] | None = None
    evidence: EvidenceRef
    patch_peer: str | None = None
    tunnel: TunnelOptions | None = None


class OvsRelation(BaseModel):
    model_config = ConfigDict(frozen=True)
    parent_uuid: str
    child_uuid: str
    parent_evidence: EvidenceRef
    child_evidence: EvidenceRef


class OvsDatabaseContext(BaseModel):
    model_config = ConfigDict(frozen=True)
    root_uuid: str | None = None
    ovs_version: str | None = None
    root_evidence: EvidenceRef | None = None
    root_bridge_ids: tuple[str, ...] = ()
    bridges: tuple[OvsBridge, ...]
    ports: tuple[OvsPort, ...]
    interfaces: tuple[OvsInterface, ...]
    bridge_ports: tuple[OvsRelation, ...]
    port_interfaces: tuple[OvsRelation, ...]
    limitations: tuple[str, ...]
    patch_connections: tuple[PatchPair, ...] = ()


def _timestamp(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        result = datetime.fromisoformat(value)
    except ValueError:
        return None
    return result if result.utcoffset() is not None else None


def from_ovs_snapshot(snapshot: dict, *, device_id: str, database_scope_id: str) -> OvsEvidence:
    """Admit only the explicit OVSDB snapshot profile, not Linux snapshots."""
    if (
        type(snapshot.get("schema_version")) is not int or snapshot["schema_version"] != 1
        or snapshot.get("scope") != "ovs-database" or snapshot.get("source") != "ovsdb_open_vswitch"
    ):
        raise ValueError("unsupported OVSDB snapshot profile")
    status = snapshot.get("status")
    start, end = _timestamp(snapshot.get("started_at")), _timestamp(snapshot.get("finished_at"))
    interval_valid = start is not None and end is not None and start <= end
    if status == "ok" and valid_ovs_tables(snapshot.get("tables")):
        coverage = EvidenceStatus.OBSERVED
    elif status in ("unavailable", "timeout", "error", "too_large"):
        coverage = EvidenceStatus.FAILED
    else:
        coverage = EvidenceStatus.UNKNOWN
    return OvsEvidence(
        device_id=device_id, database_scope_id=database_scope_id, status=coverage,
        observed_at=start if coverage == EvidenceStatus.OBSERVED and interval_valid else None,
        source_payload=deepcopy(snapshot),
    )


def _uuid(value: object) -> str:
    if not isinstance(value, list) or len(value) != 2 or value[0] != "uuid" or not isinstance(value[1], str):
        raise ValueError("invalid OVSDB UUID atom")
    parsed = str(UUID(value[1]))
    if parsed != value[1].lower():
        raise ValueError("noncanonical OVSDB UUID atom")
    return parsed


def _set(value, parser, *, maximum: int | None = None) -> tuple:
    if isinstance(value, list) and len(value) == 2 and value[0] == "set":
        values = value[1]
        if not isinstance(values, list):
            raise ValueError("invalid OVSDB set")
    else:
        values = [value]
    if maximum is not None and len(values) > maximum:
        raise ValueError("OVSDB cardinality mismatch")
    parsed = tuple(parser(item) for item in values)
    if len(set(parsed)) != len(parsed):
        raise ValueError("duplicate OVSDB set member")
    return parsed


def _optional(value, parser):
    values = _set(value, parser, maximum=1)
    return values[0] if values else None


def _string(value: object) -> str:
    if not isinstance(value, str) or (value != "" and not value.isprintable()):
        raise ValueError("invalid OVSDB string")
    return value


def _name(value: object) -> str:
    result = _string(value)
    if not result.strip() or result != result.strip():
        raise ValueError("invalid OVSDB name")
    return result


def _vid(value: object) -> int:
    if type(value) is not int or not 0 <= value <= 4095:
        raise ValueError("invalid VLAN number")
    return value


def _ofport(value: object) -> int:
    if type(value) is not int or not -1 <= value <= 65534:
        raise ValueError("invalid reported OpenFlow port")
    return value


def _mode(value: object) -> str:
    if not isinstance(value, str) or value not in _MODES:
        raise ValueError("unsupported VLAN mode")
    return value


def _state(value: object) -> str:
    if not isinstance(value, str) or value not in ("up", "down"):
        raise ValueError("unsupported reported interface state")
    return value


def _bridge(row, ref) -> OvsBridge:
    return OvsBridge(
        uuid=_uuid(row["_uuid"]), name=_name(row["name"]), datapath_type=_string(row["datapath_type"]),
        port_ids=tuple(sorted(_set(row["ports"], _uuid))), evidence=ref,
    )


def _port(row, ref) -> OvsPort:
    mode, tag = _optional(row["vlan_mode"], _mode), _optional(row["tag"], _vid)
    interfaces = tuple(sorted(_set(row["interfaces"], _uuid)))
    if not interfaces:
        raise ValueError("port has no interface references")
    return OvsPort(
        uuid=_uuid(row["_uuid"]), name=_name(row["name"]), interface_ids=interfaces,
        vlan_mode=mode, schema_default_mode=("access" if tag is not None else "trunk") if mode is None else None,
        tag=tag, trunks=tuple(sorted(_set(row["trunks"], _vid, maximum=4096))),
        cvlans=tuple(sorted(_set(row["cvlans"], _vid, maximum=4096))), evidence=ref,
    )


def _interface(row, ref) -> OvsInterface:
    kind = _string(row["type"])
    options = row.get("selected_options", {})
    peer = options.get("peer") if kind == "patch" else None
    return OvsInterface(
        uuid=_uuid(row["_uuid"]), name=_name(row["name"]), interface_type=_string(row["type"]),
        ofport=_optional(row["ofport"], _ofport), admin_state=_optional(row["admin_state"], _state),
        link_state=_optional(row["link_state"], _state), evidence=ref,
        patch_peer=_name(peer) if peer is not None else None,
        tunnel=interpret_options(kind, options) if kind in ("vxlan", "geneve")
        and "selected_options" in row else None,
    )


def _ref(table: str, index: int) -> EvidenceRef:
    return EvidenceRef(section="ovsdb", pointer=f"/tables/{table}/{index}")


def _inventory(rows: list[dict], table: str, parser, limitations: list[str]) -> dict:
    identities = []
    for row in rows:
        try:
            uid = _uuid(row["_uuid"])
        except (ValueError, TypeError):
            uid = None
        try:
            name = _name(row["name"])
        except (ValueError, TypeError):
            name = None
        identities.append((uid, name))
    ids = Counter(uid for uid, _ in identities)
    names = Counter(name for _, name in identities)
    inventory = {}
    for index, (row, (uid, name)) in enumerate(zip(rows, identities, strict=True)):
        ref = _ref(table, index)
        if uid is None or name is None or ids[uid] != 1 or names[name] != 1:
            limitations.append(f"{ref.pointer}: missing or ambiguous row identity")
            continue
        try:
            item = parser(row, ref)
        except (ValueError, TypeError):
            limitations.append(f"{ref.pointer}: malformed or unsupported row")
            continue
        inventory[uid] = item
    return inventory


def _relations(
    parents: dict, children: dict, field: str, raw_rows: list[dict], raw_field: str,
    limitations: list[str],
) -> tuple[OvsRelation, ...]:
    # Count references even in rows whose name or other fields are malformed.
    # If a reference set itself is unreadable, uniqueness is not established.
    try:
        owners = Counter(uid for row in raw_rows for uid in _set(row[raw_field], _uuid))
    except (ValueError, TypeError):
        limitations.append(f"{raw_field}: malformed reference set; ownership not established")
        return ()
    relations = []
    for parent in parents.values():
        for uid in getattr(parent, field):
            if uid not in children or owners[uid] != 1:
                limitations.append(f"{parent.evidence.pointer}: missing or ambiguously owned referenced row")
                continue
            relations.append(OvsRelation(
                parent_uuid=parent.uuid, child_uuid=uid,
                parent_evidence=parent.evidence, child_evidence=children[uid].evidence,
            ))
    return tuple(relations)


def normalize_ovs(evidence: OvsEvidence) -> OvsDatabaseContext:
    """Normalize observed native UUID relationships without guessing link identity."""
    limitations = [
        "database scope and local socket are supplied by the caller, not namespace identity attestation",
        "OVSDB configuration and status are not proof of installed datapath flows or packet delivery",
        "no Linux link, remote tunnel peer, OpenFlow, controller or cross-database relation is inferred",
        "port VLAN fields are inventory; empty sets and schema defaults do not prove forwarding",
    ]
    tables = evidence.source_payload.get("tables")
    if (evidence.status != EvidenceStatus.OBSERVED or evidence.source_payload.get("status") != "ok"
            or not valid_ovs_tables(tables)):
        limitations.append("OVSDB query not observed or unsupported table profile")
        return OvsDatabaseContext(bridges=(), ports=(), interfaces=(), bridge_ports=(), port_interfaces=(),
                                  limitations=tuple(limitations))
    root_uuid = root_version = root_ref = None
    root_bridges = ()
    roots = tables["Open_vSwitch"]
    if len(roots) == 1:
        try:
            root_uuid = _uuid(roots[0]["_uuid"])
            root_version = _optional(roots[0]["ovs_version"], _string)
            root_bridges = tuple(sorted(_set(roots[0]["bridges"], _uuid)))
            root_ref = _ref("Open_vSwitch", 0)
        except (ValueError, TypeError):
            root_uuid = root_version = None
            root_bridges = ()
            limitations.append("Open_vSwitch: malformed root identity or references")
    else:
        limitations.append("Open_vSwitch: one unique root row not established")
    bridges = _inventory(tables["Bridge"], "Bridge", _bridge, limitations)
    ports = _inventory(tables["Port"], "Port", _port, limitations)
    interfaces = _inventory(tables["Interface"], "Interface", _interface, limitations)
    if root_ref is not None and set(root_bridges) != set(bridges):
        limitations.append("Open_vSwitch: root bridge references and valid bridge inventory differ")
    # Count owners across every valid bridge, including unrooted observations;
    # then admit a relation only if its parent is referenced by the root.
    all_bridge_ports = _relations(bridges, ports, "port_ids", tables["Bridge"], "ports", limitations)
    bridge_ports = tuple(rel for rel in all_bridge_ports if rel.parent_uuid in root_bridges)
    if any(uid not in root_bridges for uid in bridges):
        limitations.append("Bridge: unrooted rows do not establish root-to-port associations")
    port_interfaces = _relations(ports, interfaces, "interface_ids", tables["Port"], "interfaces", limitations)
    for port in ports.values():
        mode = port.vlan_mode or port.schema_default_mode
        if (mode == "access" and (port.tag is None or port.trunks)) or (mode == "trunk" and port.tag is not None):
            limitations.append(f"{port.evidence.pointer}: reported access/trunk fields conflict")
    context = OvsDatabaseContext(
        root_uuid=root_uuid, ovs_version=root_version, root_evidence=root_ref, root_bridge_ids=root_bridges,
        bridges=tuple(bridges[key] for key in sorted(bridges)), ports=tuple(ports[key] for key in sorted(ports)),
        interfaces=tuple(interfaces[key] for key in sorted(interfaces)), bridge_ports=bridge_ports,
        port_interfaces=port_interfaces, limitations=tuple(limitations),
    )
    peers = {item.uuid: item.patch_peer for item in context.interfaces if item.patch_peer is not None}
    return context.model_copy(update={"patch_connections": patch_pairs(context, peers)})
