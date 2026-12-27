"""Scoped CDP/LLDP adjacency evidence, without forwarding or liveness inference."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from nettwin.collect.digital_twin import Freshness, build_twin
from nettwin.collect.discovery.identity import canonical_interface_display
from nettwin.collect.evidence import EvidenceEnvelope, EvidenceStatus
from nettwin.collect.lldp_snapshot import (
    CISCO_LLDP_DETAIL,
    FORTIOS_LLDP_SUMMARY,
    FORTIOS_NETLINK,
    LLDP_CAPTURE_FIELD,
)
from nettwin.collect.normalized_facts import EvidenceRef


class ScopedIdentity(BaseModel):
    model_config = ConfigDict(frozen=True)
    device_id: str = Field(min_length=1)
    scope_id: str = Field(min_length=1)


class NeighborBinding(BaseModel):
    """Explicit scoped mapping; detailed LLDP additionally requires a chassis ID."""

    model_config = ConfigDict(frozen=True)
    observer: ScopedIdentity
    reported_name: str = Field(min_length=1)
    target: ScopedIdentity
    reported_chassis_id: str | None = Field(default=None, min_length=1)


class Port(BaseModel):
    model_config = ConfigDict(frozen=True)
    device: ScopedIdentity
    interface: str = Field(min_length=1)


class NeighborClaim(BaseModel):
    model_config = ConfigDict(frozen=True)
    local: Port
    reported_name: str
    reported_port: str
    reported_chassis_id: str | None = None
    remote: Port | None = None
    protocol: Literal["cdp", "lldp"]
    freshness: Freshness
    evidence: EvidenceRef
    status: Literal["resolved", "unresolved", "ambiguous", "invalid"]


class Adjacency(BaseModel):
    model_config = ConfigDict(frozen=True)
    a: Port
    b: Port
    status: Literal["reciprocal_fresh", "reciprocal_unverified_time", "one_sided", "conflicting"]
    claims: tuple[NeighborClaim, ...]


class ScopedTopology(BaseModel):
    model_config = ConfigDict(frozen=True)
    devices: tuple[ScopedIdentity, ...]
    adjacencies: tuple[Adjacency, ...]
    unresolved: tuple[NeighborClaim, ...]
    limitations: tuple[str, ...]


def _identity(device: ScopedIdentity) -> tuple[str, str]:
    return device.device_id, device.scope_id


def _port(port: Port) -> tuple[str, str, str]:
    return (*_identity(port.device), port.interface)


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value.strip() else None


def build_scoped_topology(
    envelopes: list[EvidenceEnvelope], bindings: list[NeighborBinding], *,
    evaluated_at: datetime, max_age: timedelta,
) -> ScopedTopology:
    """Match exact scoped ports and reciprocal claims, never IP equality."""
    twin = build_twin(envelopes, evaluated_at=evaluated_at, max_age=max_age)
    inventory = {
        (d.facts.device_id, d.facts.scope_id): d for d in twin.devices
    }
    names = {
        key: Counter(interface.name for interface in item.facts.interfaces)
        for key, item in inventory.items()
    }

    def matching_interfaces(
        key: tuple[str, str], reported: str, *, detailed: bool,
    ) -> list[str]:
        if not detailed or inventory[key].facts.vendor != "cisco_ios":
            return [reported] * names[key][reported]
        canonical = canonical_interface_display(reported)
        return [
            name for name, count in names[key].items()
            if canonical_interface_display(name) == canonical for _ in range(count)
        ]

    mapping = defaultdict(set)
    for binding in bindings:
        observer = _identity(binding.observer)
        target = _identity(binding.target)
        if observer not in inventory or target not in inventory:
            raise ValueError("neighbor binding refers to an unknown device scope")
        mapping[(*observer, binding.reported_name, binding.reported_chassis_id)].add(target)

    claims = defaultdict(list)
    unresolved = []
    limitations = [
        "operator bindings and device identities are not independently attested",
        "adjacency evidence is not proof of forwarding, liveness or shared VRF",
        "only exact names or canonical Cisco interface aliases are matched",
        "detailed LLDP requires an explicit chassis-qualified binding; names alone are insufficient",
        "unknown or stale evidence is retained but never classified reciprocal_fresh",
        "no links are inferred from IP, route, subnet or device name alone",
    ]
    for envelope in sorted(envelopes, key=lambda e: (e.device_id, e.scope_id)):
        key = (envelope.device_id, envelope.scope_id)
        identity = ScopedIdentity(device_id=key[0], scope_id=key[1])
        if envelope.vendor == "cisco_ios":
            sources = [("show cdp neighbors", "cdp_neighbors", "cdp", False)]
            detailed = CISCO_LLDP_DETAIL
        elif envelope.vendor == "fortigate_fortios":
            sources = [("get system lldp neighbors", "lldp_neighbors", "lldp", False)]
            detailed = FORTIOS_LLDP_SUMMARY
        else:
            limitations.append(f"{key}: no supported neighbor evidence")
            continue
        if detailed in envelope.sections or LLDP_CAPTURE_FIELD in envelope.source_payload:
            sources.append((detailed, LLDP_CAPTURE_FIELD, "lldp", True))

        freshness_by_section = {row.section: row.status for row in inventory[key].freshness}
        for section, field, protocol, is_detailed in sources:
            coverage = envelope.sections.get(section)
            if coverage is None or coverage.status != EvidenceStatus.OBSERVED:
                limitations.append(f"{key}: {section} not observed")
                continue
            freshness = freshness_by_section[section]
            base = f"/{field}"
            rows = envelope.source_payload.get(field)
            if is_detailed:
                if not isinstance(rows, dict):
                    limitations.append(f"{key}: invalid LLDP capture")
                    continue
                parse_coverage = rows.get("coverage")
                if parse_coverage not in ("parsed", "partial", "empty"):
                    limitations.append(f"{key}: LLDP parser coverage unknown")
                    continue
                if parse_coverage == "empty":
                    if rows.get("claims") != []:
                        limitations.append(f"{key}: inconsistent empty LLDP capture")
                    continue
                if parse_coverage == "partial":
                    freshness = Freshness.UNKNOWN
                    limitations.append(f"{key}: partial LLDP capture")
                if (
                    envelope.vendor == "fortigate_fortios"
                    and freshness_by_section.get(FORTIOS_NETLINK) != Freshness.FRESH
                ):
                    freshness = Freshness.UNKNOWN
                    limitations.append(f"{key}: netlink interface mapping not fresh")
                rows = rows.get("claims")
                base += "/claims"
            if not isinstance(rows, list):
                limitations.append(f"{key}: invalid neighbor row container")
                continue
            for index, row in enumerate(rows):
                if not isinstance(row, dict):
                    limitations.append(f"{key}: invalid neighbor row {index}")
                    continue
                local_name = _text(row.get("local_interface"))
                chassis = _text(row.get("chassis_id")) if is_detailed else None
                if is_detailed:
                    reported = _text(row.get("system_name")) or chassis
                    port_name = _text(row.get("remote_port"))
                elif protocol == "cdp":
                    reported = _text(row.get("device_id"))
                    port_name = _text(row.get("port_id"))
                else:
                    reported = _text(row.get("remote_device"))
                    port_name = _text(row.get("remote_interface"))
                if local_name is None or reported is None or port_name is None:
                    limitations.append(f"{key}: incomplete neighbor row {index}")
                    continue
                local_matches = matching_interfaces(key, local_name, detailed=is_detailed)
                local = Port(
                    device=identity,
                    interface=local_matches[0] if len(local_matches) == 1 else local_name,
                )
                targets = (
                    mapping.get((*key, reported, chassis), set())
                    if not is_detailed or chassis else set()
                )
                remote = None
                if len(local_matches) != 1:
                    status = "ambiguous" if len(local_matches) > 1 else "invalid"
                elif not targets:
                    status = "unresolved"
                elif len(targets) != 1:
                    status = "ambiguous"
                else:
                    target = next(iter(targets))
                    remote_matches = matching_interfaces(target, port_name, detailed=is_detailed)
                    if target[0] == key[0] or not remote_matches:
                        status = "invalid"
                    elif len(remote_matches) != 1:
                        status = "ambiguous"
                    else:
                        status = "resolved"
                        remote = Port(
                            device=ScopedIdentity(device_id=target[0], scope_id=target[1]),
                            interface=remote_matches[0],
                        )
                claim = NeighborClaim(
                    local=local, reported_name=reported, reported_port=port_name,
                    reported_chassis_id=chassis, remote=remote, protocol=protocol,
                    freshness=freshness, status=status,
                    evidence=EvidenceRef(section=section, pointer=f"{base}/{index}"),
                )
                if remote is None:
                    unresolved.append(claim)
                    continue
                pair = tuple(sorted((_port(local), _port(remote))))
                claims[pair].append(claim)

    peers = defaultdict(set)
    for first, second in claims:
        peers[first].add(second)
        peers[second].add(first)
    # An unresolved advertisement on an otherwise resolved port is competing
    # evidence, not something to discard when promoting a reciprocal pair.
    uncertain_ports = {_port(claim.local) for claim in unresolved}
    adjacencies = []
    for (first, second), reports in sorted(claims.items()):
        directions = {_port(claim.local) for claim in reports}
        fresh_directions = {
            _port(claim.local) for claim in reports if claim.freshness == Freshness.FRESH
        }
        if (
            len(peers[first]) > 1 or len(peers[second]) > 1
            or first in uncertain_ports or second in uncertain_ports
        ):
            status = "conflicting"
        elif directions != {first, second}:
            status = "one_sided"
        elif fresh_directions == {first, second} and all(
            claim.freshness == Freshness.FRESH for claim in reports
        ):
            status = "reciprocal_fresh"
        else:
            status = "reciprocal_unverified_time"
        adjacencies.append(Adjacency(
            a=Port(device=ScopedIdentity(device_id=first[0], scope_id=first[1]), interface=first[2]),
            b=Port(device=ScopedIdentity(device_id=second[0], scope_id=second[1]), interface=second[2]),
            status=status, claims=tuple(reports),
        ))
    return ScopedTopology(
        devices=tuple(ScopedIdentity(device_id=k[0], scope_id=k[1]) for k in sorted(inventory)),
        adjacencies=tuple(adjacencies), unresolved=tuple(unresolved),
        limitations=tuple(limitations),
    )
