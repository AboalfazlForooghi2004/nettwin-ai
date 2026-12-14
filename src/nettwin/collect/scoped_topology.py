"""Scoped CDP/LLDP adjacency evidence, without forwarding or liveness inference."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from nettwin.collect.digital_twin import Freshness, build_twin
from nettwin.collect.evidence import EvidenceEnvelope, EvidenceStatus
from nettwin.collect.normalized_facts import EvidenceRef


class ScopedIdentity(BaseModel):
    model_config = ConfigDict(frozen=True)
    device_id: str = Field(min_length=1)
    scope_id: str = Field(min_length=1)


class NeighborBinding(BaseModel):
    """Explicit operator mapping of a reported neighbor name in one scope."""

    model_config = ConfigDict(frozen=True)
    observer: ScopedIdentity
    reported_name: str = Field(min_length=1)
    target: ScopedIdentity


class Port(BaseModel):
    model_config = ConfigDict(frozen=True)
    device: ScopedIdentity
    interface: str = Field(min_length=1)


class NeighborClaim(BaseModel):
    model_config = ConfigDict(frozen=True)
    local: Port
    reported_name: str
    reported_port: str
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
    mapping = defaultdict(set)
    for binding in bindings:
        observer = _identity(binding.observer)
        target = _identity(binding.target)
        if observer not in inventory or target not in inventory:
            raise ValueError("neighbor binding refers to an unknown device scope")
        mapping[(*observer, binding.reported_name)].add(target)

    claims = defaultdict(list)
    unresolved = []
    limitations = [
        "operator bindings and device identities are not independently attested",
        "adjacency evidence is not proof of forwarding, liveness or shared VRF",
        "only exact interface names are matched; aliases require normalization upstream",
        "unknown or stale evidence is retained but never classified reciprocal_fresh",
        "no links are inferred from IP, route, subnet or device name alone",
    ]
    for envelope in sorted(envelopes, key=lambda e: (e.device_id, e.scope_id)):
        key = (envelope.device_id, envelope.scope_id)
        identity = ScopedIdentity(device_id=key[0], scope_id=key[1])
        if envelope.vendor == "cisco_ios":
            section, field, protocol = "show cdp neighbors", "cdp_neighbors", "cdp"
            remote_name, remote_port = "device_id", "port_id"
        elif envelope.vendor == "fortigate_fortios":
            section, field, protocol = "get system lldp neighbors", "lldp_neighbors", "lldp"
            remote_name, remote_port = "remote_device", "remote_interface"
        else:
            limitations.append(f"{key}: no supported neighbor evidence")
            continue
        coverage = envelope.sections.get(section)
        if coverage is None or coverage.status != EvidenceStatus.OBSERVED:
            limitations.append(f"{key}: neighbor section not observed")
            continue
        freshness = next(
            row.status for row in inventory[key].freshness if row.section == section
        )
        rows = envelope.source_payload.get(field)
        if not isinstance(rows, list):
            limitations.append(f"{key}: invalid neighbor row container")
            continue
        for index, row in enumerate(rows):
            if not isinstance(row, dict):
                limitations.append(f"{key}: invalid neighbor row {index}")
                continue
            local_name = _text(row.get("local_interface"))
            reported = _text(row.get(remote_name))
            port_name = _text(row.get(remote_port))
            if local_name is None or reported is None or port_name is None:
                limitations.append(f"{key}: incomplete neighbor row {index}")
                continue
            local = Port(device=identity, interface=local_name)
            targets = mapping.get((*key, reported), set())
            remote = None
            if names[key][local_name] != 1:
                status = "ambiguous" if names[key][local_name] > 1 else "invalid"
            elif not targets:
                status = "unresolved"
            elif len(targets) != 1:
                status = "ambiguous"
            else:
                target = next(iter(targets))
                if target[0] == key[0] or names[target][port_name] != 1:
                    status = "invalid"
                else:
                    status = "resolved"
                    remote = Port(
                        device=ScopedIdentity(device_id=target[0], scope_id=target[1]),
                        interface=port_name,
                    )
            claim = NeighborClaim(
                local=local, reported_name=reported, reported_port=port_name,
                remote=remote, protocol=protocol, freshness=freshness, status=status,
                evidence=EvidenceRef(section=section, pointer=f"/{field}/{index}"),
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
