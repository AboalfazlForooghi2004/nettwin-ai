"""Table-scoped candidate path walk, not a packet forwarding simulator."""
from __future__ import annotations

from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from nettwin.collect.cisco_restconf import is_cisco_restconf
from nettwin.collect.digital_twin import Freshness, ScopedDevice, build_twin
from nettwin.collect.evidence import EvidenceEnvelope
from nettwin.collect.fortios_rest import is_fortios_rest
from nettwin.collect.normalized_facts import EvidenceRef, RouteFact
from nettwin.collect.scoped_topology import (
    NeighborBinding,
    NeighborClaim,
    Port,
    ScopedIdentity,
    build_scoped_topology,
)

PathStatus = Literal[
    "destination_observed", "candidate_loop", "explicit_discard_route",
    "no_observed_route", "ambiguous_route", "insufficient_evidence", "hop_limit",
    "hypothetical_link_unavailable",
]


class TableSelection(BaseModel):
    """Caller-selected table, not a policy-routing decision."""

    model_config = ConfigDict(frozen=True)
    device: ScopedIdentity
    table: str = Field(min_length=1)


class LinkFailure(BaseModel):
    """Counterfactual outage of one explicitly identified reciprocal adjacency."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    a: Port
    b: Port


class PathStep(BaseModel):
    model_config = ConfigDict(frozen=True)
    device: ScopedIdentity
    table: str | None = None
    route: RouteFact | None = None
    route_candidates: tuple[RouteFact, ...] = ()
    peer: Port | None = None
    neighbor_evidence: tuple[NeighborClaim, ...] = ()
    address_evidence: tuple[EvidenceRef, ...] = ()
    reason: str


class CandidatePath(BaseModel):
    model_config = ConfigDict(frozen=True)
    destination: str
    status: PathStatus
    steps: tuple[PathStep, ...]
    limitations: tuple[str, ...]


def _fresh(device: ScopedDevice, section: str) -> bool:
    return any(s.section == section and s.status == Freshness.FRESH for s in device.freshness)


def _key(device: ScopedIdentity) -> tuple[str, str]:
    return device.device_id, device.scope_id


def _native_row(envelope: EvidenceEnvelope, route: RouteFact) -> dict:
    """Resolve the internally generated, numeric row pointer conservatively."""
    parts = route.evidence.pointer.split("/")
    try:
        index = int(parts[-1])
        if index < 0:
            return {}
        if envelope.vendor == "linux":
            row = envelope.source_payload["sections"][route.evidence.section]["data"][index]
        else:
            row = envelope.source_payload["routes"][index]
    except (KeyError, IndexError, TypeError, ValueError):
        return {}
    return row if isinstance(row, dict) else {}


def trace_candidate(
    envelopes: list[EvidenceEnvelope], bindings: list[NeighborBinding],
    selections: list[TableSelection], *, start: ScopedIdentity, destination: str,
    evaluated_at: datetime, max_age: timedelta, max_hops: int = 16,
    link_failure: LinkFailure | None = None,
) -> CandidatePath:
    """Walk a single unambiguous modeled next hop; never return reachable/unreachable."""
    dst = ip_address(destination)
    if max_hops < 1:
        raise ValueError("max_hops must be positive")
    twin = build_twin(envelopes, evaluated_at=evaluated_at, max_age=max_age)
    topology = build_scoped_topology(
        envelopes, bindings, evaluated_at=evaluated_at, max_age=max_age,
    )
    if link_failure is not None:
        matching_edges = [
            edge for edge in topology.adjacencies
            if (edge.a == link_failure.a and edge.b == link_failure.b)
            or (edge.a == link_failure.b and edge.b == link_failure.a)
        ]
        if len(matching_edges) != 1 or matching_edges[0].status != "reciprocal_fresh":
            raise ValueError("link failure requires one reciprocal fresh adjacency")
    inventory = {(d.facts.device_id, d.facts.scope_id): d for d in twin.devices}
    native = {(e.device_id, e.scope_id): e for e in envelopes}
    tables = {}
    for selection in selections:
        key = _key(selection.device)
        if key not in inventory or key in tables:
            raise ValueError("table selection must identify a unique collected device scope")
        tables[key] = selection.table
    if _key(start) not in inventory:
        raise ValueError("start device scope not collected")

    steps = []
    visited = set()
    current = start

    def result(status: PathStatus) -> CandidatePath:
        return CandidatePath(destination=str(dst), status=status, steps=tuple(steps), limitations=(
            "candidate walk assumes caller-selected tables and observed normalized rows",
            "policy routing, VRF transitions, FIB installation, metrics, and ECMP selection are not simulated",
            "firewall, NAT, neighbor cache, link liveness and reverse path are not evaluated",
            "fresh evidence does not establish atomicity, parser completeness or actual delivery",
            "a candidate loop or discard observation is not a verified live packet outcome",
        ) + (("hypothetical link outage is an assumption, not an observed state",)
             if link_failure is not None else ()))

    for _ in range(max_hops):
        key = _key(current)
        table = tables.get(key)
        device = inventory[key]

        def stop(
            reason: str, status: PathStatus = "insufficient_evidence", *,
            device_at_step: ScopedIdentity = current, table_at_step: str | None = table, **kwargs,
        ) -> CandidatePath:
            steps.append(PathStep(device=device_at_step, table=table_at_step, reason=reason, **kwargs))
            return result(status)

        if table is None:
            return stop("no_explicit_table_selection")
        if (key, table) in visited:
            return stop("repeated_device_scope_and_table", "candidate_loop")
        visited.add((key, table))
        local = [a for a in device.addresses if a.address == str(dst)
                 and _fresh(device, a.evidence.section)]
        if len(local) == 1:
            return stop("destination_address_observed_not_delivery", "destination_observed",
                        address_evidence=(local[0].evidence,))
        if len(local) > 1:
            return stop("ambiguous_destination_address")

        vendor = device.facts.vendor
        if is_fortios_rest(native[key]) or is_cisco_restconf(native[key]):
            return stop("rest_route_candidate_not_supported")
        if vendor == "linux":
            route_section = "routes_v4" if dst.version == 4 else "routes_v6"
            interface_section = "links"
        elif vendor == "cisco_ios" and dst.version == 4:
            route_section, interface_section = "show ip route", "show ip interface brief"
        elif vendor == "fortigate_fortios" and dst.version == 4:
            route_section, interface_section = "get router info routing-table all", "get system interface"
        else:
            return stop("unsupported_address_family")
        if not _fresh(device, route_section):
            return stop("route_evidence_not_fresh")
        if not _fresh(device, interface_section):
            return stop("interface_evidence_not_fresh")

        candidates = [
            route for route in device.facts.routes
            if route.evidence.section == route_section and dst in ip_network(route.prefix)
        ]
        if any(route.table is None for route in candidates):
            return stop("matching_route_has_unknown_table", route_candidates=tuple(candidates))
        matching = [route for route in candidates if route.table == table]
        if not matching:
            return stop("no_matching_observed_prefix", "no_observed_route")
        longest = max(ip_network(route.prefix).prefixlen for route in matching)
        best = [route for route in matching if ip_network(route.prefix).prefixlen == longest]
        if len(best) != 1:
            return stop("multiple_best_prefix_rows", "ambiguous_route", route_candidates=tuple(best))
        route = best[0]
        raw = _native_row(native[key], route)
        if not raw:
            return stop("native_route_row_unavailable", route=route)
        if vendor == "linux":
            route_type = raw.get("type")
            if route_type in ("blackhole", "unreachable", "prohibit"):
                return stop("explicit_native_discard_route", "explicit_discard_route", route=route)
            if route_type not in (None, "unicast"):
                return stop("unsupported_native_route_type", route=route)
            if any(field in raw for field in ("nhid", "encap", "via", "multipath")):
                return stop("unsupported_native_next_hop_semantics", route=route)
        if len(route.next_hops) != 1:
            return stop("next_hop_not_unique", "ambiguous_route" if route.next_hops else
                        "insufficient_evidence", route=route)
        hop = route.next_hops[0]
        if hop.address is None or hop.interface is None:
            return stop("next_hop_address_or_interface_unknown", route=route)

        local_interfaces = [i for i in device.facts.interfaces if i.name == hop.interface]
        if len(local_interfaces) != 1 or local_interfaces[0].oper_state == "down":
            return stop("local_interface_missing_ambiguous_or_down", route=route)

        port = Port(device=current, interface=hop.interface)
        edges = [edge for edge in topology.adjacencies if port in (edge.a, edge.b)]
        if len(edges) != 1 or edges[0].status != "reciprocal_fresh":
            return stop("adjacency_not_unique_reciprocal_and_fresh", route=route)
        edge = edges[0]
        peer = edge.b if edge.a == port else edge.a
        peer_device = inventory[_key(peer.device)]
        peer_interfaces = [i for i in peer_device.facts.interfaces if i.name == peer.interface]
        if (len(peer_interfaces) != 1 or peer_interfaces[0].oper_state == "down"
                or not _fresh(peer_device, peer_interfaces[0].evidence.section)):
            return stop("peer_interface_not_fresh_or_available", route=route)
        addresses = [a for a in peer_device.addresses
                     if a.interface == peer.interface and a.address == hop.address
                     and _fresh(peer_device, a.evidence.section)]
        if len(addresses) != 1:
            return stop("next_hop_not_uniquely_observed_on_peer_port", route=route,
                        neighbor_evidence=edge.claims)
        if link_failure is not None and (
            (port == link_failure.a and peer == link_failure.b)
            or (port == link_failure.b and peer == link_failure.a)
        ):
            return stop(
                "hypothetical_link_unavailable", "hypothetical_link_unavailable",
                route=route, peer=peer, neighbor_evidence=edge.claims,
                address_evidence=(addresses[0].evidence,),
            )
        steps.append(PathStep(
            device=current, table=table, route=route, peer=peer,
            neighbor_evidence=edge.claims, address_evidence=(addresses[0].evidence,),
            reason="candidate_next_hop_observed",
        ))
        current = peer.device

    return result("hop_limit")
