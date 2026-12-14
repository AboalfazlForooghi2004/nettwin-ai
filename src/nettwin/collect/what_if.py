"""Local counterfactual changes; never modify devices or original evidence."""
from __future__ import annotations

from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network

from pydantic import BaseModel, ConfigDict, Field

from nettwin.collect.candidate_diagnosis import CandidateDiagnosis, diagnose_candidate
from nettwin.collect.candidate_path import LinkFailure, TableSelection
from nettwin.collect.evidence import EvidenceEnvelope
from nettwin.collect.normalized_facts import EvidenceRef, RouteFact, normalize_facts
from nettwin.collect.scoped_topology import NeighborBinding, ScopedIdentity


class RouteRemoval(BaseModel):
    """Select exactly one observed native route row in a device scope."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    device: ScopedIdentity
    evidence: EvidenceRef


class WhatIfResult(BaseModel):
    model_config = ConfigDict(frozen=True)
    change: RouteRemoval
    removed_route: RouteFact
    before: CandidateDiagnosis
    hypothetical_after: CandidateDiagnosis
    status_changed: bool
    modeled_path_changed: bool
    limitations: tuple[str, ...]


def remove_route_copy(
    envelopes: list[EvidenceEnvelope], change: RouteRemoval,
) -> tuple[list[EvidenceEnvelope], RouteFact]:
    """Return isolated hypothetical copies and the removed observed route."""
    copies = [envelope.model_copy(deep=True) for envelope in envelopes]
    targets = [
        item for item in copies
        if (item.device_id, item.scope_id) == (change.device.device_id, change.device.scope_id)
    ]
    if len(targets) != 1:
        raise ValueError("route removal requires one collected device scope")
    target = targets[0]
    matches = [
        row for row in normalize_facts(target).routes if row.evidence == change.evidence
    ]
    if len(matches) != 1:
        raise ValueError("route removal requires one observed normalized route reference")
    route = matches[0]
    index = int(route.evidence.pointer.rsplit("/", 1)[1])
    if target.vendor == "linux":
        rows = target.source_payload["sections"][route.evidence.section]["data"]
    else:
        rows = target.source_payload["routes"]
    rows.pop(index)
    return copies, route


def compare_route_removal(
    envelopes: list[EvidenceEnvelope], bindings: list[NeighborBinding],
    selections: list[TableSelection], change: RouteRemoval, *,
    start: ScopedIdentity, destination: str, evaluated_at: datetime,
    max_age: timedelta, max_hops: int = 16,
) -> WhatIfResult:
    """Compare baseline and one hypothetical removal at the same evaluation time."""
    after_inputs, removed = remove_route_copy(envelopes, change)
    before = diagnose_candidate(
        envelopes, bindings, selections, start=start, destination=destination,
        evaluated_at=evaluated_at, max_age=max_age, max_hops=max_hops,
    )
    after = diagnose_candidate(
        after_inputs, bindings, selections, start=start, destination=destination,
        evaluated_at=evaluated_at, max_age=max_age, max_hops=max_hops,
    )

    def signature(report: CandidateDiagnosis) -> tuple:
        # Ignore row-index shifts caused by removal; compare modeled semantics.
        return tuple(
            (step.device.device_id, step.device.scope_id, step.table, step.reason,
             None if step.route is None else (
                 step.route.prefix, step.route.table, step.route.protocol,
                 tuple((hop.address, hop.interface) for hop in step.route.next_hops),
             ),
             None if step.peer is None else (
                 step.peer.device.device_id, step.peer.device.scope_id, step.peer.interface,
             ))
            for step in report.path.steps
        )

    return WhatIfResult(
        change=change, removed_route=removed, before=before, hypothetical_after=after,
        status_changed=before.path.status != after.path.status,
        modeled_path_changed=signature(before) != signature(after),
        limitations=(
            "hypothetical_after is counterfactual, never an observed network state",
            "after evidence references resolve against remove_route_copy output, not baseline rows",
            "native raw command transcripts are unchanged; only the modeled route rows are edited",
            "timestamps are inherited from baseline and do not attest a hypothetical capture",
            "only one route row is removed; protocol convergence, policy, NAT and firewall are not simulated",
            "no improvement, regression or delivery guarantee follows from a status change alone",
        ),
    )


class LinkFailureResult(BaseModel):
    model_config = ConfigDict(frozen=True)
    change: LinkFailure
    before: CandidateDiagnosis
    hypothetical_after: CandidateDiagnosis
    status_changed: bool
    modeled_path_changed: bool
    limitations: tuple[str, ...]


def compare_link_failure(
    envelopes: list[EvidenceEnvelope], bindings: list[NeighborBinding],
    selections: list[TableSelection], change: LinkFailure, *,
    start: ScopedIdentity, destination: str, evaluated_at: datetime,
    max_age: timedelta, max_hops: int = 16,
) -> LinkFailureResult:
    """Apply a bidirectional outage assumption without changing any evidence."""
    options = dict(
        start=start, destination=destination, evaluated_at=evaluated_at,
        max_age=max_age, max_hops=max_hops,
    )
    before = diagnose_candidate(envelopes, bindings, selections, **options)
    after = diagnose_candidate(
        envelopes, bindings, selections, link_failure=change, **options,
    )
    return LinkFailureResult(
        change=change, before=before, hypothetical_after=after,
        status_changed=before.path.status != after.path.status,
        modeled_path_changed=before.path.steps != after.path.steps,
        limitations=(
            "the outage is hypothetical and applies to both directions of one adjacency",
            "baseline observations are unchanged and do not establish link failure",
            "the route table is held fixed; alternate route selection and convergence are not simulated",
            "no observed delivery or outage is inferred",
        ),
    )


class NextHopChange(BaseModel):
    """Replace one existing single gateway in a scoped native route row."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    device: ScopedIdentity
    evidence: EvidenceRef
    address: str
    interface: str = Field(min_length=1)


class NextHopChangeResult(BaseModel):
    model_config = ConfigDict(frozen=True)
    change: NextHopChange
    original_route: RouteFact
    hypothetical_route: RouteFact
    before: CandidateDiagnosis
    hypothetical_after: CandidateDiagnosis
    status_changed: bool
    modeled_path_changed: bool
    limitations: tuple[str, ...]


def replace_next_hop_copy(
    envelopes: list[EvidenceEnvelope], change: NextHopChange,
) -> tuple[list[EvidenceEnvelope], RouteFact, RouteFact]:
    """Edit a defensive copy; reject unsupported or ambiguous native routes."""
    copies = [item.model_copy(deep=True) for item in envelopes]
    targets = [item for item in copies
               if (item.device_id, item.scope_id) == (change.device.device_id, change.device.scope_id)]
    if len(targets) != 1:
        raise ValueError("next-hop change requires one collected device scope")
    target = targets[0]
    facts = normalize_facts(target)
    matches = [row for row in facts.routes if row.evidence == change.evidence]
    if len(matches) != 1:
        raise ValueError("next-hop change requires one observed normalized route")
    route = matches[0]
    if route.table is None or len(route.next_hops) != 1:
        raise ValueError("next-hop change requires a known table and single next hop")
    if route.next_hops[0].address is None or route.next_hops[0].interface is None:
        raise ValueError("next-hop change requires an existing explicit gateway and interface")
    address = ip_address(change.address)
    if address.version != ip_network(route.prefix).version or address.is_unspecified or address.is_multicast:
        raise ValueError("invalid next-hop address family or type")
    if sum(i.name == change.interface for i in facts.interfaces) != 1:
        raise ValueError("new interface must be uniquely observed")
    index = int(route.evidence.pointer.rsplit("/", 1)[1])
    if target.vendor == "linux":
        raw = target.source_payload["sections"][route.evidence.section]["data"][index]
        if raw.get("type") not in (None, "unicast") or any(
            key in raw for key in ("nexthops", "multipath", "nhid", "encap", "via")
        ):
            raise ValueError("unsupported native next-hop semantics")
        raw["gateway"], raw["dev"] = str(address), change.interface
    elif target.vendor == "cisco_ios":
        raw = target.source_payload["routes"][index]
        hops = raw.get("next_hops")
        if not isinstance(hops, list) or len(hops) != 1 or not isinstance(hops[0], dict):
            raise ValueError("unsupported native next-hop semantics")
        hops[0]["next_hop"], hops[0]["outgoing_interface"] = str(address), change.interface
    else:
        raw = target.source_payload["routes"][index]
        raw["next_hop"], raw["interface"] = str(address), change.interface
    updated = next(row for row in normalize_facts(target).routes if row.evidence == change.evidence)
    return copies, route, updated


def compare_next_hop_change(
    envelopes: list[EvidenceEnvelope], bindings: list[NeighborBinding],
    selections: list[TableSelection], change: NextHopChange, *,
    start: ScopedIdentity, destination: str, evaluated_at: datetime,
    max_age: timedelta, max_hops: int = 16,
) -> NextHopChangeResult:
    """Compare two candidate walks without changing observations or devices."""
    copies, original, updated = replace_next_hop_copy(envelopes, change)
    options = dict(
        start=start, destination=destination, evaluated_at=evaluated_at,
        max_age=max_age, max_hops=max_hops,
    )
    before = diagnose_candidate(envelopes, bindings, selections, **options)
    after = diagnose_candidate(copies, bindings, selections, **options)
    return NextHopChangeResult(
        change=change, original_route=original, hypothetical_route=updated,
        before=before, hypothetical_after=after,
        status_changed=before.path.status != after.path.status,
        modeled_path_changed=before.path.steps != after.path.steps,
        limitations=(
            "hypothetical_after is counterfactual, not a recaptured network state",
            "after references resolve against replace_next_hop_copy output",
            "raw transcripts and timestamps remain baseline observations",
            "only one existing gateway is replaced; no recursive resolution, convergence or policy simulation",
            "no live forwarding or change safety verdict is established",
        ),
    )
