"""Local counterfactual changes; never modify devices or original evidence."""
from __future__ import annotations

from datetime import datetime, timedelta

from pydantic import BaseModel, ConfigDict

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
