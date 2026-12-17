"""Evidence-backed findings for the offline candidate path, not live RCA proof."""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Literal

from pydantic import BaseModel, ConfigDict

from nettwin.collect.candidate_path import (
    CandidatePath,
    LinkFailure,
    TableSelection,
    trace_candidate,
)
from nettwin.collect.evidence import EvidenceEnvelope
from nettwin.collect.normalized_facts import EvidenceRef
from nettwin.collect.scoped_topology import NeighborBinding, ScopedIdentity

FindingKind = Literal["candidate_blocker", "evidence_gap", "observation", "analysis_limit"]


class FindingEvidence(BaseModel):
    """A native row reference tied to its owning device and path step."""

    model_config = ConfigDict(frozen=True)
    step_index: int
    device: ScopedIdentity
    reference: EvidenceRef
    role: Literal["route", "neighbor", "address"]


class CandidateFinding(BaseModel):
    model_config = ConfigDict(frozen=True)
    code: str
    kind: FindingKind
    device: ScopedIdentity
    table: str | None
    step_indices: tuple[int, ...]
    evidence: tuple[FindingEvidence, ...]
    explanation: str
    recommendation: str


class CandidateDiagnosis(BaseModel):
    """Local-only report; no confirmed root cause or delivery verdict."""

    model_config = ConfigDict(frozen=True)
    path: CandidatePath
    findings: tuple[CandidateFinding, ...]
    limitations: tuple[str, ...]


# All explanations and recommendations are fixed, not generated from CLI text.
_STATUS_GUIDANCE: dict[str, tuple[str, FindingKind, str, str]] = {
    "hypothetical_link_unavailable": (
        "HYPOTHETICAL_LINK_UNAVAILABLE", "analysis_limit",
        "The candidate walk encounters the explicitly assumed link outage; no live failure was observed.",
        "Review alternate routes and validate control-plane convergence separately.",
    ),
    "candidate_loop": (
        "CANDIDATE_ROUTING_LOOP", "candidate_blocker",
        "The modeled walk revisited a scoped device and selected table.",
        "Review route advertisements, next hops and policy selection on the repeated segment.",
    ),
    "explicit_discard_route": (
        "EXPLICIT_DISCARD_ROUTE", "candidate_blocker",
        "The selected observed Linux route explicitly requests discard behavior.",
        "Verify that the discard prefix and selected table match the intended routing policy.",
    ),
    "no_observed_route": (
        "NO_OBSERVED_ROUTE", "evidence_gap",
        "No matching normalized route was observed in the selected table.",
        "Recollect the full table and verify parser coverage and policy routing before concluding route absence.",
    ),
    "ambiguous_route": (
        "AMBIGUOUS_ROUTE_SELECTION", "evidence_gap",
        "The observed route or next-hop selection is not unique.",
        "Review metrics, ECMP, route preference and the native routing table.",
    ),
    "destination_observed": (
        "DESTINATION_ADDRESS_OBSERVED", "observation",
        "The address was observed at a modeled device; delivery has not been established.",
        "Verify the destination routing context, service, filter policy and return path.",
    ),
    "hop_limit": (
        "ANALYSIS_HOP_LIMIT", "analysis_limit",
        "The candidate walk exhausted its configured hop budget.",
        "Review the modeled segment and increase the analysis bound only if appropriate.",
    ),
}

_GAP_GUIDANCE: dict[str, tuple[str, str, str]] = {
    "no_explicit_table_selection": (
        "ROUTING_CONTEXT_REQUIRED", "No routing table was selected for this device scope.",
        "Identify the applicable VRF or routing table and policy rules.",
    ),
    "matching_route_has_unknown_table": (
        "ROUTING_CONTEXT_UNKNOWN", "At least one matching observed route lacks a table identifier.",
        "Collect explicit table or VRF provenance; do not assume the default table.",
    ),
    "rest_route_candidate_not_supported": (
        "REST_ROUTE_PROFILE_EXPERIMENTAL",
        "REST monitor observations are available for inventory but not approved for candidate path analysis.",
        "Validate the firmware-specific routing table coverage, VRF provenance and adjacency evidence in the authorized lab.",
    ),
    "route_evidence_not_fresh": (
        "ROUTE_EVIDENCE_NOT_FRESH", "Routing evidence is absent, stale or not time-qualified.",
        "Recollect the routing table with verified capture timestamps.",
    ),
    "interface_evidence_not_fresh": (
        "INTERFACE_EVIDENCE_NOT_FRESH", "Interface evidence is not time-qualified.",
        "Recollect interface state and timestamps within the selected age policy.",
    ),
    "adjacency_not_unique_reciprocal_and_fresh": (
        "ADJACENCY_EVIDENCE_INSUFFICIENT", "No unique reciprocal fresh adjacency supports this hop.",
        "Review scoped neighbor bindings and obtain current observations from both ports.",
    ),
    "next_hop_not_uniquely_observed_on_peer_port": (
        "NEXT_HOP_EVIDENCE_INSUFFICIENT", "The next hop was not uniquely observed on the modeled peer port.",
        "Verify peer interface addresses, routing context and neighbor cache in the authorized lab.",
    ),
    "local_interface_missing_ambiguous_or_down": (
        "LOCAL_INTERFACE_REVIEW_REQUIRED", "The local interface is missing, ambiguous or observed down.",
        "Verify the interface identity and operational state using native evidence.",
    ),
    "peer_interface_not_fresh_or_available": (
        "PEER_INTERFACE_REVIEW_REQUIRED", "Peer interface evidence is not usable for the modeled hop.",
        "Recollect the peer interface inventory and operational state.",
    ),
    "ambiguous_destination_address": (
        "DESTINATION_SCOPE_AMBIGUOUS", "Multiple local address observations match the destination.",
        "Resolve the destination interface and native routing context.",
    ),
}


def _references(path: CandidatePath, indices: tuple[int, ...]) -> tuple[FindingEvidence, ...]:
    refs = []
    seen = set()

    def add(index, device, reference, role):
        key = (index, device.device_id, device.scope_id, reference.section, reference.pointer, role)
        if key not in seen:
            seen.add(key)
            refs.append(FindingEvidence(
                step_index=index, device=device, reference=reference, role=role,
            ))

    for index in indices:
        step = path.steps[index]
        routes = ((step.route,) if step.route is not None else ()) + step.route_candidates
        for route in routes:
            add(index, step.device, route.evidence, "route")
        for claim in step.neighbor_evidence:
            add(index, claim.local.device, claim.evidence, "neighbor")
        # A successful modeled hop references the peer address; a terminal
        # destination observation references the current device address.
        owner = step.peer.device if step.peer is not None else step.device
        for ref in step.address_evidence:
            add(index, owner, ref, "address")
    return tuple(refs)


def diagnose_candidate(
    envelopes: list[EvidenceEnvelope], bindings: list[NeighborBinding],
    selections: list[TableSelection], *, start: ScopedIdentity, destination: str,
    evaluated_at: datetime, max_age: timedelta, max_hops: int = 16,
    link_failure: LinkFailure | None = None,
) -> CandidateDiagnosis:
    """Generate a deterministic finding from a freshly computed candidate walk."""
    path = trace_candidate(
        envelopes, bindings, selections, start=start, destination=destination,
        evaluated_at=evaluated_at, max_age=max_age, max_hops=max_hops, link_failure=link_failure,
    )
    last = path.steps[-1]
    indices = (len(path.steps) - 1,)
    if path.status == "candidate_loop":
        first = next(
            index for index, step in enumerate(path.steps[:-1])
            if step.device == last.device and step.table == last.table
        )
        indices = tuple(range(first, len(path.steps)))
    if path.status == "insufficient_evidence":
        code, explanation, recommendation = _GAP_GUIDANCE.get(last.reason, (
            "INSUFFICIENT_PATH_EVIDENCE", "The modeled path stopped at unsupported or incomplete evidence.",
            "Inspect the native evidence and collect the missing context before drawing conclusions.",
        ))
        kind: FindingKind = "evidence_gap"
    else:
        code, kind, explanation, recommendation = _STATUS_GUIDANCE[path.status]
    finding = CandidateFinding(
        code=code, kind=kind, device=last.device, table=last.table,
        step_indices=indices, evidence=_references(path, indices),
        explanation=explanation, recommendation=recommendation,
    )
    return CandidateDiagnosis(
        path=path, findings=(finding,),
        limitations=path.limitations + (
            "findings describe the first modeled stopping condition, not an exhaustive root cause analysis",
            "recommendations are read-only review guidance; no configuration is changed",
            "references and path data are sensitive local evidence; do not send this report to external AI",
        ),
    )
