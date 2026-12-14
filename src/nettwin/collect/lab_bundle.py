"""Bounded local evidence bundles for offline lab use; no collection or external calls."""
from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from nettwin.collect.candidate_diagnosis import CandidateDiagnosis, diagnose_candidate
from nettwin.collect.candidate_path import TableSelection
from nettwin.collect.evidence import EvidenceEnvelope
from nettwin.collect.scoped_topology import NeighborBinding, ScopedIdentity
from nettwin.collect.what_if import RouteRemoval, WhatIfResult, compare_route_removal

MAX_BUNDLE_BYTES = 8 * 1024 * 1024


class LabBundle(BaseModel):
    """Caller-supplied offline data, not independently attested observations."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal[1]
    envelopes: list[EvidenceEnvelope] = Field(min_length=1, max_length=64)
    bindings: list[NeighborBinding] = Field(default_factory=list, max_length=2048)
    selections: list[TableSelection] = Field(min_length=1, max_length=64)
    start: ScopedIdentity
    destination: str
    evaluated_at: AwareDatetime
    max_age_seconds: int = Field(ge=0, le=86400)
    max_hops: int = Field(default=16, ge=1, le=64)
    removal: RouteRemoval | None = None


def load_bundle(path: Path) -> LabBundle:
    """Read bounded JSON from a regular local file, not a URL or device."""
    if not path.is_file():
        raise ValueError("bundle must be a regular file")
    with path.open("rb") as handle:
        raw = handle.read(MAX_BUNDLE_BYTES + 1)
    if len(raw) > MAX_BUNDLE_BYTES:
        raise ValueError("bundle exceeds size limit")
    return LabBundle.model_validate_json(raw)


def analyze_bundle(
    bundle: LabBundle, *, what_if: bool = False,
) -> CandidateDiagnosis | WhatIfResult:
    options = dict(
        start=bundle.start, destination=bundle.destination,
        evaluated_at=bundle.evaluated_at,
        max_age=timedelta(seconds=bundle.max_age_seconds), max_hops=bundle.max_hops,
    )
    if what_if:
        if bundle.removal is None:
            raise ValueError("what-if requires an explicit route removal")
        return compare_route_removal(
            bundle.envelopes, bundle.bindings, bundle.selections, bundle.removal, **options,
        )
    return diagnose_candidate(bundle.envelopes, bundle.bindings, bundle.selections, **options)
