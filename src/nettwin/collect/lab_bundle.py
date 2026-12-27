"""Bounded local evidence bundles for offline lab use; no collection or external calls."""
from __future__ import annotations

import json
import os
from datetime import timedelta
from pathlib import Path
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from nettwin.collect.candidate_diagnosis import CandidateDiagnosis, diagnose_candidate
from nettwin.collect.candidate_path import LinkFailure, TableSelection
from nettwin.collect.evidence import EvidenceEnvelope, from_linux
from nettwin.collect.scoped_topology import NeighborBinding, ScopedIdentity
from nettwin.collect.what_if import (
    LinkFailureResult,
    NextHopChange,
    NextHopChangeResult,
    RouteRemoval,
    WhatIfResult,
    compare_link_failure,
    compare_next_hop_change,
    compare_route_removal,
)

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
    link_failure: LinkFailure | None = None
    next_hop_change: NextHopChange | None = None


def read_local_json(path: Path) -> bytes:
    """Read bounded local files; callers explicitly provide all input paths."""
    if not path.is_file():
        raise ValueError("input must be a regular file")
    with path.open("rb") as handle:
        raw = handle.read(MAX_BUNDLE_BYTES + 1)
    if len(raw) > MAX_BUNDLE_BYTES:
        raise ValueError("input exceeds size limit")
    return raw


def load_bundle(path: Path) -> LabBundle:
    return LabBundle.model_validate_json(read_local_json(path))


def write_local_model(path: Path, model: BaseModel) -> None:
    """Create an exclusive private output without replacing any existing file."""
    payload = (model.model_dump_json(indent=2) + "\n").encode("utf-8")
    if len(payload) > MAX_BUNDLE_BYTES:
        raise ValueError("output exceeds size limit")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(payload)


def import_linux_snapshot(path: Path, *, device_id: str, scope_id: str) -> EvidenceEnvelope:
    data = json.loads(read_local_json(path))
    if not isinstance(data, dict):
        raise ValueError("snapshot must be a JSON object")
    return from_linux(data, device_id=device_id, scope_id=scope_id)


def assemble_bundle(manifest: Path, evidence_paths: list[Path]) -> LabBundle:
    """Use explicit input paths, never follow paths embedded in JSON."""
    if not 1 <= len(evidence_paths) <= 64:
        raise ValueError("one to 64 evidence files required")
    raw = read_local_json(manifest)
    config = json.loads(raw)
    if not isinstance(config, dict) or "envelopes" in config:
        raise ValueError("manifest must contain analysis settings only")
    size = len(raw)
    envelopes = []
    identities = set()
    for path in evidence_paths:
        content = read_local_json(path)
        size += len(content)
        if size > MAX_BUNDLE_BYTES:
            raise ValueError("combined inputs exceed size limit")
        envelope = EvidenceEnvelope.model_validate_json(content)
        identity = (envelope.device_id, envelope.scope_id)
        if identity in identities:
            raise ValueError("duplicate device scope")
        identities.add(identity)
        envelopes.append(envelope)
    bundle = LabBundle.model_validate({**config, "envelopes": envelopes})
    if (bundle.start.device_id, bundle.start.scope_id) not in identities:
        raise ValueError("start device scope not collected")
    selected = [(s.device.device_id, s.device.scope_id) for s in bundle.selections]
    if len(set(selected)) != len(selected) or not set(selected) <= identities:
        raise ValueError("invalid or duplicate table selection")
    for binding in bundle.bindings:
        if any((d.device_id, d.scope_id) not in identities for d in (binding.observer, binding.target)):
            raise ValueError("binding refers to an unknown device scope")
    return bundle


def analyze_bundle(
    bundle: LabBundle, *, what_if: bool = False,
) -> CandidateDiagnosis | WhatIfResult | LinkFailureResult | NextHopChangeResult:
    options = dict(
        start=bundle.start, destination=bundle.destination,
        evaluated_at=bundle.evaluated_at,
        max_age=timedelta(seconds=bundle.max_age_seconds), max_hops=bundle.max_hops,
    )
    if what_if:
        if sum(item is not None for item in (
            bundle.removal, bundle.link_failure, bundle.next_hop_change,
        )) != 1:
            raise ValueError("what-if requires exactly one explicit change")
        if bundle.next_hop_change is not None:
            return compare_next_hop_change(
                bundle.envelopes, bundle.bindings, bundle.selections, bundle.next_hop_change, **options,
            )
        if bundle.link_failure is not None:
            return compare_link_failure(
                bundle.envelopes, bundle.bindings, bundle.selections, bundle.link_failure, **options,
            )
        return compare_route_removal(
            bundle.envelopes, bundle.bindings, bundle.selections, bundle.removal, **options,
        )
    return diagnose_candidate(bundle.envelopes, bundle.bindings, bundle.selections, **options)
