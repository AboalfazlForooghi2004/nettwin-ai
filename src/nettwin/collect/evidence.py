"""Versioned, offline evidence adapters; never infer reachability or device identity."""
from __future__ import annotations

import re
from collections import Counter
from copy import deepcopy
from dataclasses import asdict
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

from nettwin.collect.cisco_ios import DeviceObservations
from nettwin.collect.fortios import (
    CMD_INTERFACE,
    CMD_LLDP,
    CMD_ROUTES,
    CMD_STATUS,
    FortiosObservations,
    parse_observations,
)
from nettwin.collect.ios_parsers import parse_show_ip_route
from nettwin.collect.vendor import CISCO_IOS_COMMANDS, FORTIGATE_COMMANDS
from nettwin.linux_snapshot import COMMANDS


class EvidenceStatus(StrEnum):
    OBSERVED = "observed"
    FAILED = "failed"
    MISSING = "missing"
    UNKNOWN = "unknown"


class EvidenceSection(BaseModel):
    """Acquisition status only; observed does not mean complete or correctly parsed."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    status: EvidenceStatus
    observed_at: AwareDatetime | None = None


class EvidenceEnvelope(BaseModel):
    """Local-only evidence with explicit operator-supplied identity and scope."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal[1] = 1
    vendor: Literal["linux", "cisco_ios", "fortigate_fortios"]
    device_id: str = Field(min_length=1)
    scope_id: str = Field(min_length=1)
    started_at: AwareDatetime | None = None
    finished_at: AwareDatetime | None = None
    sections: dict[str, EvidenceSection]
    source_payload: dict[str, Any]

    @field_validator("device_id", "scope_id")
    @classmethod
    def nonblank(cls, value: str) -> str:
        if not value.strip() or value != value.strip():
            raise ValueError("identity and scope must be nonblank and canonical")
        return value


def _timestamp(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        timestamp = datetime.fromisoformat(value)
    except ValueError:
        return None
    return timestamp if timestamp.utcoffset() is not None else None


def from_linux(snapshot: dict[str, Any], *, device_id: str, scope_id: str) -> EvidenceEnvelope:
    """Preserve native namespace evidence, including route tables and policy rules."""
    if type(snapshot.get("schema_version")) is not int or snapshot["schema_version"] != 1:
        raise ValueError("unsupported Linux snapshot version")
    records = snapshot.get("sections")
    if not isinstance(records, dict):
        raise ValueError("Linux snapshot sections must be an object")
    sections = {}
    for name in COMMANDS:
        record = records.get(name)
        if not isinstance(record, dict):
            status = EvidenceStatus.MISSING if name not in records else EvidenceStatus.UNKNOWN
            sections[name] = EvidenceSection(status=status)
            continue
        data = record.get("data")
        valid = (
            isinstance(data, dict) and isinstance(data.get("nftables"), list)
            if name == "nftables" else isinstance(data, list)
        )
        if record.get("status") == "ok" and valid:
            status = EvidenceStatus.OBSERVED
        elif record.get("status") in ("error", "timeout", "unavailable"):
            status = EvidenceStatus.FAILED
        else:
            status = EvidenceStatus.UNKNOWN
        sections[name] = EvidenceSection(
            status=status, observed_at=_timestamp(record.get("collected_at")),
        )
    return EvidenceEnvelope(
        vendor="linux", device_id=device_id, scope_id=scope_id,
        started_at=_timestamp(snapshot.get("started_at")),
        finished_at=_timestamp(snapshot.get("finished_at")),
        sections=sections, source_payload=deepcopy(snapshot),
    )


def from_cisco(observations: DeviceObservations, *, device_id: str, scope_id: str) -> EvidenceEnvelope:
    """Preserve command provenance; empty output or duplicate records stay unknown."""
    if observations.device_id is not None and observations.device_id != device_id:
        raise ValueError("Cisco observation identity mismatch")
    counts = Counter(item.command for item in observations.commands)
    commands = {item.command: item for item in observations.commands}
    sections = {}
    for name in CISCO_IOS_COMMANDS:
        item = commands.get(name)
        if item is None:
            status = EvidenceStatus.MISSING
        elif counts[name] != 1:
            status = EvidenceStatus.UNKNOWN
        elif item.status in {"error", "timeout"}:
            status = EvidenceStatus.FAILED
        elif item.status == "ok" and item.output.strip():
            status = EvidenceStatus.OBSERVED
        else:
            status = EvidenceStatus.UNKNOWN
        observed_at = None
        if status == EvidenceStatus.OBSERVED and item is not None:
            start = _timestamp(item.started_at)
            end = _timestamp(item.finished_at)
            if start is not None and end is not None and start <= end:
                # Earliest capture bound is conservative for freshness.
                observed_at = start
        sections[name] = EvidenceSection(status=status, observed_at=observed_at)
    payload = deepcopy(observations.to_dict())
    # Only a single explicit leading table header is supported. Never infer
    # a global/default VRF from an unlabeled table or combine multiple tables.
    route_record = commands.get("show ip route")
    if route_record is not None and sections["show ip route"].status == EvidenceStatus.OBSERVED:
        lines = [line.strip() for line in route_record.output.splitlines() if line.strip()]
        headers = [line for line in lines if line.lower().startswith("routing table:")]
        header = re.fullmatch(r"Routing Table:\s*([A-Za-z0-9_.-]+)", lines[0]) if lines else None
        if header is not None and len(headers) == 1:
            parsed, _ = parse_show_ip_route(route_record.output)
            if [asdict(row) for row in parsed] == payload["routes"]:
                for row in payload["routes"]:
                    row["vrf"] = header.group(1)
    return EvidenceEnvelope(
        vendor="cisco_ios", device_id=device_id, scope_id=scope_id,
        # The legacy run timestamp does not establish a capture interval.
        finished_at=None, sections=sections, source_payload=payload,
    )


def from_fortios(observations: FortiosObservations, *, device_id: str, scope_id: str) -> EvidenceEnvelope:
    """Legacy parsed observations lack command outcome and capture-time metadata."""
    if observations.device_id is not None and observations.device_id != device_id:
        raise ValueError("FortiOS observation identity mismatch")
    return EvidenceEnvelope(
        vendor="fortigate_fortios", device_id=device_id, scope_id=scope_id,
        sections={name: EvidenceSection(status=EvidenceStatus.UNKNOWN)
                  for name in (CMD_STATUS, CMD_INTERFACE, CMD_ROUTES, CMD_LLDP)},
        source_payload=deepcopy(observations.to_dict()),
    )


class FortiosCommandRecord(BaseModel):
    """Caller-supplied outcome and capture time; no network operation here."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    command: str
    status: Literal["ok", "error", "timeout", "unavailable"]
    observed_at: AwareDatetime | None = None
    output: str = ""


def from_fortios_commands(
    host: str, records: list[FortiosCommandRecord], *, device_id: str, scope_id: str,
) -> EvidenceEnvelope:
    """Parse only unique successful responses and retain per-command provenance."""
    counts = Counter(record.command for record in records)
    by_command = {record.command: record for record in records}
    if set(by_command) - set(FORTIGATE_COMMANDS):
        raise ValueError("unsupported FortiOS command evidence")
    sections = {}
    outputs = {}
    for command in FORTIGATE_COMMANDS:
        record = by_command.get(command)
        if record is None:
            sections[command] = EvidenceSection(status=EvidenceStatus.MISSING)
            continue
        if counts[command] != 1:
            sections[command] = EvidenceSection(status=EvidenceStatus.UNKNOWN)
            continue
        if record.status != "ok":
            status = EvidenceStatus.FAILED
        elif not record.output.strip():
            status = EvidenceStatus.UNKNOWN
        else:
            status = EvidenceStatus.OBSERVED
            outputs[command] = record.output
        sections[command] = EvidenceSection(status=status, observed_at=record.observed_at)
    parsed = parse_observations(host, outputs)
    payload = parsed.to_dict()
    payload["command_records"] = [record.model_dump(mode="json") for record in records]
    return EvidenceEnvelope(
        vendor="fortigate_fortios", device_id=device_id, scope_id=scope_id,
        sections=sections, source_payload=payload,
    )
