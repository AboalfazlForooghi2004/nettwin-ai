"""Attach caller-supplied LLDP command evidence to an existing offline envelope."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import asdict

from pydantic import AwareDatetime, BaseModel, ConfigDict

from nettwin.collect.evidence import EvidenceEnvelope, EvidenceSection, EvidenceStatus
from nettwin.collect.lldp_evidence import (
    parse_cisco_lldp_detail,
    parse_fortios_lldp_summary,
)

CISCO_LLDP_DETAIL = "show lldp neighbors detail"
FORTIOS_LLDP_SUMMARY = "diagnose lldprx neighbor summary"
FORTIOS_NETLINK = "diagnose netlink interface list"
LLDP_CAPTURE_FIELD = "lldp_capture"


class LldpCommandEvidence(BaseModel):
    """Acquisition metadata supplied by the caller, not verified by this adapter."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    succeeded: bool
    output: str
    observed_at: AwareDatetime | None = None


def attach_lldp_snapshot(
    envelope: EvidenceEnvelope,
    neighbor: LldpCommandEvidence,
    *,
    netlink: LldpCommandEvidence | None = None,
) -> EvidenceEnvelope:
    """Preserve raw outputs, parser warnings, normalized claims and provenance.

    Inputs must originate from the same device/scope and capture. This offline
    adapter does not collect commands, attest identities, or establish liveness.
    """
    sections = dict(envelope.sections)
    payload = deepcopy(envelope.source_payload)
    if LLDP_CAPTURE_FIELD in payload:
        raise ValueError("LLDP snapshot already attached")
    if envelope.vendor == "cisco_ios":
        if netlink is not None:
            raise ValueError("netlink evidence is only supported for FortiOS")
        command = CISCO_LLDP_DETAIL
        parsed = parse_cisco_lldp_detail(
            neighbor.output, command_succeeded=neighbor.succeeded,
        )
    elif envelope.vendor == "fortigate_fortios":
        command = FORTIOS_LLDP_SUMMARY
        parsed = parse_fortios_lldp_summary(
            neighbor.output,
            command_succeeded=neighbor.succeeded,
            netlink_text=netlink.output if netlink and netlink.succeeded else "",
        )
        if netlink is not None:
            if FORTIOS_NETLINK in sections:
                raise ValueError("netlink section already exists")
            sections[FORTIOS_NETLINK] = EvidenceSection(
                status=(
                    EvidenceStatus.FAILED if not netlink.succeeded
                    else EvidenceStatus.OBSERVED if netlink.output.strip()
                    else EvidenceStatus.UNKNOWN
                ),
                observed_at=netlink.observed_at,
            )
    else:
        raise ValueError("LLDP snapshot vendor not supported")
    if command in sections:
        raise ValueError("LLDP section already exists")

    if parsed.coverage in {"parsed", "partial", "empty"}:
        status = EvidenceStatus.OBSERVED
    elif parsed.coverage == "failed":
        status = EvidenceStatus.FAILED
    else:
        status = EvidenceStatus.UNKNOWN
    sections[command] = EvidenceSection(
        status=status, observed_at=neighbor.observed_at,
    )
    payload[LLDP_CAPTURE_FIELD] = {
        "neighbor": neighbor.model_dump(mode="json"),
        "netlink": netlink.model_dump(mode="json") if netlink else None,
        "coverage": parsed.coverage,
        "warnings": list(parsed.warnings),
        "claims": [
            {**asdict(claim), "management_addresses": list(claim.management_addresses)}
            for claim in parsed.claims
        ],
    }
    return envelope.model_copy(update={"sections": sections, "source_payload": payload})
