"""Experimental Cisco export through the existing strict-host-key collector."""
from __future__ import annotations

from collections.abc import Callable

from nettwin.collect.cisco_ios import CiscoIOSCollector
from nettwin.collect.evidence import EvidenceEnvelope, EvidenceStatus, from_cisco
from nettwin.collect.vendor import CISCO_IOS_PROFILE, detect_vendor

EXPORT_COMMANDS = ("show version", "show ip interface brief", "show ip route", "show cdp neighbors")


class CiscoExportError(ValueError):
    """Fixed local error without transport details or credentials."""


def collect_cisco_evidence(
    *, host: str, port: int, username: str, password: str, device_id: str,
    scope_id: str, factory: Callable = CiscoIOSCollector,
) -> EvidenceEnvelope:
    if not all(value and value.strip() for value in (host, username, password, device_id, scope_id)):
        raise CiscoExportError("Host, credentials and explicit identity are required.")
    if not 1 <= port <= 65535 or any(value != value.strip() for value in (device_id, scope_id)):
        raise CiscoExportError("Invalid port or noncanonical identity.")
    try:
        collector = factory(host, port=port, username=username, password=password)
        observations = collector.collect(commands=EXPORT_COMMANDS)
        identity = [r for r in observations.commands if r.command == "show version" and r.status == "ok"]
        if len(identity) != 1 or detect_vendor(identity[0].output).profile != CISCO_IOS_PROFILE:
            raise CiscoExportError("Cisco identity not established.")
        if observations.device_id != device_id:
            raise CiscoExportError("Observed hostname does not match the selected device ID.")
        envelope = from_cisco(observations, device_id=device_id, scope_id=scope_id)
        # Reject the entire export rather than persist a known echoed secret.
        if password in str(envelope.model_dump(mode="json")):
            raise CiscoExportError("Unsafe evidence response.")
        return envelope
    except Exception:
        raise CiscoExportError("Cisco evidence collection or identity validation failed.") from None


def required_evidence_observed(envelope: EvidenceEnvelope) -> bool:
    return all(
        name in envelope.sections and envelope.sections[name].status == EvidenceStatus.OBSERVED
        for name in EXPORT_COMMANDS
    )
