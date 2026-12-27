"""Offline scoped inventory and evidence freshness; no inferred network links."""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
from enum import StrEnum
from ipaddress import ip_interface
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict

from nettwin.collect.cisco_restconf import CISCO_RESTCONF_INTERFACES, is_cisco_restconf
from nettwin.collect.evidence import EvidenceEnvelope, EvidenceStatus
from nettwin.collect.fortios_rest import FORTIOS_REST_INTERFACES, is_fortios_rest
from nettwin.collect.linux_context import LinuxRoutingContext, linux_routing_context
from nettwin.collect.linux_l2 import LinuxL2Context, linux_l2_context
from nettwin.collect.linux_tunnels import LinuxTunnelContext, linux_tunnel_context
from nettwin.collect.normalized_facts import EvidenceRef, NetworkFacts, normalize_facts
from nettwin.collect.openflow_inventory import FlowInventory
from nettwin.collect.ovs_evidence import OvsDatabaseContext, OvsEvidence, normalize_ovs


class Freshness(StrEnum):
    FRESH = "fresh"
    STALE = "stale"
    UNKNOWN = "unknown"
    FUTURE = "future"
    NOT_OBSERVED = "not_observed"


class SectionFreshness(BaseModel):
    model_config = ConfigDict(frozen=True)
    section: str
    status: Freshness
    observed_at: AwareDatetime | None = None


class AddressFact(BaseModel):
    model_config = ConfigDict(frozen=True)
    address: str
    prefix_length: int | None = None
    interface: str
    native_context: str | None = None
    evidence: EvidenceRef


class ScopedDevice(BaseModel):
    model_config = ConfigDict(frozen=True)
    facts: NetworkFacts
    addresses: tuple[AddressFact, ...]
    freshness: tuple[SectionFreshness, ...]
    linux_routing: LinuxRoutingContext | None = None
    linux_l2: LinuxL2Context | None = None
    linux_tunnels: LinuxTunnelContext | None = None


class AddressOwner(BaseModel):
    model_config = ConfigDict(frozen=True)
    device_id: str
    scope_id: str
    interface: str
    native_context: str | None = None


class AddressReuse(BaseModel):
    """Repeated address observations, not proof of a conflict or adjacency."""

    model_config = ConfigDict(frozen=True)
    address: str
    owners: tuple[AddressOwner, ...]
    classification: Literal["review_required"] = "review_required"


class ScopedOvsDatabase(BaseModel):
    """Independent database scope, never merged into a Linux namespace by name."""

    model_config = ConfigDict(frozen=True)
    device_id: str
    database_scope_id: str
    facts: OvsDatabaseContext
    freshness: SectionFreshness


class ScopedOpenFlowSwitch(BaseModel):
    model_config = ConfigDict(frozen=True)
    device_id: str
    switch_scope_id: str
    inventory: FlowInventory
    freshness: SectionFreshness


class DigitalTwin(BaseModel):
    model_config = ConfigDict(frozen=True)
    evaluated_at: AwareDatetime
    devices: tuple[ScopedDevice, ...]
    address_reuse: tuple[AddressReuse, ...]
    ovs_databases: tuple[ScopedOvsDatabase, ...] = ()
    openflow_switches: tuple[ScopedOpenFlowSwitch, ...] = ()
    limitations: tuple[str, ...]


def _freshness(
    envelope: EvidenceEnvelope, now: datetime, max_age: timedelta,
) -> tuple[SectionFreshness, ...]:
    results = []
    for name, section in sorted(envelope.sections.items()):
        observed_at = section.observed_at
        if section.status != EvidenceStatus.OBSERVED:
            status = Freshness.NOT_OBSERVED
        elif observed_at is None:
            status = Freshness.UNKNOWN
        elif observed_at > now:
            status = Freshness.FUTURE
        elif now - observed_at > max_age:
            status = Freshness.STALE
        else:
            status = Freshness.FRESH
        results.append(SectionFreshness(section=name, status=status, observed_at=observed_at))
    return tuple(results)


def _addresses(envelope: EvidenceEnvelope) -> tuple[AddressFact, ...]:
    vendor = envelope.vendor
    section = {
        "linux": "addresses",
        "cisco_ios": "show ip interface brief",
        "fortigate_fortios": "get system interface",
    }[vendor]
    restconf = is_cisco_restconf(envelope)
    if is_fortios_rest(envelope):
        section = FORTIOS_REST_INTERFACES
    elif restconf:
        section = CISCO_RESTCONF_INTERFACES
    coverage = envelope.sections.get(section)
    if coverage is None or coverage.status != EvidenceStatus.OBSERVED:
        return ()
    payload = envelope.source_payload
    if vendor == "linux":
        sections = payload.get("sections", {})
        record = sections.get(section, {}) if isinstance(sections, dict) else {}
        rows = record.get("data") if isinstance(record, dict) else None
        base = "/sections/addresses/data"
    else:
        rows = payload.get("interfaces")
        base = "/interfaces"
    if not isinstance(rows, list):
        return ()
    facts = []
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            continue
        name = row.get("ifname" if vendor == "linux" else "name")
        if not isinstance(name, str) or not name.strip():
            continue
        context = row.get("vdom") if vendor == "fortigate_fortios" else (
            row.get("vrf") if restconf else None
        )
        if not isinstance(context, str) or not context:
            context = None
        if vendor == "linux":
            candidates = row.get("addr_info")
            values = [
                (f"{item['local']}/{item['prefixlen']}", f"/addr_info/{j}", True)
                for j, item in enumerate(candidates)
                if isinstance(item, dict)
                and isinstance(item.get("local"), str)
                and type(item.get("prefixlen")) is int
            ] if isinstance(candidates, list) else []
        elif vendor == "cisco_ios" and not restconf:
            values = [(row.get("ip_address"), "/ip_address", False)]
        else:
            addresses = row.get("ip_addresses")
            values = [(value, f"/ip_addresses/{j}", True)
                      for j, value in enumerate(addresses)] if isinstance(addresses, list) else []
        for value, suffix, has_prefix in values:
            if not isinstance(value, str) or (has_prefix and "/" not in value):
                continue
            try:
                parsed = ip_interface(value)
            except ValueError:
                continue
            if parsed.ip.is_unspecified:
                continue
            facts.append(AddressFact(
                address=str(parsed.ip), prefix_length=parsed.network.prefixlen if has_prefix else None,
                interface=name, native_context=context,
                evidence=EvidenceRef(section=section, pointer=f"{base}/{index}{suffix}"),
            ))
    return tuple(facts)


def build_twin(
    envelopes: list[EvidenceEnvelope], *, evaluated_at: datetime, max_age: timedelta,
    ovs_evidence: list[OvsEvidence] | None = None,
    openflow_switches: list[ScopedOpenFlowSwitch] | None = None,
) -> DigitalTwin:
    """Keep device/scope identity separate; require explicit time and age policy."""
    if evaluated_at.utcoffset() is None:
        raise ValueError("evaluation time must be timezone aware")
    if max_age < timedelta(0):
        raise ValueError("max_age must not be negative")
    devices = []
    seen = set()
    owners = defaultdict(dict)
    for envelope in sorted(envelopes, key=lambda e: (e.device_id, e.scope_id)):
        key = (envelope.device_id, envelope.scope_id)
        if key in seen:
            raise ValueError("duplicate device and scope; select a capture explicitly")
        seen.add(key)
        addresses = _addresses(envelope)
        devices.append(ScopedDevice(
            facts=normalize_facts(envelope), addresses=addresses,
            freshness=_freshness(envelope, evaluated_at, max_age),
            linux_routing=linux_routing_context(envelope) if envelope.vendor == "linux" else None,
            linux_l2=linux_l2_context(envelope) if envelope.vendor == "linux" else None,
            linux_tunnels=linux_tunnel_context(envelope) if envelope.vendor == "linux" else None,
        ))
        for address in addresses:
            owner = AddressOwner(
                device_id=envelope.device_id, scope_id=envelope.scope_id,
                interface=address.interface, native_context=address.native_context,
            )
            owner_key = (*key, address.interface, address.native_context or "")
            owners[address.address][owner_key] = owner
    reuse = tuple(
        AddressReuse(address=address, owners=tuple(group[k] for k in sorted(group)))
        for address, group in sorted(owners.items()) if len(group) > 1
    )
    ovs_databases = []
    seen_ovs = set()
    for capture in sorted(ovs_evidence or [], key=lambda e: (e.device_id, e.database_scope_id)):
        key = (capture.device_id, capture.database_scope_id)
        if key in seen_ovs:
            raise ValueError("duplicate device and database scope; select a capture explicitly")
        seen_ovs.add(key)
        observed_at = capture.observed_at
        if capture.status != EvidenceStatus.OBSERVED:
            status = Freshness.NOT_OBSERVED
        elif observed_at is None:
            status = Freshness.UNKNOWN
        elif observed_at > evaluated_at:
            status = Freshness.FUTURE
        elif evaluated_at - observed_at > max_age:
            status = Freshness.STALE
        else:
            status = Freshness.FRESH
        ovs_databases.append(ScopedOvsDatabase(
            device_id=capture.device_id, database_scope_id=capture.database_scope_id,
            facts=normalize_ovs(capture),
            freshness=SectionFreshness(section="ovsdb", status=status, observed_at=observed_at),
        ))
    switches = sorted(openflow_switches or [], key=lambda e: (e.device_id, e.switch_scope_id))
    if len({(e.device_id, e.switch_scope_id) for e in switches}) != len(switches):
        raise ValueError("duplicate OpenFlow scope")
    checked = []
    for switch in switches:
        observed = switch.freshness.observed_at
        if not switch.inventory.complete or switch.freshness.status == Freshness.NOT_OBSERVED:
            status = Freshness.NOT_OBSERVED
        elif observed is None:
            status = Freshness.UNKNOWN
        elif observed > evaluated_at:
            status = Freshness.FUTURE
        elif evaluated_at - observed > max_age:
            status = Freshness.STALE
        else:
            status = Freshness.FRESH
        checked.append(switch.model_copy(update={
            "freshness": SectionFreshness(section="openflow", status=status, observed_at=observed),
        }))
    return DigitalTwin(
        openflow_switches=tuple(checked),
        evaluated_at=evaluated_at, devices=tuple(devices), address_reuse=reuse,
        ovs_databases=tuple(ovs_databases),
        limitations=(
            "caller-supplied identity and scope are not independently attested",
            "address reuse is not proof of collision, adjacency or shared routing domain",
            "freshness uses supplied timestamps; it does not prove atomicity or unchanged state",
            "address inventory may be incomplete; native evidence remains authoritative",
            "no inferred links, packet-path verdicts or firewall decisions",
        ),
    )
