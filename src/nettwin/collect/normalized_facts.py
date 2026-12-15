"""Conservative interface and route facts with pointers to native evidence."""
from __future__ import annotations

from ipaddress import ip_address, ip_network
from typing import Literal

from pydantic import BaseModel, ConfigDict

from nettwin.collect.cisco_restconf import (
    CISCO_RESTCONF_INTERFACES,
    CISCO_RESTCONF_ROUTES,
    is_cisco_restconf,
)
from nettwin.collect.evidence import EvidenceEnvelope, EvidenceStatus
from nettwin.collect.fortios_rest import (
    FORTIOS_REST_INTERFACES,
    FORTIOS_REST_ROUTES,
    is_fortios_rest,
)


class EvidenceRef(BaseModel):
    model_config = ConfigDict(frozen=True)
    section: str
    pointer: str  # JSON pointer relative to source_payload


class InterfaceFact(BaseModel):
    model_config = ConfigDict(frozen=True)
    name: str
    oper_state: Literal["up", "down", "unknown"] = "unknown"
    evidence: EvidenceRef


class NextHopFact(BaseModel):
    model_config = ConfigDict(frozen=True)
    address: str | None = None
    interface: str | None = None


class RouteFact(BaseModel):
    model_config = ConfigDict(frozen=True)
    prefix: str
    table: str | None = None
    protocol: str | None = None
    next_hops: tuple[NextHopFact, ...] = ()
    evidence: EvidenceRef


class NetworkFacts(BaseModel):
    """Observed rows only: not a routing lookup or a complete network model."""

    model_config = ConfigDict(frozen=True)
    vendor: str
    device_id: str
    scope_id: str
    interfaces: tuple[InterfaceFact, ...]
    routes: tuple[RouteFact, ...]
    limitations: tuple[str, ...]


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value.strip() else None


def _address(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(ip_address(value))
    except ValueError:
        return None


def _prefix(value: object, family: int | None = None) -> str | None:
    if value == "default" and family in (4, 6):
        return "0.0.0.0/0" if family == 4 else "::/0"
    if not isinstance(value, str):
        return None
    try:
        network = ip_network(value, strict=True)
    except ValueError:
        return None
    if family is not None and network.version != family:
        return None
    return str(network)


def normalize_facts(envelope: EvidenceEnvelope) -> NetworkFacts:
    """Keep row provenance and all reported hops; leave unevidenced fields unknown."""
    interfaces = []
    routes = []
    limitations = ["acquisition does not establish parser completeness or forwarding"]
    payload = envelope.source_payload

    def rows(section: str, field: str):
        status = envelope.sections.get(section)
        if status is None or status.status != EvidenceStatus.OBSERVED:
            limitations.append(f"{section}: not observed")
            return
        if envelope.vendor == "linux":
            sections = payload.get("sections", {})
            record = sections.get(section, {}) if isinstance(sections, dict) else {}
            data = record.get("data") if isinstance(record, dict) else None
            pointer = f"/sections/{section}/data"
        else:
            data = payload.get(field)
            pointer = f"/{field}"
        if not isinstance(data, list):
            limitations.append(f"{section}: invalid row container")
            return
        for index, row in enumerate(data):
            if isinstance(row, dict):
                yield row, EvidenceRef(section=section, pointer=f"{pointer}/{index}")
            else:
                limitations.append(f"{section}: invalid row {index}")

    vendor = envelope.vendor
    rest = is_fortios_rest(envelope)
    restconf = is_cisco_restconf(envelope)
    interface_section = {
        "linux": "links", "cisco_ios": "show ip interface brief",
        "fortigate_fortios": "get system interface",
    }[vendor]
    if rest:
        interface_section = FORTIOS_REST_INTERFACES
    elif restconf:
        interface_section = CISCO_RESTCONF_INTERFACES
    for row, ref in rows(interface_section, "interfaces"):
        name = _text(row.get("ifname" if vendor == "linux" else "name"))
        if name is None:
            limitations.append(f"{ref.pointer}: missing interface name")
            continue
        # FortiOS administrative enable and IOS protocol labels are not
        # independent proof of operational link state.
        raw = _text(row.get("operstate")) if vendor == "linux" else (
            _text(row.get("oper_state")) if rest or restconf else None
        )
        state = raw.lower() if raw and raw.lower() in {"up", "down"} else "unknown"
        interfaces.append(InterfaceFact(name=name, oper_state=state, evidence=ref))

    route_sections = {
        "linux": (("routes_v4", 4), ("routes_v6", 6)),
        "cisco_ios": (("show ip route", 4),),
        "fortigate_fortios": (("get router info routing-table all", 4),),
    }[vendor]
    if rest:
        route_sections = ((FORTIOS_REST_ROUTES, 4),)
        limitations.append("REST monitor routes are experimental inventory, not candidate forwarding evidence")
    if restconf:
        route_sections = ((CISCO_RESTCONF_ROUTES, 4),)
        limitations.append("RESTCONF routing-state is experimental inventory, not candidate forwarding evidence")
    for section, family in route_sections:
        for row, ref in rows(section, "routes"):
            prefix = _prefix(row.get("dst" if vendor == "linux" else "prefix"), family)
            if prefix is None:
                limitations.append(f"{ref.pointer}: invalid or missing prefix")
                continue
            table_value = row.get("table" if vendor == "linux" or restconf else "vrf")
            table = str(table_value) if type(table_value) is int else _text(table_value)
            if vendor == "linux":
                native_hops = row.get("nexthops")
                candidates = native_hops if isinstance(native_hops, list) else [row]
                address_key, interface_key = "gateway", "dev"
            elif vendor == "cisco_ios":
                candidates = row.get("next_hops", [])
                address_key, interface_key = "next_hop", "outgoing_interface"
            else:
                candidates = [row]
                address_key, interface_key = "next_hop", "interface"
            hops = []
            if not isinstance(candidates, list):
                limitations.append(f"{ref.pointer}: invalid next-hop container")
                candidates = []
            for candidate in candidates:
                if not isinstance(candidate, dict):
                    limitations.append(f"{ref.pointer}: invalid next-hop row")
                    continue
                address = _address(candidate.get(address_key))
                interface = _text(candidate.get(interface_key))
                if candidate.get(address_key) is not None and address is None:
                    limitations.append(f"{ref.pointer}: unparsed next-hop address")
                if address is not None or interface is not None:
                    hops.append(NextHopFact(address=address, interface=interface))
            routes.append(RouteFact(prefix=prefix, table=table, protocol=_text(row.get("protocol")),
                                    next_hops=tuple(hops), evidence=ref))
    return NetworkFacts(vendor=vendor, device_id=envelope.device_id, scope_id=envelope.scope_id,
                        interfaces=tuple(interfaces), routes=tuple(routes),
                        limitations=tuple(limitations))
