"""Experimental, offline IOS XE RESTCONF adapter using operational YANG data."""
from __future__ import annotations

from collections.abc import Mapping
from ipaddress import IPv4Address, IPv4Interface, IPv4Network, ip_address
from types import MappingProxyType

from nettwin.collect.evidence import EvidenceEnvelope, EvidenceSection, EvidenceStatus
from nettwin.collect.rest_evidence import capture_interval, decode_rest_object
from nettwin.collect.rest_transport import MAX_RESPONSE_BYTES, YANG_JSON_MEDIA
from nettwin.collect.transport import ReadResult, ReadStatus, TransportKind

_HARDWARE = "Cisco-IOS-XE-device-hardware-oper:device-hardware-data"
_INTERFACES = "Cisco-IOS-XE-interfaces-oper:interfaces"
_ROUTING = "ietf-routing:routing-state"
CISCO_RESTCONF_IDENTITY = f"/restconf/data/{_HARDWARE}"
CISCO_RESTCONF_INTERFACES = f"/restconf/data/{_INTERFACES}"
CISCO_RESTCONF_ROUTES = f"/restconf/data/{_ROUTING}"
CISCO_RESTCONF_RESOURCES = MappingProxyType({
    "identity": CISCO_RESTCONF_IDENTITY,
    "interfaces": CISCO_RESTCONF_INTERFACES,
    "routes": CISCO_RESTCONF_ROUTES,
})
_SOURCE = "cisco_iosxe_restconf"
_IPV4_FAMILIES = {"ipv4", "ietf-routing:ipv4", "ietf-ipv4-unicast-routing:ipv4-unicast"}
_IPV6_FAMILIES = {"ipv6", "ietf-routing:ipv6", "ietf-ipv6-unicast-routing:ipv6-unicast"}
_DOWN = {"if-oper-state-no-pass", "if-oper-state-lower-layer-down", "if-oper-state-not-present"}


def is_cisco_restconf(envelope: EvidenceEnvelope) -> bool:
    return (
        envelope.vendor == "cisco_ios"
        and envelope.source_payload.get("collection_source") == _SOURCE
    )


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value.strip() and value == value.strip() else None


def _identity(payload: dict, expected_serial: str) -> dict | None:
    root = payload.get(_HARDWARE)
    hardware = root.get("device-hardware") if isinstance(root, dict) else None
    if not isinstance(hardware, dict):
        return None
    inventory = hardware.get("device-inventory")
    system = hardware.get("device-system-data")
    if (
        not isinstance(inventory, list) or not isinstance(system, dict)
        or any(not isinstance(item, dict) or not _text(item.get("hw-type")) for item in inventory)
    ):
        return None
    chassis = [item for item in inventory if item["hw-type"] == "hw-type-chassis"]
    software = system.get("software-version")
    # Stacks / multi-chassis systems require a separate explicit identity policy.
    if len(chassis) != 1 or chassis[0].get("serial-number") != expected_serial:
        return None
    if not isinstance(software, str) or not software.strip():
        return None
    return {
        "serial": expected_serial, "version": software,
        "model": _text(chassis[0].get("part-number")),
    }


def _interfaces(payload: dict) -> list[dict] | None:
    root = payload.get(_INTERFACES)
    entries = root.get("interface") if isinstance(root, dict) else None
    if not isinstance(entries, list):
        return None
    names = set()
    rows = []
    for index, item in enumerate(entries):
        name = _text(item.get("name")) if isinstance(item, dict) else None
        if name is None or name in names:
            return None
        names.add(name)
        address, mask = item.get("ipv4"), item.get("ipv4-subnet-mask")
        addresses = []
        if address is not None or mask is not None:
            if not isinstance(address, str):
                return None
            try:
                ip = IPv4Address(address)
                if mask is None and ip.is_unspecified:
                    pass
                elif not isinstance(mask, str):
                    return None
                else:
                    parsed = IPv4Interface(f"{ip}/{mask}")
                    if IPv4Address(mask) != parsed.netmask:
                        return None
                    if not ip.is_unspecified:
                        addresses.append(str(parsed))
            except ValueError:
                return None
        oper = item.get("oper-status")
        if oper is not None and not isinstance(oper, str):
            return None
        state = "up" if oper == "if-oper-state-ready" else "down" if oper in _DOWN else "unknown"
        rows.append({
            "name": name, "ip_addresses": addresses, "oper_state": state,
            "vrf": _text(item.get("vrf")),
            "source_pointer": f"/rest_records/interfaces/response/{_INTERFACES}/interface/{index}",
        })
    return rows


def _leaf(row: dict, key: str) -> object:
    """Cisco's legacy module and the IETF IPv4 augment use distinct leaf names."""
    qualified = f"ietf-ipv4-unicast-routing:{key}"
    if key in row and qualified in row:
        raise ValueError("ambiguous YANG leaf")
    return row.get(key, row.get(qualified))


def _hop(row: dict) -> dict | None:
    address = _leaf(row, "next-hop-address")
    interface = row.get("outgoing-interface")
    if address is not None and not isinstance(address, str):
        raise ValueError("invalid IPv4 next hop")
    if interface is not None and not _text(interface):
        raise ValueError("invalid outgoing interface")
    ip = IPv4Address(address) if address is not None else None
    normalized = str(ip) if ip is not None and not ip.is_unspecified else None
    if normalized is None and interface is None:
        return None
    return {"next_hop": normalized, "outgoing_interface": interface}


def _next_hops(route: dict) -> tuple[list[dict], str | None]:
    raw = route.get("next-hop")
    if raw is None:
        return [], None
    if not isinstance(raw, dict):
        raise ValueError("unsupported next-hop shape")
    special = raw.get("special-next-hop")
    multiple = raw.get("next-hop-list")
    single_present = any(key in raw for key in (
        "next-hop-address", "ietf-ipv4-unicast-routing:next-hop-address", "outgoing-interface",
    ))
    if sum((special is not None, multiple is not None, single_present)) > 1:
        raise ValueError("conflicting next-hop choices")
    if special is not None:
        if not _text(special):
            raise ValueError("invalid special next hop")
        return [], special
    if multiple is not None:
        entries = multiple.get("next-hop") if isinstance(multiple, dict) else None
        if not isinstance(entries, list) or not entries or any(not isinstance(i, dict) for i in entries):
            raise ValueError("unsupported next-hop list")
        parsed = [_hop(item) for item in entries]
        if any(item is None for item in parsed):
            raise ValueError("incomplete next-hop list")
        return parsed, None
    if not single_present and raw:
        raise ValueError("unsupported next-hop choice")
    hop = _hop(raw)
    return [hop] if hop is not None else [], None


def _routes(payload: dict) -> list[dict] | None:
    root = payload.get(_ROUTING)
    instances = root.get("routing-instance") if isinstance(root, dict) else None
    if not isinstance(instances, list) or not instances:
        return None
    seen_instances = set()
    rows = []
    for i, instance in enumerate(instances):
        name = _text(instance.get("name")) if isinstance(instance, dict) else None
        if name is None or "/" in name or name in seen_instances:
            return None
        seen_instances.add(name)
        ribs = instance.get("ribs")
        entries = ribs.get("rib") if isinstance(ribs, dict) else None
        if not isinstance(entries, list):
            return None
        seen_ribs = set()
        for j, rib in enumerate(entries):
            rib_name = _text(rib.get("name")) if isinstance(rib, dict) else None
            if rib_name is None or "/" in rib_name or rib_name in seen_ribs:
                return None
            seen_ribs.add(rib_name)
            family = _text(rib.get("address-family"))
            if family in _IPV6_FAMILIES:
                continue  # Deliberately IPv4-only inventory.
            if family not in _IPV4_FAMILIES:
                return None
            route_container = rib.get("routes")
            route_list = route_container.get("route") if isinstance(route_container, dict) else None
            if not isinstance(route_list, list):
                return None
            for k, route in enumerate(route_list):
                if not isinstance(route, dict):
                    return None
                try:
                    prefix = _leaf(route, "destination-prefix")
                    if not isinstance(prefix, str) or "/" not in prefix:
                        return None
                    network = IPv4Network(prefix, strict=True)
                    hops, special = _next_hops(route)
                except (ValueError, TypeError):
                    return None
                rows.append({
                    "prefix": str(network), "protocol": _text(route.get("source-protocol")),
                    "table": f"{name}/{rib_name}", "routing_instance": name, "rib": rib_name,
                    "next_hops": hops, "special_next_hop": special,
                    "source_pointer": (
                        f"/rest_records/routes/response/{_ROUTING}/routing-instance/{i}"
                        f"/ribs/rib/{j}/routes/route/{k}"
                    ),
                })
    return rows


def from_cisco_restconf(
    results: Mapping[str, ReadResult],
    *,
    device_id: str,
    scope_id: str,
    expected_serial: str,
    expected_host: str,
    expected_port: int = 443,
) -> EvidenceEnvelope:
    """Normalize caller-supplied same-target RESTCONF acquisition results.

    Requested endpoint and chassis serial checks do not attest the identity
    beyond the transport's TLS verification or prove capture atomicity.
    """
    if not _text(expected_serial):
        raise ValueError("expected chassis serial is required")
    try:
        if "%" in expected_host or type(expected_port) is not int or not 1 <= expected_port <= 65535:
            raise ValueError
        endpoint = (str(ip_address(expected_host)), expected_port)
    except (ValueError, TypeError):
        raise ValueError("invalid expected management endpoint") from None
    if set(results) - set(CISCO_RESTCONF_RESOURCES):
        raise ValueError("unsupported IOS XE RESTCONF resource")
    if sum(len(r.body) for r in results.values() if isinstance(r.body, bytes)) > MAX_RESPONSE_BYTES:
        raise ValueError("combined RESTCONF evidence exceeds size limit")

    sections = {}
    records = {}
    warnings = []
    intervals = []
    identity = None
    interfaces = []
    routes = []

    for resource, section in CISCO_RESTCONF_RESOURCES.items():
        record = results.get(resource)
        if record is None:
            sections[section] = EvidenceSection(status=EvidenceStatus.MISSING)
            continue
        interval = capture_interval(record)
        if interval is not None:
            intervals.append(interval)
        payload = decode_rest_object(record) if record.status == ReadStatus.OK else None
        records[resource] = {
            "transport": record.transport, "status": record.status,
            "endpoint": list(record.endpoint) if record.endpoint is not None else None,
            "http_status": record.http_status,
            "started_at": interval[0].isoformat() if interval else None,
            "finished_at": interval[1].isoformat() if interval else None,
            "response": payload,
        }
        status = EvidenceStatus.UNKNOWN
        reason = "unsupported YANG response or chassis identity not established"
        if record.transport != TransportKind.REST_HTTPS or (
            record.resource_id != resource
            and not (record.status == ReadStatus.UNSUPPORTED and record.resource_id is None)
        ):
            reason = "transport or resource mismatch"
        elif record.status != ReadStatus.OK:
            status = EvidenceStatus.FAILED
            reason = "RESTCONF acquisition failed"
        elif record.endpoint != endpoint:
            reason = "requested endpoint mismatch or unavailable"
        elif (
            interval is None or record.http_status != 200
            or record.media_type != YANG_JSON_MEDIA or payload is None
        ):
            reason = "invalid acquisition metadata or YANG JSON"
        elif "ietf-restconf:errors" in payload:
            status = EvidenceStatus.FAILED
            reason = "RESTCONF error response"
        elif resource == "identity":
            identity = _identity(payload, expected_serial)
            if identity is not None:
                status = EvidenceStatus.OBSERVED
        elif identity is None:
            reason = "chassis identity not established for capture"
        else:
            rows = _interfaces(payload) if resource == "interfaces" else _routes(payload)
            if rows is not None:
                if resource == "interfaces":
                    interfaces = rows
                else:
                    routes = rows
                status = EvidenceStatus.OBSERVED
        if status != EvidenceStatus.OBSERVED:
            warnings.append(f"{resource}: {reason}")
        sections[section] = EvidenceSection(
            status=status,
            observed_at=interval[0] if interval and status == EvidenceStatus.OBSERVED else None,
        )
    valid_bounds = intervals and len(intervals) == len(results)
    return EvidenceEnvelope(
        vendor="cisco_ios", device_id=device_id, scope_id=scope_id,
        started_at=min(interval[0] for interval in intervals) if valid_bounds else None,
        finished_at=max(interval[1] for interval in intervals) if valid_bounds else None,
        sections=sections,
        source_payload={
            "collection_source": _SOURCE, "rest_records": records, "status": identity,
            "interfaces": interfaces, "routes": routes, "warnings": warnings,
        },
    )
