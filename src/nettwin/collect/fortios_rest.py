"""Experimental FortiOS monitor API evidence adapter for acquired REST results.

No HTTP requests are made here. Public examples establish a narrow candidate
schema; other response shapes stay unknown until there is version-specific lab
evidence. The caller supplies the authorized device, serial and VDOM binding.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from types import MappingProxyType

from nettwin.collect.evidence import EvidenceEnvelope, EvidenceSection, EvidenceStatus
from nettwin.collect.rest_evidence import capture_interval, decode_rest_object, management_endpoint
from nettwin.collect.rest_transport import JSON_MEDIA, MAX_RESPONSE_BYTES
from nettwin.collect.transport import ReadResult, ReadStatus, TransportKind

FORTIOS_REST_IDENTITY = "/api/v2/monitor/system/status"
FORTIOS_REST_INTERFACES = "/api/v2/monitor/system/interface"
FORTIOS_REST_ROUTES = "/api/v2/monitor/router/ipv4/select"
FORTIOS_REST_RESOURCES = MappingProxyType({
    "identity": FORTIOS_REST_IDENTITY,
    "interfaces": FORTIOS_REST_INTERFACES,
    "routes": FORTIOS_REST_ROUTES,
})
_SOURCE = "fortios_rest"
_VERSION = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+")
_MODEL = re.compile(r"FortiGate(?:[- ].+)?")
_ENDPOINT_NAMES = {
    "identity": ("system", "status"),
    "interfaces": ("system", "interface"),
    "routes": ("router", "ipv4"),
}


def is_fortios_rest(envelope: EvidenceEnvelope) -> bool:
    return (
        envelope.vendor == "fortigate_fortios"
        and envelope.source_payload.get("collection_source") == _SOURCE
    )


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value and value == value.strip() else None


def _complete(payload: dict, count: int) -> bool:
    if payload.get("limit_reached", False) is not False:
        return False
    if payload.get("q_limited_permission", False) is not False:
        return False
    if "matched_count" in payload:
        return type(payload["matched_count"]) is int and payload["matched_count"] == count
    return True


def _pointer_part(value: str) -> str:
    return value.replace("~", "~0").replace("/", "~1")


def _interfaces(payload: dict, vdom: str) -> list[dict] | None:
    results = payload.get("results")
    if not isinstance(results, dict) or not _complete(payload, len(results)):
        return None
    rows = []
    for key, item in sorted(results.items()):
        if (
            not isinstance(item, dict) or not _text(key) or item.get("name") != key
            or item.get("vdom", vdom) != vdom
            or item.get("q_limited_permission", False) is not False
        ):
            return None
        address = item.get("ip")
        mask = item.get("mask")
        link = item.get("link")
        if (
            not isinstance(address, str) or type(mask) is not int or not 0 <= mask <= 32
            or (link is not None and type(link) is not bool)
        ):
            return None
        try:
            ip = IPv4Interface(f"{IPv4Address(address)}/{mask}")
        except ValueError:
            return None
        rows.append({
            "name": key,
            "ip_addresses": [] if ip.ip.is_unspecified else [str(ip)],
            "oper_state": "up" if link is True else "down" if link is False else "unknown",
            "vdom": vdom,
            "source_pointer": f"/rest_records/interfaces/response/results/{_pointer_part(key)}",
        })
    return rows


def _routes(payload: dict, vdom: str) -> list[dict] | None:
    results = payload.get("results")
    if not isinstance(results, list) or not _complete(payload, len(results)):
        return None
    rows = []
    for index, item in enumerate(results):
        if (
            not isinstance(item, dict)
            or type(item.get("ip_version", 4)) is not int or item.get("ip_version", 4) != 4
            or item.get("vdom", vdom) != vdom
            or item.get("q_limited_permission", False) is not False
        ):
            return None
        prefix, gateway = item.get("ip_mask"), item.get("gateway")
        protocol = _text(item.get("type"))
        interface = item.get("interface")
        if (
            not isinstance(prefix, str) or "/" not in prefix or not isinstance(gateway, str)
            or protocol is None or not isinstance(interface, str)
            or interface != interface.strip()
        ):
            return None
        try:
            network = IPv4Network(prefix, strict=True)
            next_hop = IPv4Address(gateway)
        except ValueError:
            return None
        # The monitor API examples are VDOM-scoped, not proof of a routing VRF.
        # Preserve only an explicit numeric VRF if actually supplied.
        vrf = item.get("vrf")
        table = str(vrf) if type(vrf) is int and vrf >= 0 else None
        rows.append({
            "prefix": str(network),
            "protocol": "connected" if protocol == "connect" else protocol,
            "next_hop": None if next_hop.is_unspecified else str(next_hop),
            "interface": interface or None,
            "vrf": table,
            "vdom": vdom,
            "source_pointer": f"/rest_records/routes/response/results/{index}",
        })
    return rows


def from_fortios_rest(
    results: Mapping[str, ReadResult],
    *,
    device_id: str,
    scope_id: str,
    expected_serial: str,
    expected_vdom: str,
    expected_host: str | None = None,
    expected_port: int = 443,
) -> EvidenceEnvelope:
    """Normalize narrow monitor responses with native section and row provenance.

    Caller-supplied results must belong to one explicitly authorized capture.
    Serial/VDOM comparisons are consistency checks, not independent identity
    attestation. When expected_host is supplied, successful reads must also
    match the endpoint and JSON media type; the legacy offline API remains
    available for endpoint-less captures. Missing, mismatched and partial
    responses never yield facts.
    """
    if not _text(expected_serial) or not _text(expected_vdom):
        raise ValueError("expected serial and VDOM are required")
    endpoint = management_endpoint(expected_host, expected_port) if expected_host is not None else None
    if set(results) - set(FORTIOS_REST_RESOURCES):
        raise ValueError("unsupported FortiOS REST resource")
    if sum(len(r.body) for r in results.values() if isinstance(r.body, bytes)) > MAX_RESPONSE_BYTES:
        raise ValueError("combined REST evidence exceeds size limit")

    sections = {}
    records = {}
    warnings = []
    intervals = []
    identity = None
    interfaces = []
    routes = []

    for resource, section in FORTIOS_REST_RESOURCES.items():
        record = results.get(resource)
        if record is None:
            sections[section] = EvidenceSection(status=EvidenceStatus.MISSING)
            continue
        interval = capture_interval(record)
        if interval is not None:
            intervals.append(interval)
        payload = decode_rest_object(record) if record.status == ReadStatus.OK else None
        records[resource] = {
            "transport": record.transport,
            "status": record.status,
            "http_status": record.http_status,
            "media_type": record.media_type,
            "endpoint": list(record.endpoint) if record.endpoint is not None else None,
            "started_at": interval[0].isoformat() if interval else None,
            "finished_at": interval[1].isoformat() if interval else None,
            "response": payload,
        }
        status = EvidenceStatus.UNKNOWN
        reason = "response schema or identity not established"
        if record.transport != TransportKind.REST_HTTPS or (
            record.resource_id != resource
            and not (record.status == ReadStatus.UNSUPPORTED and record.resource_id is None)
        ):
            reason = "transport or resource mismatch"
        elif record.status != ReadStatus.OK:
            status = EvidenceStatus.FAILED
            reason = "REST acquisition failed"
        elif endpoint is not None and record.endpoint != endpoint:
            reason = "requested endpoint mismatch or unavailable"
        elif interval is None or record.http_status != 200 or payload is None:
            reason = "invalid acquisition metadata or JSON"
        elif endpoint is not None and record.media_type != JSON_MEDIA:
            reason = "unsupported monitor API media type"
        elif payload.get("status") == "error":
            status = EvidenceStatus.FAILED
            reason = "FortiOS API reported failure"
        elif (
            payload.get("status") == "success"
            and payload.get("http_status", 200) == 200
            and payload.get("http_method") == "GET"
            and (payload.get("path"), payload.get("name")) == _ENDPOINT_NAMES[resource]
            and (resource != "routes" or payload.get("action", "select") == "select")
            and payload.get("serial") == expected_serial
            and payload.get("vdom") == expected_vdom
            and isinstance(payload.get("version"), str)
            and _VERSION.fullmatch(payload["version"])
        ):
            if resource == "identity":
                info = payload.get("results")
                if (
                    isinstance(info, dict)
                    and isinstance(info.get("model_name"), str)
                    and _MODEL.fullmatch(info["model_name"])
                    and _text(info.get("hostname"))
                    and _complete(payload, 1)
                ):
                    identity = {
                        "hostname": info["hostname"], "model": info["model_name"],
                        "serial": expected_serial, "version": payload["version"],
                        "build": payload.get("build"), "vdom": expected_vdom,
                    }
                    status = EvidenceStatus.OBSERVED
            elif (
                identity is not None and payload["version"] == identity["version"]
                and (payload.get("build") is None or identity["build"] is None
                     or payload["build"] == identity["build"])
            ):
                rows = (
                    _interfaces(payload, expected_vdom) if resource == "interfaces"
                    else _routes(payload, expected_vdom)
                )
                if rows is not None:
                    if resource == "interfaces":
                        interfaces = rows
                    else:
                        routes = rows
                    status = EvidenceStatus.OBSERVED
                else:
                    reason = "partial or unsupported monitor rows"
            else:
                reason = "device identity or firmware consistency not established"
        if status != EvidenceStatus.OBSERVED:
            warnings.append(f"{resource}: {reason}")
        sections[section] = EvidenceSection(
            status=status,
            observed_at=interval[0] if interval and status == EvidenceStatus.OBSERVED else None,
        )
    valid_bounds = intervals and len(intervals) == len(results)
    return EvidenceEnvelope(
        vendor="fortigate_fortios", device_id=device_id, scope_id=scope_id,
        started_at=min(interval[0] for interval in intervals) if valid_bounds else None,
        finished_at=max(interval[1] for interval in intervals) if valid_bounds else None,
        sections=sections,
        source_payload={
            "collection_source": _SOURCE, "rest_records": records, "status": identity,
            "interfaces": interfaces, "routes": routes, "warnings": warnings,
        },
    )
