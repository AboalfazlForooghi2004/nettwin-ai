"""Scoped VXLAN/GENEVE observations from detailed Linux link evidence."""
from __future__ import annotations

from collections import Counter
from ipaddress import ip_address
from typing import Literal

from pydantic import BaseModel, ConfigDict

from nettwin.collect.evidence import EvidenceEnvelope, EvidenceStatus
from nettwin.collect.normalized_facts import EvidenceRef


class LinuxTunnel(BaseModel):
    model_config = ConfigDict(frozen=True)
    interface: str
    ifindex: int
    kind: Literal["vxlan", "geneve"]
    vni: int | None = None
    local: str | None = None
    remote: str | None = None
    group: str | None = None
    destination_port: int | None = None
    external: bool | None = None
    unmodeled_fields: tuple[str, ...] = ()
    evidence: EvidenceRef


class LinuxTunnelContext(BaseModel):
    model_config = ConfigDict(frozen=True)
    tunnels: tuple[LinuxTunnel, ...]
    limitations: tuple[str, ...]


def _integer(value, maximum):
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError("invalid reported integer")
    return value


def _address(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("invalid endpoint address")
    return str(ip_address(value))


def _boolean(value):
    if type(value) is bool:
        return value
    if type(value) is int and value in (0, 1):
        return bool(value)
    raise ValueError("invalid reported boolean")


def linux_tunnel_context(envelope: EvidenceEnvelope) -> LinuxTunnelContext:
    """Preserve native parameters without inferring peers or packet delivery."""
    if envelope.vendor != "linux":
        raise ValueError("Linux tunnel context requires Linux evidence")
    limitations = [
        "scope and namespace identity are supplied by the caller",
        "tunnel configuration does not prove a peer, underlay route or packet delivery",
        "external metadata, FDB, OVS tunnel options and encapsulation policies are not evaluated",
    ]
    coverage = envelope.sections.get("links")
    sections = envelope.source_payload.get("sections", {})
    record = sections.get("links") if isinstance(sections, dict) else None
    rows = record.get("data") if isinstance(record, dict) else None
    if coverage is None or coverage.status != EvidenceStatus.OBSERVED or not isinstance(rows, list):
        return LinuxTunnelContext(tunnels=(), limitations=(*limitations, "links: not observed or invalid"))
    names = Counter(row.get("ifname") for row in rows if isinstance(row, dict) and isinstance(row.get("ifname"), str))
    indices = Counter(row.get("ifindex") for row in rows if isinstance(row, dict) and type(row.get("ifindex")) is int)
    tunnels = []
    parsers = {"id": lambda v: _integer(v, 2**24 - 1), "local": _address,
               "remote": _address, "group": _address,
               "dstport": lambda v: _integer(v, 65535), "external": _boolean}
    for index, row in enumerate(rows):
        if not isinstance(row, dict) or not isinstance(row.get("linkinfo"), dict):
            continue
        info = row["linkinfo"]
        kind = info.get("info_kind")
        if kind not in ("vxlan", "geneve"):
            continue
        ref = EvidenceRef(section="links", pointer=f"/sections/links/data/{index}")
        name, number = row.get("ifname"), row.get("ifindex")
        if (not isinstance(name, str) or not name.strip() or name != name.strip()
                or type(number) is not int or not 1 <= number <= 2**31 - 1
                or names[name] != 1 or indices[number] != 1):
            limitations.append(f"{ref.pointer}: ambiguous or invalid tunnel identity")
            continue
        data = info.get("info_data")
        if not isinstance(data, dict):
            limitations.append(f"{ref.pointer}: tunnel parameters unavailable")
            data = {}
        values = {}
        for field, parser in parsers.items():
            if field not in data:
                continue
            try:
                values[field] = parser(data[field])
            except (TypeError, ValueError):
                limitations.append(f"{ref.pointer}: invalid {field}")
        unknown = tuple(sorted(set(data) - set(parsers)))
        if unknown:
            limitations.append(f"{ref.pointer}: additional tunnel parameters unmodeled")
        if "id" not in values:
            limitations.append(f"{ref.pointer}: fixed VNI not established")
        tunnels.append(LinuxTunnel(
            interface=name, ifindex=number, kind=kind, vni=values.get("id"),
            local=values.get("local"), remote=values.get("remote"), group=values.get("group"),
            destination_port=values.get("dstport"), external=values.get("external"),
            unmodeled_fields=unknown, evidence=ref,
        ))
    return LinuxTunnelContext(tunnels=tuple(tunnels), limitations=tuple(limitations))
