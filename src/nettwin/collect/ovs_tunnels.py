"""Interpret explicitly supplied OVS tunnel options without inferring peers."""
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Literal


@dataclass(frozen=True)
class TunnelOption:
    mode: Literal["fixed", "flow", "unknown"]
    value: str | int | None = None


def endpoint(value: object) -> TunnelOption:
    if value == "flow":
        return TunnelOption("flow")
    if isinstance(value, str) and "%" not in value:
        try:
            address = ip_address(value)
            if not address.is_unspecified:
                return TunnelOption("fixed", str(address))
        except ValueError:
            pass
    return TunnelOption("unknown")


def tunnel_key(value: object) -> TunnelOption:
    if value == "flow":
        return TunnelOption("flow")
    if isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 8:
        number = int(value)
        if 0 <= number < 2**24:
            return TunnelOption("fixed", number)
    return TunnelOption("unknown")


@dataclass(frozen=True)
class TunnelOptions:
    local: TunnelOption
    remote: TunnelOption
    ingress_key: TunnelOption
    egress_key: TunnelOption
    destination_port: int | None


def interpret_options(kind: str, options: dict[str, str]) -> TunnelOptions:
    """Interpret an allowlisted subset; no defaults or connectivity claims.

    Options must be supplied by the caller from the same interface capture.
    """
    if kind not in ("vxlan", "geneve"):
        raise ValueError("unsupported tunnel kind")
    port = options.get("dst_port")
    number = None
    if isinstance(port, str) and port.isascii() and port.isdecimal() and len(port) <= 5:
        candidate = int(port)
        if 1 <= candidate <= 65535:
            number = candidate
    return TunnelOptions(
        local=endpoint(options.get("local_ip")),
        remote=endpoint(options.get("remote_ip")),
        ingress_key=tunnel_key(options.get("in_key", options.get("key"))),
        egress_key=tunnel_key(options.get("out_key", options.get("key"))),
        destination_port=number,
    )
