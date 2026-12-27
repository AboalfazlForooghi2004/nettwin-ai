"""Independently authenticated SSH hops over explicit TCP forwarding.

Experimental transport foundation. Never falls back to remote CLI SSH or
trust-on-first-use. Each destination is authenticated by a local SSH client.
"""
from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network
from typing import Any

MAX_HOPS = 8


class VerifiedChainError(ValueError):
    """Fixed diagnostic without remote output or credentials."""


@dataclass(frozen=True)
class VerifiedHop:
    host: str
    username: str = field(repr=False)
    password: str = field(repr=False)


def _validate(
    hops: Sequence[VerifiedHop], allowed_cidrs: Sequence[str], timeout: float,
) -> None:
    try:
        if not 1 <= len(hops) <= MAX_HOPS or not 1 <= timeout <= 120:
            raise ValueError
        networks = tuple(IPv4Network(cidr) for cidr in allowed_cidrs)
        if not networks or any(network.prefixlen == 0 for network in networks):
            raise ValueError
        seen = set()
        for hop in hops:
            address = IPv4Address(hop.host)
            if (
                str(address) != hop.host
                or address in seen
                or address.is_multicast
                or address.is_unspecified
                or address.is_loopback
                or address.is_link_local
                or address == IPv4Address("255.255.255.255")
                or not any(address in network for network in networks)
                or not hop.username.strip()
                or not hop.password
            ):
                raise ValueError
            seen.add(address)
    except (ValueError, TypeError, AttributeError):
        raise VerifiedChainError("Invalid or unauthorized SSH chain.") from None


def _close(resource: Any) -> None:
    try:
        resource.close()
    except Exception:
        pass


@contextmanager
def open_verified_chain(
    hops: Sequence[VerifiedHop], *, allowed_cidrs: Sequence[str], timeout: float = 15.0,
) -> Iterator[Any]:
    """Yield the final client; close all acquired resources on exit.

    Requires preverified keys in local known_hosts for every hop and
    direct-tcpip support on intermediate servers. Timeouts are per operation,
    not a global deadline. No discovery or command execution is performed.
    """
    path = tuple(hops)
    _validate(path, allowed_cidrs, timeout)
    try:
        import paramiko
    except ImportError:
        raise VerifiedChainError("Install the optional collect extra.") from None

    with ExitStack() as stack:
        previous = None
        for index, hop in enumerate(path):
            try:
                channel = None
                if previous is not None:
                    transport = previous.get_transport()
                    if (
                        transport is None
                        or not transport.is_active()
                        or not transport.is_authenticated()
                    ):
                        raise VerifiedChainError("Parent SSH transport unavailable.")
                    channel = transport.open_channel(
                        "direct-tcpip", (hop.host, 22), ("127.0.0.1", 0), timeout=timeout,
                    )
                    stack.callback(_close, channel)
                client = paramiko.SSHClient()
                stack.callback(_close, client)
                client.load_system_host_keys()
                client.set_missing_host_key_policy(paramiko.RejectPolicy())
                client.connect(
                    hostname=hop.host, port=22, username=hop.username,
                    password=hop.password, sock=channel, timeout=timeout,
                    banner_timeout=timeout, auth_timeout=timeout,
                    channel_timeout=timeout, allow_agent=False, look_for_keys=False,
                )
                transport = client.get_transport()
                if (
                    transport is None
                    or not transport.is_active()
                    or not transport.is_authenticated()
                ):
                    raise VerifiedChainError("SSH authentication not established.")
                previous = client
            except Exception:
                raise VerifiedChainError(
                    f"SSH hop {index + 1} failed: forwarding, trust or authentication unavailable."
                ) from None
        yield previous
