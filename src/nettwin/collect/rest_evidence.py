"""Shared bounded JSON decoding and capture metadata for offline REST adapters."""
from __future__ import annotations

import json
import math
from datetime import datetime
from ipaddress import ip_address
from typing import Any

from nettwin.collect.rest_transport import MAX_RESPONSE_BYTES
from nettwin.collect.transport import ReadResult


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("ambiguous response object")
        result[key] = value
    return result


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("nonfinite response number")
    return number


def _reject_constant(_value: str) -> None:
    raise ValueError("nonfinite response constant")


def decode_rest_object(record: ReadResult) -> dict[str, Any] | None:
    if not isinstance(record.body, bytes) or len(record.body) > MAX_RESPONSE_BYTES:
        return None
    try:
        value = json.loads(
            record.body.decode("utf-8"), object_pairs_hook=_unique_pairs,
            parse_float=_finite_float, parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def capture_interval(record: ReadResult) -> tuple[datetime, datetime] | None:
    start, end = record.started_at, record.finished_at
    if (
        not isinstance(start, datetime) or not isinstance(end, datetime)
        or start.utcoffset() is None or end.utcoffset() is None or start > end
    ):
        return None
    return start, end


def management_endpoint(host: str, port: int) -> tuple[str, int]:
    """Canonical literal endpoint; reachability and authorization are separate."""
    try:
        if "%" in host or type(port) is not int or not 1 <= port <= 65535:
            raise ValueError
        address = ip_address(host)
        if address.is_unspecified or address.is_multicast:
            raise ValueError
    except (ValueError, TypeError):
        raise ValueError("invalid expected management endpoint") from None
    return str(address), port
