"""Query the live Linux routing decision without sending packets."""
from __future__ import annotations

import ipaddress
import json
import subprocess
from typing import Any


def route_lookup(
    destination: str, *, source: str | None = None, mark: int | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Return kernel routing evidence, not an end-to-end connectivity verdict."""
    dst = ipaddress.ip_address(destination)
    if getattr(dst, "scope_id", None):
        raise ValueError("scoped IPv6 addresses are not supported")
    command = ["ip", "-j", f"-{dst.version}", "route", "get", str(dst)]
    if source is not None:
        src = ipaddress.ip_address(source)
        if src.version != dst.version or getattr(src, "scope_id", None):
            raise ValueError("source must be an unscoped address of the destination family")
        command.extend(["from", str(src)])
    if mark is not None:
        if not 0 <= mark <= 0xFFFFFFFF:
            raise ValueError("mark must be an unsigned 32-bit integer")
        command.extend(["mark", hex(mark)])
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    result: dict[str, Any] = {
        "status": "unknown", "command": command,
        "scope": "current-network-namespace",
        "destination": str(dst), "source": source, "mark": mark,
        "limitations": [
            "Live kernel route lookup only; no packets sent.",
            "Does not evaluate nftables, NAT, neighbor state, or remote reachability.",
            "No ingress interface or transport selectors supplied.",
            "The kernel may select a route based on the invoking account and current state.",
        ],
    }
    try:
        proc = subprocess.run(
            command, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=timeout, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        result["error"] = str(exc)
        return result
    if proc.returncode:
        result.update(returncode=proc.returncode, error=proc.stderr.strip()[:1000])
        return result
    try:
        records = json.loads(proc.stdout)
        if not isinstance(records, list) or not records or not all(
            isinstance(record, dict) for record in records
        ):
            raise ValueError("unexpected route JSON")
    except ValueError as exc:
        result["error"] = str(exc)
        return result
    result.update(status="observed", routes=records)
    return result
