"""Read-only, versioned Linux network snapshots.

Collectors return evidence, not reachability verdicts.
"""
from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime
from typing import Any

SCHEMA_VERSION = 1
COMMANDS: dict[str, tuple[str, ...]] = {
    "links": ("ip", "-j", "-d", "link", "show"),
    "addresses": ("ip", "-j", "address", "show"),
    "bridge_vlans": ("bridge", "-j", "vlan", "show"),
    "routes_v4": ("ip", "-j", "-4", "route", "show", "table", "all"),
    "routes_v6": ("ip", "-j", "-6", "route", "show", "table", "all"),
    "rules_v4": ("ip", "-j", "-4", "rule", "show"),
    "rules_v6": ("ip", "-j", "-6", "rule", "show"),
    "nftables": ("nft", "-j", "list", "ruleset"),
}


def collect_snapshot(timeout: float = 10.0) -> dict[str, Any]:
    """Collect state from the current network namespace without changing it."""
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    started = datetime.now(UTC).isoformat()
    sections: dict[str, Any] = {}
    for name, command in COMMANDS.items():
        result: dict[str, Any] = {"command": list(command)}
        try:
            proc = subprocess.run(
                command, capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=timeout, check=False,
            )
        except FileNotFoundError:
            result.update(status="unavailable", error="command not found")
        except subprocess.TimeoutExpired:
            result.update(status="timeout", error="collection timed out")
        except OSError as exc:
            result.update(status="error", error=str(exc))
        else:
            if proc.returncode:
                result.update(
                    status="error", returncode=proc.returncode,
                    error=proc.stderr.strip()[:1000] or "command failed",
                )
            else:
                try:
                    data = json.loads(proc.stdout)
                    valid = (
                        isinstance(data, dict) and isinstance(data.get("nftables"), list)
                        if name == "nftables" else isinstance(data, list)
                    )
                    if not valid:
                        raise ValueError("unexpected JSON structure")
                except ValueError as exc:
                    result.update(status="error", error=str(exc))
                else:
                    result.update(status="ok", data=data)
        result["collected_at"] = datetime.now(UTC).isoformat()
        sections[name] = result
    return {
        "schema_version": SCHEMA_VERSION,
        "started_at": started,
        "finished_at": datetime.now(UTC).isoformat(),
        "scope": "current-network-namespace",
        "atomic": False,
        "complete": all(s["status"] == "ok" for s in sections.values()),
        "sections": sections,
    }
