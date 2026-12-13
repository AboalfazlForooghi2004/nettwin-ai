"""Conservative comparison of Linux snapshot evidence."""
from __future__ import annotations

import json
from collections import Counter
from typing import Any

from nettwin.linux_snapshot import COMMANDS, SCHEMA_VERSION


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def compare_snapshots(before: dict, after: dict) -> dict:
    """Compare observed records, preserving policy ordering and uncertainty."""
    for snapshot in (before, after):
        if not isinstance(snapshot, dict) or snapshot.get("schema_version") != SCHEMA_VERSION:
            raise ValueError("unsupported snapshot schema")
        if snapshot.get("scope") != "current-network-namespace":
            raise ValueError("unsupported snapshot scope")
        if not isinstance(snapshot.get("sections"), dict):
            raise ValueError("missing snapshot sections")
    changes = {}
    for name in COMMANDS:
        left, right = (s["sections"].get(name) for s in (before, after))
        if not all(isinstance(s, dict) and s.get("status") == "ok" for s in (left, right)):
            changes[name] = {"status": "unknown", "reason": "missing or incomplete evidence"}
            continue
        a, b = left.get("data"), right.get("data")
        if name == "nftables":
            a, b = (x.get("nftables") if isinstance(x, dict) else None for x in (a, b))
        if not isinstance(a, list) or not isinstance(b, list):
            changes[name] = {"status": "unknown", "reason": "invalid evidence shape"}
            continue
        aa, bb = [_canonical(x) for x in a], [_canonical(x) for x in b]
        ac, bc = Counter(aa), Counter(bb)
        added = [json.loads(x) for x in sorted((bc - ac).elements())]
        removed = [json.loads(x) for x in sorted((ac - bc).elements())]
        reordered = not added and not removed and aa != bb
        changes[name] = {
            "status": "changed" if added or removed or reordered else "unchanged",
            "added": added, "removed": removed, "order_changed": reordered,
        }
    statuses = {s["status"] for s in changes.values()}
    return {
        "schema_version": SCHEMA_VERSION,
        "comparison": "observed-records",
        "scope_identity_verified": False,
        "complete": "unknown" not in statuses,
        "changed": "changed" in statuses,
        "sections": changes,
        "limitations": [
            "Snapshots are non-atomic and may be from different hosts or namespaces.",
            "Raw record changes may include counters, lifetimes and other runtime state.",
            "Record differences do not establish semantic policy or reachability changes.",
        ],
    }
