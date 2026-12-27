"""Conservative comparison of Linux snapshot evidence."""
from __future__ import annotations

import json
from collections import Counter
from typing import Any

from nettwin.linux_snapshot import COMMANDS, SCHEMA_VERSION


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _shared_order(records: list[str], common: Counter[str]) -> list[str]:
    remaining = common.copy()
    result = []
    for record in records:
        if remaining[record] > 0:
            result.append(record)
            remaining[record] -= 1
    return result


def _configuration_record(section: str, record: Any) -> Any:
    """Ignore only documented observational counters, not policy semantics."""
    if not isinstance(record, dict):
        return record
    if section == "links":
        return {key: value for key, value in record.items() if key not in {"stats", "stats64"}}
    if section != "nftables":
        return record
    rule = record.get("rule")
    if set(record) == {"rule"} and isinstance(rule, dict) and isinstance(rule.get("expr"), list):
        expressions = []
        for expr in rule["expr"]:
            # An anonymous counter statement is preserved; only its sampled
            # packet/byte totals are omitted. Quotas, limits and named
            # references are intentionally not normalized.
            if isinstance(expr, dict) and set(expr) == {"counter"}:
                counter = expr["counter"]
                if isinstance(counter, dict) and set(counter) == {"packets", "bytes"} and all(
                    type(value) is int and value >= 0 for value in counter.values()
                ):
                    expr = {"counter": {"packets": 0, "bytes": 0}}
            expressions.append(expr)
        return {"rule": {**rule, "expr": expressions}}
    return record


def compare_snapshots(before: dict, after: dict, *, configuration: bool = False) -> dict:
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
        # Two pre-bridge version-1 snapshots retain their historical comparison
        # boundary. A section present on only one side is still unknown.
        if name == "bridge_vlans" and all(name not in s["sections"] for s in (before, after)):
            continue
        left, right = (s["sections"].get(name) for s in (before, after))
        if not all(isinstance(s, dict) and s.get("status") == "ok" for s in (left, right)):
            changes[name] = {"status": "unknown", "reason": "missing or incomplete evidence"}
            continue
        a, b = left.get("data"), right.get("data")
        if name == "nftables":
            a, b = (x.get("nftables") if isinstance(x, dict) else None for x in (a, b))
        if not all(isinstance(records, list) and all(isinstance(r, dict) for r in records)
                   for records in (a, b)):
            changes[name] = {"status": "unknown", "reason": "invalid evidence shape"}
            continue
        if configuration:
            a = [_configuration_record(name, record) for record in a]
            b = [_configuration_record(name, record) for record in b]
        aa, bb = [_canonical(x) for x in a], [_canonical(x) for x in b]
        ac, bc = Counter(aa), Counter(bb)
        added = [json.loads(x) for x in sorted((bc - ac).elements())]
        removed = [json.loads(x) for x in sorted((ac - bc).elements())]
        # Preserve evidence of reordering even when other records were added or
        # removed. Duplicate records can make individual identity ambiguous.
        common = ac & bc
        reordered = _shared_order(aa, common) != _shared_order(bb, common)
        changes[name] = {
            "status": "changed" if added or removed or reordered else "unchanged",
            "added": added, "removed": removed, "order_changed": reordered,
        }
    statuses = {s["status"] for s in changes.values()}
    return {
        "schema_version": SCHEMA_VERSION,
        "comparison": "configuration-records" if configuration else "observed-records",
        "scope_identity_verified": False,
        "complete": "unknown" not in statuses,
        "changed": "changed" in statuses,
        "sections": changes,
        "limitations": [
            "Snapshots are non-atomic and may be from different hosts or namespaces.",
            "Only link statistics and anonymous nftables counter totals are normalized in configuration mode.",
            "Other runtime fields, handles, and ordering can still cause differences.",
            "Record differences do not establish semantic policy or reachability changes.",
            "Order comparison tracks shared record values, not unique rule identities.",
        ],
    }
