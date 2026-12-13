"""Read-only inventory of nftables IPv4/inet translation evidence."""
from __future__ import annotations

from typing import Any

_TRANSLATIONS = frozenset({"snat", "dnat", "masquerade", "redirect"})


def inventory_nat(snapshot: dict) -> dict[str, Any]:
    """Report configured statements, never infer which translation applies."""
    result: dict[str, Any] = {
        "status": "unknown", "chains": [], "statements": [],
        "limitations": [
            "Inventory of IPv4/inet nftables rules only, including regular chains.",
            "Presence does not prove a rule matches or a translation occurs.",
            "No NAT binding, conntrack lookup, legacy iptables or packet traversal.",
        ],
    }
    try:
        if snapshot.get("schema_version") != 1 or snapshot.get("scope") != "current-network-namespace":
            raise ValueError("unsupported snapshot")
        section = snapshot["sections"]["nftables"]
        if section["status"] != "ok":
            raise ValueError("incomplete nftables evidence")
        records = section["data"]["nftables"]
        if not isinstance(records, list):
            raise ValueError("invalid nftables records")
        chains = []
        statements = []
        for record in records:
            if not isinstance(record, dict) or len(record) != 1:
                raise ValueError("invalid nftables record")
            if "chain" in record:
                chain = record["chain"]
                if chain["family"] in {"ip", "inet"} and chain.get("type") == "nat":
                    chains.append({key: chain.get(key) for key in
                                   ("family", "table", "name", "hook", "prio")})
            if "rule" in record:
                rule = record["rule"]
                if rule["family"] not in {"ip", "inet"}:
                    continue
                expressions = rule["expr"]
                if not isinstance(expressions, list):
                    raise ValueError("invalid rule expressions")
                for expr in expressions:
                    if not isinstance(expr, dict) or len(expr) != 1:
                        raise ValueError("invalid rule expression")
                    kind, operand = next(iter(expr.items()))
                    if kind in _TRANSLATIONS:
                        statements.append({
                            "family": rule["family"], "table": rule["table"],
                            "chain": rule["chain"], "handle": rule.get("handle"),
                            "kind": kind, "operand": operand,
                        })
        result.update(status="observed", chains=chains, statements=statements)
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        result["reason"] = str(exc)
    return result
