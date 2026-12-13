"""Conservative offline IPv4 RPDB model for explicitly supplied selectors."""
from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network
from typing import Any

_TABLES = {"local": 255, "main": 254, "default": 253}
_RULE_KEYS = {"priority", "src", "dst", "table", "fwmark", "fwmask", "protocol", "action"}
_ROUTE_KEYS = {"dst", "table", "dev", "gateway", "prefsrc", "protocol", "scope",
               "metric", "type", "flags"}
_TERMINAL = {"blackhole", "unreachable", "prohibit"}


def _number(value: Any) -> int:
    if isinstance(value, bool):
        raise ValueError("boolean is not a number")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return int(value, 0)
    raise ValueError("invalid numeric field")


def _table(value: Any) -> int:
    if isinstance(value, str) and value in _TABLES:
        return _TABLES[value]
    return _number(value)


def _network(value: str) -> IPv4Network:
    return IPv4Network("0.0.0.0/0" if value in ("all", "default") else value, strict=False)


def _records(snapshot: dict, name: str) -> list[dict]:
    section = snapshot["sections"][name]
    if section["status"] != "ok":
        raise ValueError(f"incomplete {name}")
    records = section["data"]
    if not isinstance(records, list) or not all(isinstance(r, dict) for r in records):
        raise ValueError(f"invalid {name}")
    return records


def offline_route(
    snapshot: dict, destination: str, *, source: str, mark: int = 0,
) -> dict:
    """Model simple IPv4 lookup rules; unsupported cases remain unknown."""
    dst, src = IPv4Address(destination), IPv4Address(source)
    if type(mark) is not int or not 0 <= mark <= 0xFFFFFFFF:
        raise ValueError("mark must be an unsigned 32-bit integer")
    result: dict[str, Any] = {
        "status": "unknown", "destination": str(dst), "source": str(src),
        "mark": mark, "trace": [],
        "limitations": [
            "Non-atomic snapshot; no live kernel or end-to-end reachability guarantee.",
            "IPv4 only; explicit source and mark; no VRF, UID, ingress or transport selectors.",
            "No ECMP, nexthop objects, link-state validation, NAT or firewall evaluation.",
        ],
    }
    try:
        if snapshot.get("schema_version") != 1 or snapshot.get("scope") != "current-network-namespace":
            raise ValueError("unsupported snapshot")
        rules = _records(snapshot, "rules_v4")
        routes = _records(snapshot, "routes_v4")
        priorities = [_number(r["priority"]) for r in rules]
        if len(set(priorities)) != len(priorities):
            raise ValueError("ambiguous equal rule priorities")
        if not rules:
            raise ValueError("empty rule evidence")
        for rule in sorted(rules, key=lambda r: _number(r["priority"])):
            if set(rule) - _RULE_KEYS:
                raise ValueError("unsupported rule fields: " + ", ".join(sorted(set(rule) - _RULE_KEYS)))
            if src not in _network(rule.get("src", "all")):
                continue
            if dst not in _network(rule.get("dst", "all")):
                continue
            if "fwmask" in rule and "fwmark" not in rule:
                raise ValueError("mask without mark")
            if "fwmark" in rule:
                expected = _number(rule["fwmark"])
                mask = _number(rule.get("fwmask", 0xFFFFFFFF))
                if not 0 <= expected <= 0xFFFFFFFF or not 0 <= mask <= 0xFFFFFFFF:
                    raise ValueError("invalid rule mark or mask")
                if mark & mask != expected & mask:
                    continue
            action = rule.get("action", "to_tbl")
            if action in _TERMINAL:
                result.update(status="modeled_block", rule=rule, reason=action)
                return result
            if action != "to_tbl" or "table" not in rule:
                raise ValueError("unsupported rule action")
            table = _table(rule["table"])
            candidates = []
            for route in routes:
                if _table(route.get("table", "main")) != table:
                    continue
                network = _network(route.get("dst", "default"))
                if dst not in network:
                    continue
                candidates.append((-network.prefixlen, _number(route.get("metric", 0)), route))
            result["trace"].append({"priority": rule["priority"], "table": table,
                                    "candidates": len(candidates)})
            if not candidates:
                continue
            candidates.sort(key=lambda item: item[:2])
            best = candidates[0]
            if len(candidates) > 1 and candidates[1][:2] == best[:2]:
                raise ValueError("ambiguous equal-cost routes")
            route = best[2]
            if set(route) - _ROUTE_KEYS or route.get("flags"):
                raise ValueError("unsupported selected route fields or flags")
            kind = route.get("type", "unicast")
            if kind == "throw":
                continue
            if kind in _TERMINAL:
                result.update(status="modeled_block", rule=rule, route=route, reason=kind)
                return result
            if kind not in {"unicast", "local"} or not route.get("dev"):
                raise ValueError("unsupported route type or missing device")
            result.update(status="modeled_route", rule=rule, route=route)
            return result
        result.update(status="modeled_no_route", reason="no matching route in supported rules")
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        result["reason"] = str(exc)
    return result
