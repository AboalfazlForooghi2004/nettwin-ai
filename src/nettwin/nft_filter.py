"""Conservative model of an IPv4/inet nftables filter hook."""
from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network
from typing import Any

CT_STATES = frozenset({"new", "established", "related", "invalid", "untracked"})


def _member(value: Any, operand: Any, kind: str) -> bool:
    """Match a supported scalar, prefix, interval, or anonymous set."""
    if isinstance(operand, dict):
        if set(operand) == {"set"} and isinstance(operand["set"], list):
            # Validate every member, even if an earlier member matches.
            members = [_member(value, item, kind) for item in operand["set"]]
            return any(members)
        if kind == "ipv4_addr" and set(operand) == {"prefix"}:
            prefix = operand["prefix"]
            return value in IPv4Network(f"{prefix['addr']}/{prefix['len']}", strict=False)
        if set(operand) == {"range"} and kind in {"ipv4_addr", "inet_service"}:
            lo, hi = operand["range"]
            if kind == "ipv4_addr":
                lo, hi = IPv4Address(lo), IPv4Address(hi)
            elif any(type(p) is not int or not 0 <= p <= 65535 for p in (lo, hi)):
                raise ValueError("invalid port interval")
            if lo > hi:
                raise ValueError("reversed range")
            return lo <= value <= hi
        raise ValueError("unsupported structured operand")
    if kind == "ipv4_addr":
        return value == IPv4Address(operand)
    if kind == "inet_service":
        if type(operand) is not int or not 0 <= operand <= 65535:
            raise ValueError("unsupported port operand")
    elif not isinstance(operand, str) or any(c in operand for c in ("*", "?", "[", "]", "\\")):
        raise ValueError("unsupported string operand")
    if kind == "ct_state" and operand not in CT_STATES:
        raise ValueError("unsupported connection state")
    return value == operand


def _match(expr: dict, packet: dict, sets: dict, ident: tuple) -> bool:
    if set(expr) != {"left", "right", "op"} or expr["op"] not in {"==", "!=", "in"}:
        raise ValueError("unsupported match operator or structure")
    left, right = expr["left"], expr["right"]
    if not isinstance(left, dict) or len(left) != 1:
        raise ValueError("unsupported left operand")
    if "payload" in left:
        payload = left["payload"]
        if not isinstance(payload, dict) or set(payload) != {"protocol", "field"}:
            raise ValueError("unsupported payload")
        protocol, field = payload["protocol"], payload["field"]
        if protocol == "ip" and field in {"saddr", "daddr"}:
            value, kind = IPv4Address(packet[field]), "ipv4_addr"
        elif protocol in {"tcp", "udp"} and field in {"sport", "dport"}:
            if packet["protocol"] != protocol:
                return False
            value, kind = packet[field], "inet_service"
        else:
            raise ValueError("unsupported payload field")
    elif left == {"ct": {"key": "state"}}:
        value, kind = packet["ct_state"], "ct_state"
    elif "meta" in left and isinstance(left["meta"], dict) and set(left["meta"]) == {"key"}:
        key = left["meta"]["key"]
        if key == "l4proto":
            value, kind = packet["protocol"], "inet_proto"
        elif key in {"iifname", "oifname"}:
            value, kind = packet[key], "ifname"
        else:
            raise ValueError("unsupported meta key")
    else:
        raise ValueError("unsupported expression")
    if value is None:
        raise ValueError("packet field required for this rule")
    if isinstance(right, str) and right.startswith("@"):
        named = sets.get((*ident[:2], right[1:]))
        if named is None or named.get("type") != kind:
            raise ValueError("missing or incompatible named set")
        if (
            set(named.get("flags", [])) - {"constant", "interval"}
            or "timeout" in named or "gc-interval" in named
            or not isinstance(named.get("elem"), list)
        ):
            raise ValueError("unsupported dynamic or incomplete set")
        right = {"set": named["elem"]}
    equal = _member(value, right, kind)
    return not equal if expr["op"] == "!=" else equal


def evaluate_filter(
    snapshot: dict, *, source: str, destination: str, protocol: str,
    dport: int, sport: int | None = None, hook: str = "input",
    iifname: str | None = None, oifname: str | None = None,
    ct_state: str | None = None,
) -> dict[str, Any]:
    """Evaluate supported chains at one hook; never infer reachability."""
    src, dst = IPv4Address(source), IPv4Address(destination)
    if protocol not in {"tcp", "udp"} or hook not in {"input", "output", "forward"}:
        raise ValueError("unsupported protocol or hook")
    if type(dport) is not int or not 0 <= dport <= 65535 or (
        sport is not None and (type(sport) is not int or not 0 <= sport <= 65535)
    ):
        raise ValueError("invalid port")
    if ct_state is not None and ct_state not in CT_STATES:
        raise ValueError("invalid connection state")
    packet = {"saddr": str(src), "daddr": str(dst), "protocol": protocol,
              "sport": sport, "dport": dport, "iifname": iifname, "oifname": oifname,
              "ct_state": ct_state}
    result: dict[str, Any] = {
        "status": "unknown", "hook": hook, "packet": packet, "trace": [],
        "limitations": [
            "One IPv4/inet filter hook; not a full packet traversal.",
            "No NAT simulation, conntrack table lookup, dynamic sets, wildcard interfaces or other firewall engines.",
            "Connection state, when provided, is an explicit assumption.",
            "Packet fields are supplied by the caller, not inferred.",
        ],
    }
    try:
        if snapshot.get("schema_version") != 1 or snapshot.get("scope") != "current-network-namespace":
            raise ValueError("unsupported snapshot")
        section = snapshot["sections"]["nftables"]
        if section["status"] != "ok":
            raise ValueError("incomplete nftables evidence")
        records = section["data"]["nftables"]
        if not isinstance(records, list) or not all(
            isinstance(record, dict) and len(record) == 1 for record in records
        ):
            raise ValueError("invalid nftables records")
        def identity(chain: dict, name_key: str = "name") -> tuple:
            return chain["family"], chain["table"], chain[name_key]

        chains = {}
        sets = {}
        rules: dict[tuple, list[dict]] = {}
        for record in records:
            if "chain" in record:
                chain = record["chain"]
                ident = identity(chain)
                if ident in chains:
                    raise ValueError("duplicate chain identity")
                chains[ident] = chain
            elif "set" in record:
                named = record["set"]
                key = identity(named)
                if key in sets:
                    raise ValueError("duplicate set identity")
                sets[key] = named
            elif "rule" in record:
                rule = record["rule"]
                rules.setdefault(identity(rule, "chain"), []).append(rule)
        if set(rules) - set(chains):
            raise ValueError("rule references missing chain")
        bases = [
            chain for chain in chains.values()
            if chain.get("family") in {"ip", "inet"} and chain.get("hook") == hook
        ]
        if not bases:
            raise ValueError("no applicable base chain")
        priorities = [chain.get("prio") for chain in bases]
        if len(bases) > 1 and (
            any(type(p) is not int for p in priorities) or len(set(priorities)) != len(bases)
        ):
            raise ValueError("ambiguous base chain priorities")
        if len(bases) > 1:
            bases.sort(key=lambda c: c["prio"])
        for chain in bases:
            if chain.get("type") != "filter" or chain.get("policy") not in {"accept", "drop"}:
                raise ValueError("unsupported base chain")

        def walk(ident: tuple, stack: tuple = ()) -> tuple[str, dict | None]:
            if ident in stack or len(stack) >= 16:
                raise ValueError("chain cycle or depth limit")
            for rule in rules.get(ident, []):
                expressions = rule["expr"]
                if not isinstance(expressions, list) or not expressions:
                    raise ValueError("invalid rule expressions")
                evidence = {"chain": list(ident), "handle": rule.get("handle")}
                for index, expression in enumerate(expressions):
                    if not isinstance(expression, dict) or len(expression) != 1:
                        raise ValueError("unsupported rule expression")
                    key, value = next(iter(expression.items()))
                    if key == "match":
                        if not _match(value, packet, sets, ident):
                            result["trace"].append({**evidence, "matched": False})
                            break
                    elif key == "counter":
                        continue
                    elif index == len(expressions) - 1:
                        if key in {"accept", "drop", "return"} and value is None:
                            result["trace"].append({**evidence, "verdict": key})
                            return key, rule
                        if key in {"jump", "goto"} and isinstance(value, dict) and set(value) == {"target"}:
                            target = (*ident[:2], value["target"])
                            if target not in chains or "hook" in chains[target]:
                                raise ValueError("invalid regular chain target")
                            result["trace"].append({**evidence, "verdict": key, "target": list(target)})
                            verdict, matched_rule = walk(target, (*stack, ident))
                            if verdict != "return":
                                return verdict, matched_rule
                            if key == "goto":
                                return "return", None
                            break
                        raise ValueError(f"unsupported expression: {key}")
                    else:
                        raise ValueError(f"unsupported expression: {key}")
                else:
                    result["trace"].append({**evidence, "matched": True})
            return "return", None

        for chain in bases:
            verdict, rule = walk(identity(chain))
            if verdict == "return":
                verdict, rule = chain["policy"], None
            result["trace"].append({"base_chain": list(identity(chain)), "verdict": verdict})
            if verdict == "drop":
                result.update(status="modeled_drop", chain=chain)
                if rule is not None:
                    result["rule"] = rule
                else:
                    result["reason"] = "base chain policy"
                return result
        result.update(status="modeled_accept", reason="all supported base chains accepted")
    except (ValueError, KeyError, TypeError, AttributeError, IndexError) as exc:
        result["reason"] = str(exc)
    return result
