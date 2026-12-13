"""Conservative model of a IPv4/inet nftables filter hook."""
from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network
from typing import Any


def _match(expr: dict, packet: dict) -> bool:
    if set(expr) != {"left", "right", "op"} or expr["op"] not in {"==", "!="}:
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
            address = IPv4Address(packet[field])
            if isinstance(right, dict) and set(right) == {"prefix"}:
                prefix = right["prefix"]
                equal = address in IPv4Network(f"{prefix['addr']}/{prefix['len']}", strict=False)
            else:
                equal = address == IPv4Address(right)
        elif protocol in {"tcp", "udp"} and field in {"sport", "dport"}:
            if packet["protocol"] != protocol:
                return False
            if type(right) is not int or not 0 <= right <= 65535:
                raise ValueError("unsupported port operand")
            value = packet[field]
            if value is None:
                raise ValueError("source port required for this rule")
            equal = value == right
        else:
            raise ValueError("unsupported payload field")
    elif "meta" in left and left["meta"] == {"key": "l4proto"}:
        if right not in {"tcp", "udp"}:
            raise ValueError("unsupported protocol operand")
        equal = packet["protocol"] == right
    else:
        raise ValueError("unsupported expression")
    return equal if expr["op"] == "==" else not equal


def evaluate_filter(
    snapshot: dict, *, source: str, destination: str, protocol: str,
    dport: int, sport: int | None = None, hook: str = "input",
) -> dict[str, Any]:
    """Evaluate supported chains at one hook; never infer reachability."""
    src, dst = IPv4Address(source), IPv4Address(destination)
    if protocol not in {"tcp", "udp"} or hook not in {"input", "output", "forward"}:
        raise ValueError("unsupported protocol or hook")
    if not 0 <= dport <= 65535 or (sport is not None and not 0 <= sport <= 65535):
        raise ValueError("invalid port")
    packet = {"saddr": str(src), "daddr": str(dst), "protocol": protocol,
              "sport": sport, "dport": dport}
    result: dict[str, Any] = {
        "status": "unknown", "hook": hook, "packet": packet, "trace": [],
        "limitations": [
            "One IPv4/inet filter hook; not a full packet traversal.",
            "No NAT, conntrack, sets, interface matches or other firewall engines.",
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
        rules: dict[tuple, list[dict]] = {}
        for record in records:
            if "chain" in record:
                chain = record["chain"]
                ident = identity(chain)
                if ident in chains:
                    raise ValueError("duplicate chain identity")
                chains[ident] = chain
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
                        if not _match(value, packet):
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
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        result["reason"] = str(exc)
    return result
