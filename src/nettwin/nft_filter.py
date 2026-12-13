"""Conservative model of a single IPv4/inet nftables filter hook."""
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
    """Evaluate only one supported base filter chain; never infer reachability."""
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
            "Single IPv4/inet filter hook; not a full packet traversal.",
            "No NAT, conntrack, sets, jumps, interface matches or other firewall engines.",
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
        chains = [
            record["chain"] for record in records if "chain" in record
            and record["chain"].get("family") in {"ip", "inet"}
            and record["chain"].get("hook") == hook
        ]
        if len(chains) != 1:
            raise ValueError("exactly one applicable base chain is required")
        chain = chains[0]
        if chain.get("type") != "filter" or chain.get("policy") not in {"accept", "drop"}:
            raise ValueError("unsupported base chain")
        identity = (chain["family"], chain["table"], chain["name"])
        for record in records:
            if "rule" not in record:
                continue
            rule = record["rule"]
            if (rule["family"], rule["table"], rule["chain"]) != identity:
                continue
            expressions = rule["expr"]
            if not isinstance(expressions, list) or not expressions:
                raise ValueError("invalid rule expressions")
            matched = True
            for index, expression in enumerate(expressions):
                if not isinstance(expression, dict) or len(expression) != 1:
                    raise ValueError("unsupported rule expression")
                key, value = next(iter(expression.items()))
                if key == "match":
                    if not _match(value, packet):
                        matched = False
                        break
                elif key == "counter":
                    continue
                elif key in {"accept", "drop"} and value is None and index == len(expressions) - 1:
                    result["trace"].append({"handle": rule.get("handle"), "verdict": key})
                    result.update(status="modeled_" + key, rule=rule, chain=chain)
                    return result
                else:
                    raise ValueError(f"unsupported expression: {key}")
            result["trace"].append({"handle": rule.get("handle"), "matched": matched})
        result.update(status="modeled_" + chain["policy"], chain=chain, reason="base chain policy")
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        result["reason"] = str(exc)
    return result
