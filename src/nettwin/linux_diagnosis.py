"""Combine independent, scoped routing and firewall evidence without asserting delivery."""
from __future__ import annotations

from nettwin.nat_inventory import inventory_nat
from nettwin.nft_filter import evaluate_filter
from nettwin.offline_routing import offline_route


def diagnose_linux(
    snapshot: dict, *, source: str, destination: str, protocol: str,
    dport: int, sport: int | None = None, mark: int = 0,
    hook: str = "forward", iifname: str | None = None, oifname: str | None = None,
    reverse_mark: int | None = None, expected_return_oif: str | None = None,
    ct_state: str | None = None,
) -> dict:
    """Identify conditional blockers; the two stages are not a packet simulation."""
    if expected_return_oif is not None and reverse_mark is None:
        raise ValueError("expected return interface requires an explicit reverse mark")
    routing = offline_route(snapshot, destination, source=source, mark=mark)
    filtering = evaluate_filter(
        snapshot, source=source, destination=destination, protocol=protocol,
        dport=dport, sport=sport, hook=hook, iifname=iifname, oifname=oifname,
        ct_state=ct_state,
    )
    findings = []
    if routing["status"] in {"modeled_block", "modeled_no_route"}:
        findings.append({"code": "ROUTING_BLOCKER", "evidence": "routing",
                         "reason": routing.get("reason")})
    if filtering["status"] == "modeled_drop":
        findings.append({"code": "FILTER_BLOCKER", "evidence": "filtering",
                         "reason": filtering.get("reason", "matching drop rule"),
                         "rule_handle": filtering.get("rule", {}).get("handle")})
    unknown = [name for name, result in (("routing", routing), ("filtering", filtering))
               if result["status"] == "unknown"]
    if hook != "input" and oifname and routing["status"] == "modeled_route":
        if routing["route"].get("dev") != oifname:
            unknown.append("interface_context_conflict")
    reverse_route = None
    advisories = []
    if reverse_mark is not None:
        reverse_route = offline_route(snapshot, source, source=destination, mark=reverse_mark)
        reverse_status = reverse_route["status"]
        if reverse_status == "unknown":
            unknown.append("reverse_routing")
        elif reverse_status in {"modeled_block", "modeled_no_route"}:
            findings.append({
                "code": "REVERSE_ROUTE_BLOCKER", "evidence": "reverse_routing",
                "reason": reverse_route.get("reason"),
            })
        elif expected_return_oif is not None:
            actual = reverse_route["route"].get("dev")
            if actual != expected_return_oif:
                advisories.append({
                    "code": "RETURN_INTERFACE_MISMATCH", "evidence": "reverse_routing",
                    "expected": expected_return_oif, "modeled": actual,
                    "reason": "Return lookup differs from caller-supplied interface expectation.",
                })
    nat = inventory_nat(snapshot)
    if nat["status"] == "unknown":
        if "filtering" not in unknown:
            unknown.append("nat_inventory")
    elif nat["chains"] or nat["statements"]:
        advisories.append({
            "code": "NAT_CONTEXT_REQUIRED", "evidence": "nat_inventory",
            "reason": "Translation configuration exists; packet fields may differ at each hook.",
        })
        unknown.append("nat_translation")
    status = "incomplete" if unknown else (
        "candidate_blockers" if findings else "no_blocker_in_modeled_checks"
    )
    return {
        "status": status, "findings": findings, "unknown_checks": unknown,
        "routing": routing, "filtering": filtering, "reverse_routing": reverse_route,
        "advisories": advisories, "nat_inventory": nat,
        "limitations": [
            "Independent checks on caller-supplied fields, not a sequential packet path.",
            "The hook, mark and optional connection state are assumptions; NAT and other hooks are not simulated.",
            "Reverse lookup swaps IPv4 addresses with an explicit mark; no reverse firewall or NAT simulation.",
            "Interface mismatch is advisory, not proof of failure; no end-to-end delivery guarantee.",
        ],
    }
