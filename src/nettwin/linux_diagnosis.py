"""Combine independent, scoped routing and firewall evidence without asserting delivery."""
from __future__ import annotations

from nettwin.nft_filter import evaluate_filter
from nettwin.offline_routing import offline_route


def diagnose_linux(
    snapshot: dict, *, source: str, destination: str, protocol: str,
    dport: int, sport: int | None = None, mark: int = 0,
    hook: str = "forward", iifname: str | None = None, oifname: str | None = None,
) -> dict:
    """Identify conditional blockers; the two stages are not a packet simulation."""
    routing = offline_route(snapshot, destination, source=source, mark=mark)
    filtering = evaluate_filter(
        snapshot, source=source, destination=destination, protocol=protocol,
        dport=dport, sport=sport, hook=hook, iifname=iifname, oifname=oifname,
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
    status = "incomplete" if unknown else (
        "candidate_blockers" if findings else "no_blocker_in_modeled_checks"
    )
    return {
        "status": status, "findings": findings, "unknown_checks": unknown,
        "routing": routing, "filtering": filtering,
        "limitations": [
            "Independent checks on caller-supplied fields, not a sequential packet path.",
            "The selected hook and mark are assumptions; NAT, conntrack and other hooks are not modeled.",
            "No proof of reachability, actual incident cause, reverse path or remote delivery.",
        ],
    }
