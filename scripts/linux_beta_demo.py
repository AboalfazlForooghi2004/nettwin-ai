"""Reproduce a synthetic before/after firewall incident without live access."""
from __future__ import annotations

import json
from copy import deepcopy

from nettwin.linux_diagnosis import diagnose_linux
from nettwin.linux_snapshot import COMMANDS
from nettwin.snapshot_diff import compare_snapshots


def main() -> int:
    before = {
        "schema_version": 1, "scope": "current-network-namespace",
        "sections": {name: {"status": "ok", "data": []} for name in COMMANDS},
    }
    before["sections"]["routes_v4"]["data"] = [{"dst": "default", "dev": "eth0"}]
    before["sections"]["rules_v4"]["data"] = [{"priority": 32766, "table": "main"}]
    before["sections"]["nftables"]["data"] = {"nftables": [
        {"chain": {"family": "inet", "table": "filter", "name": "forward",
                   "hook": "forward", "type": "filter", "policy": "accept"}},
    ]}
    after = deepcopy(before)
    after["sections"]["nftables"]["data"]["nftables"].append({
        "rule": {"family": "inet", "table": "filter", "chain": "forward",
                 "handle": 42, "expr": [
                     {"match": {"left": {"payload": {"protocol": "tcp", "field": "dport"}},
                                "right": 443, "op": "=="}},
                     {"drop": None},
                 ]},
    })
    query = {"source": "192.0.2.1", "destination": "198.51.100.2",
             "protocol": "tcp", "dport": 443, "hook": "forward", "reverse_mark": 0}
    baseline = diagnose_linux(before, **query)
    incident = diagnose_linux(after, **query)
    drift = compare_snapshots(before, after, configuration=True)
    print(json.dumps({"baseline": baseline, "incident": incident, "drift": drift}, indent=2))
    if (baseline["status"] != "no_blocker_in_modeled_checks"
            or incident["status"] != "candidate_blockers"
            or not any(item.get("rule_handle") == 42 for item in incident["findings"])
            or not drift["complete"] or not drift["changed"]):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
