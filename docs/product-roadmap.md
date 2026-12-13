# NetTwin product roadmap

Two complementary tracks are maintained. The Linux beta does not depend on
implementing every vendor. Status is verified through PRs, CI and explicit
acceptance criteria rather than percentages of code written.

## Track A — Linux Network Doctor (original roadmap)

| Milestone | Acceptance gate |
| --- | --- |
| Snapshot collector | Versioned read-only evidence, partial status, namespace smoke |
| Semantic diff and drift | Conservative noise normalization, ordered policy comparison, incomplete detection, CLI/CI contract |
| Routing and PBR | Supported route/rule semantics, differential kernel tests, explicit unsupported cases |
| nftables | Supported match and chain semantics, explicit NAT/conntrack boundaries, representative kernel tests |
| Root cause | Evidence-linked combined findings, no unsupported end-to-end verdicts, before/after scenarios |
| MCP integration | Offline evidence tools, no arbitrary execution or unrestricted file access, protocol tests |
| Public beta | Installable package, reproducible demo, security review, support matrix, release authorization |

## Track B — Multi-vendor platform

1. Integrate and validate existing Cisco IOS and FortiOS collectors.
2. Define adapter capabilities, typed evidence and normalization contracts.
3. Add MikroTik and FRRouting, then SONiC/Open vSwitch, Juniper/Arista, and
   Kubernetes/OpenStack as separate validated adapters.
4. Implement cross-device diagnosis and what-if analysis with explicit scope.
5. Extend MCP and add a dashboard; prepare a separately validated public release.

No production modifications, unsupported claims or release publication without
readiness review. A feature outside supported scope must be identified, not
silently treated as implemented.
