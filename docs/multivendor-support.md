# Multi-vendor integration

## Current scope

| Platform | Collection | Analysis boundary |
| --- | --- | --- |
| Linux | Local read-only iproute2 and nftables JSON | Scoped routing, policy rules and filter hooks; no full NAT/conntrack path |
| Cisco IOS | Existing SSH collector, interfaces, routes, CDP and OSPF | Normalized topology, scoped discovery and modeled diagnostics |
| FortiGate / FortiOS | Existing read-only identity, interfaces, routes and optional neighbor evidence | Topology collection; not FortiOS policy or NAT simulation |
| IOS-XE | Identity detection exists | Requires version-specific lab verification |
| Other platforms | Not integrated | Unknown, not supported |

Imported device collectors and fixtures come from the existing repository's
pnetlab/phase2.2-multi-device-topology branch at fe8109ef2059216356d31f87b668c3eeeaa7b52f. The Linux CLI
and its existing integration tests are preserved. CI runs both test suites,
offline demo and dry-run, plus the isolated Linux namespace job. Fixture
tests do not establish live vendor compatibility.

## Integration roadmap

1. Preserve existing collectors, tests and normalized topology.
2. Establish typed adapter and evidence contracts with explicit capability
   declaration, per-device scope, freshness and collection failures.
3. Validate Cisco IOS and FortiOS in an authorized isolated lab; expand
   support only with representative fixtures and version-specific tests.
4. Normalize Linux evidence into the shared topology where semantically
   sound; retain vendor-specific evidence and unknown results.
5. Implement cross-device diagnosis and what-if evaluation; then MCP and
   dashboard. Other vendor adapters follow separate testable milestones.

No automatic production writes, unsupported reachability claims or live
discovery in CI. Use device-side authorization, validate host keys, and
protect credentials and collected artifacts. Review legacy SSH compatibility
dependencies before enabling them on production systems.

## Pending security gate

Host-key verification is not yet enforced across all direct and nested SSH paths.
Do not run live collection against production or untrusted networks until the
trust policy and regression tests are implemented. Offline fixtures and dry runs
remain the acceptance scope for this integration step.
