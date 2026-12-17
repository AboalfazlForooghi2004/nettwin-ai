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

Direct Cisco and seed SSH now request strict host-key checking using the
operator's independently verified OpenSSH known_hosts entries. Unknown or
changed keys must be rejected; do not populate known_hosts from unverified
network observations. Live nested SSH is blocked before dispatch because the
current IOS terminal forwarding cannot independently attest the next hop.
Offline transcripts remain available. This is containment, not a complete
secure recursive transport; authorized isolated lab validation is still required.
Do not use production credentials or deploy the experimental collectors.

## Evidence adapter foundation

The offline [versioned evidence envelope](vendor-evidence-v1.md) preserves native
Linux, Cisco IOS and FortiOS evidence with explicit identity, scope and acquisition
status. It does not yet normalize packet paths or certify live device support.

The offline normalized fact model now links interface and route observations to
native evidence rows. Explicit FortiOS command records preserve acquisition status
and optional timestamps. No live collector or forwarding analysis is implied.

The offline digital twin inventory now combines scoped device facts and address
observations, with explicit per-section freshness and address reuse reporting.
It does not infer cross-device links, shared VRFs or packet reachability.

The scoped adjacency model accepts explicit neighbor-name bindings and CDP/LLDP
observations. Reciprocal, conflicting and unresolved evidence stay distinct.
Linux neighbor discovery and secure live recursive collection remain incomplete.

An offline candidate path walk now reports scoped routing candidates, modeled
loops, explicit Linux discard-route observations, and insufficient evidence.
The caller selects tables; this is not a cross-vendor forwarding simulator.

The candidate diagnosis layer adds deterministic, scoped findings and read-only
review guidance for the first modeled stopping condition. It does not claim an
actual root cause or aggregate independent Linux firewall checks into a live path.

The offline what-if layer compares baseline and hypothetical removal of a single
observed route row. It does not simulate control-plane convergence or device
configuration changes.

Local offline CLI and synthetic replay instructions: [local lab candidate](local-multivendor-lab.md).

An experimental direct FortiGate SSH exec collector is available for authorized
isolated labs. It uses strict known-host verification, a fixed get-command list,
and no interactive/configuration fallback. Live device compatibility remains
unverified. See [local lab instructions](local-multivendor-lab.md).

Offline assembly supports explicit local evidence inputs and a settings-only
manifest (`bundle-build`), and native Linux snapshot import (`evidence-linux`).
See the [local lab instructions](local-multivendor-lab.md).
