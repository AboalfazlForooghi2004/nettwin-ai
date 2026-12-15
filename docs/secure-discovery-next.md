# Secure discovery: first transport increment

The direct Cisco collector has been validated against one IOL router. This
increment adds an experimental independently authenticated SSH chain, not a
finished discovery command. The existing interactive live nested path remains
disabled. A remote CLI password prompt is not a trusted host-key proof.

## Transport acceptance

- Explicit authorized IPv4 scope and explicit path, at most eight hops.
- No DNS lookups, network scanning, credential guessing or automatic trust.
- Each hop negotiates its own SSH connection locally, using preverified local
  known_hosts, including over a direct-tcpip channel on the previous server.
- Refused forwarding, unknown/mismatched key, or failed authentication stops
  the chain; acquired resources are closed. No terminal SSH fallback.
- Mock tests exercise orchestration and cleanup, not real SSH cryptography.
- Live support for direct-tcpip on the lab IOS image is unverified. If IOS
  rejects forwarding, use an explicitly authorized SSH bastion supporting it
  or an approved management-plane design; do not auto-accept keys.
- Operation timeouts are not a guarantee of an overall run deadline.

## Discovery acceptance, not yet implemented

Starting from one seed and an approved scope, collect neighbor details, resolve
candidate addresses from evidence, independently verify each device, and
deduplicate identities without merging solely by hostname. Bound queue depth,
attempts and output. Record unresolved/unreachable/unsupported neighbors.
The user must not have to paste command outputs to operate the discovery engine.

Real lab cases to cover with sanitized fixtures:
- Cisco CDP detail and LLDP detail, including two distinct devices sharing a name.
- FortiOS 7.0.2 rejects the legacy LLDP command; diagnostic neighbor summary
  can be empty or contain numeric interface indices. Resolve the index using
  observed netlink interface evidence; never assume index equals port number.
- Cisco access-port/VLAN/SVI relationships, keeping physical and routed views
  separate.
- Seven devices and seven device-to-device links in the reference lab (not
  counting the workstation); reciprocal evidence must establish each link.

The chain API is deliberately not yet wired into either collector or the
legacy recursive CLI. Subsequent integration must preserve command allowlists,
vendor validation, evidence freshness, and private output. No live credentials
or lab transcripts belong in the repository. No production readiness claim.

## Offline LLDP topology increment

`attach_lldp_snapshot` in `nettwin.collect.lldp_snapshot` attaches a
caller-supplied Cisco detailed LLDP capture or FortiOS LLDP summary (with
optional same-device netlink interface evidence) to a version 1 evidence
envelope. Raw outputs, acquisition outcome, capture time, parser coverage,
warnings, and individual claims remain in the private evidence payload.

The existing `build_scoped_topology` consumes those claims alongside legacy
CDP/LLDP sources. Its detailed LLDP bindings must specify
`reported_chassis_id` as returned by the parser, in addition to the reported
system name (or chassis ID if there is no system name). These are explicit
operator-supplied identity mappings, not authenticated LLDP identities.
There is no name-only fallback. Cisco interface abbreviations are matched
against the observed interface inventory; ambiguous aliases remain unresolved.

A partial LLDP capture or non-fresh FortiOS netlink mapping cannot establish
a reciprocal-fresh link. The sanitized cross-vendor tests cover two
FortiGates with the same hostname but different chassis IDs, ambiguous
bindings, missing/failed mapping, stale/future mapping, and envelope
serialization. This is offline integration only; live collection, automatic
identity binding and full seven-device PNETLab validation are still pending.
No new CLI input or live transport is introduced by this LLDP increment.

## HTTPS transport increment

An experimental single-target HTTPS JSON reader now implements the shared
read-only transport contract. It requires explicitly authorized destination and
resources, validates TLS certificate and IP identity, and returns bounded,
classified acquisition results. See [HTTPS transport](rest-transport.md).
Vendor-specific API adapters, CLI orchestration and live discovery are still
pending. The existing SSH security gate is unchanged.
