# Linux routing context in the scoped digital twin

This increment adds offline VRF inventory and routing policy database (RPDB)
observations to the existing Linux evidence adapter. It does not evaluate a
packet, change network state, choose a namespace, or make a firewall verdict.

## Collection and compatibility

The existing read-only `snapshot` collector requests detailed JSON links with
`ip -j -d link show` instead of `ip -j link show`. This is the same `links`
section and schema version; the extra detail exposes native link types and
VRF table IDs. The other existing commands, including IPv4/IPv6 rules and
routes and nftables, are unchanged. The collector still operates only in its
current network namespace and still reports a non-atomic capture.

Old version-1 snapshots remain readable. Lack of detailed link metadata is
reported as an evidence limitation, not proof that no VRF exists.

## Common evidence and inventory

`nettwin.collect.linux_context.linux_routing_context(envelope)` accepts Linux
`EvidenceEnvelope` instances and reads only observed native sections. The
`ScopedDevice.linux_routing` field of `build_twin` exposes the result for
Linux devices; it is `None` for other vendors. The existing normalized
interface/address/route facts and freshness statuses are unchanged.

- **VRFs**: unique interface name/index, explicit `linkinfo.info_kind=vrf`,
  and numeric `linkinfo.info_data.table`. Both name and index must identify
  unique rows in the captured namespace.
- **Direct VRF membership**: a unique link with a native `master` name that
  resolves to one observed VRF in the same capture. The member and VRF each
  have their own native evidence pointer. Bridge, VLAN and indirect master
  chains are not inferred as VRF membership.
- **RPDB**: IPv4 and IPv6 records retain native order (including duplicate
  priorities), explicit source/destination selectors, reported table name or
  ID, mark/mask, input/output interface, l3mdev and inversion flags, explicit
  action or goto, prefix suppressor and protocol. Split prefix lengths emitted
  by iproute2 and CIDR forms are accepted; a reported `all` selector becomes a
  family-specific zero prefix. Omitted selectors and masks remain unspecified.
  The native presence-only null flags are recognized. Named tables are not
  guessed to be numeric mappings. Additional rule fields (such as UID ranges,
  port criteria and detached indicators) are listed as unmodeled and preserved
  by reference to the original row, not silently evaluated.
- Failed or absent sections provide no facts. Malformed or ambiguous rows
  remain explicit limitations and do not supply a normalized observation.
  All facts are local to the supplied device and scope. No namespace name or
  identity is inferred from a link name or table number, and no association
  across namespace captures is created by this module.

The native `links`, `rules_v4` and `rules_v6` per-section freshness entries
remain authoritative. A stale observation is retained as inventory, not as
verified current state. The candidate-path engine still requires explicit
caller-selected tables: RPDB execution, mark assignment, route lookup
semantics, VRF transitions and NAT are not implemented by this addition.

## Verification

Synthetic tests cover detailed link collection with mocked subprocess calls,
VRF membership and provenance, ambiguous links and incomplete details,
IPv4/IPv6 policies, split prefix lengths, mark/mask, duplicate priorities,
unknown rule fields, malformed records, namespace separation, serialization
and freshness. No actual Linux network state is changed or remotely collected
by the tests. A namespace lab with the appropriate read permissions is still
needed to verify real iproute2 outputs for the target versions.

## References

- [Linux kernel VRF documentation](https://docs.kernel.org/6.2/networking/vrf.html)
- [ip-rule(8) manual](https://www.man7.org/linux/man-pages/man8/ip-rule.8.html)
- [iproute2 rule JSON emitter](https://github.com/iproute2/iproute2/blob/main/ip/iprule.c)
