# Scoped Linux bridge and VLAN evidence

NetTwin's Linux snapshot and scoped digital twin now retain Linux bridge and
VLAN inventory. This is observation of reported configuration, not an Ethernet
forwarding simulator or proof of tenant isolation.

## Read-only acquisition and version-1 compatibility

The existing detailed `links` section (`ip -j -d link show`) supplies bridge
and VLAN-interface configuration. A separate `bridge_vlans` section runs
`bridge -j vlan show` in the same current namespace as the existing collector.
All commands remain read-only; the collector does not enter other namespaces.
The new section participates in snapshot completeness and drift comparison.
If the bridge command is missing, denied, times out or returns malformed data,
that section is unavailable/failed and a new snapshot is correctly partial.
An observed empty list is different from missing/failed evidence.

Older version-1 snapshots remain readable. Comparing two pre-bridge
snapshots retains the old comparison boundary; `bridge_vlans` is omitted from
that comparison, not reported as unchanged. When present on only one side,
its comparison is unknown. A historical snapshot adapted to the digital twin
marks the section missing. Raw data and native section freshness are retained.

## Model

`nettwin.collect.linux_l2.linux_l2_context(envelope)` accepts Linux evidence.
The scoped digital twin exposes its result as `ScopedDevice.linux_l2` for Linux
and leaves the field `None` for other vendors. The routing context, existing
interfaces, addresses and routing facts are unchanged.

- **Bridge**: unique native name/index, explicit `info_kind=bridge`, reported
  VLAN filtering, VLAN protocol, default PVID, and STP state where available.
  Missing information is unknown; zero and false are not confused with it.
- **Bridge port**: a unique local link directly naming an observed bridge as
  its master. Conflicting slave-kind metadata is rejected. The port and
  bridge each retain a separate native evidence pointer. Port state is a
  reported observation, not an end-to-end forwarding guarantee.
- **VLAN interface**: explicit `info_kind=vlan` and numeric ID (0–4094), reported
  802.1Q/802.1ad protocol, and local lower link only if its native name resolves
  uniquely without a conflicting index or cross-namespace indicator. A name
  like `eth0.120` is not sufficient to infer its ID or parent.
- **Bridge VLAN filter observation**: native `ifname` and nested `vlans` entries,
  VID 1–4094 or compressed inclusive `vlan`/`vlanEnd` range, and reported PVID
  and egress-untagged markers. A missing flags array in this supported plain
  iproute2 dump shape is the emitter's representation of no reported flags;
  it is not proof that frames are actually forwarded tagged. Unknown flag
  names remain visible. Unsupported entry shapes are not guessed. Ranges are
  not expanded; overlapping ranges, multiple PVIDs or duplicate interface
  groups remain ambiguous. Malformed entries do not erase independent valid
  observations, but the result is not claimed complete.
- A filter entry can associate with an observed bridge device or its direct
  port by unique interface name in the same caller-supplied scope. If an
  explicitly reported ifindex disagrees or the link evidence is missing,
  the entry stays unbound rather than being dropped or assigned a guessed
  bridge. Native VLAN-entry, link and bridge pointers distinguish the source
  evidence. Cross-section association is non-atomic and may be stale.

The model does not infer a link between namespaces, OVS port membership,
VLAN-to-VRF transitions, FDB learning, STP convergence, nftables policy or
packet delivery. The same VLAN number in two namespace captures does not
establish shared L2 membership.

## Validation

Synthetic tests check direct link relationships, VLAN interfaces, single and
range filter entries, PVID/untagged flags, duplicate ranges, conflicting
identities, unknown and failed evidence, namespace scope, JSON roundtrip,
freshness and legacy snapshot drift. The existing disposable namespace CI job
now also creates a Linux bridge and VLAN interfaces **as test fixtures**,
captures the real kernel JSON and checks the normalized observations. The
collector itself does not create or change those fixtures.

## References

- [bridge(8) VLAN filter list](https://manpages.debian.org/unstable/iproute2/bridge.8.en.html)
- [iproute2 VLAN interface JSON emitter](https://github.com/iproute2/iproute2/blob/main/ip/iplink_vlan.c)
- [iproute2 bridge VLAN JSON example](https://lists.openwall.net/netdev/2023/02/07/87)
- [iproute2 VLAN flag output](https://lists.openwall.net/netdev/2025/06/06/133)
