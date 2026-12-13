# Offline IPv4 routing model

```bash
nettwin route-offline snapshot.json --dst 198.51.100.2 --src 192.0.2.1 --mark 0x42
```

The source and mark are explicit inputs, not inferred packet properties.
The model evaluates supported RPDB rules by priority, destination and source
prefix and masked mark, then longest prefix and lowest metric within each table.
It models throw fallback and terminal blackhole, prohibit and unreachable
routes. Equal-priority rules, equal-cost candidates, unsupported selectors,
route flags and incomplete evidence produce unknown.

Results are modeled_route, modeled_block, modeled_no_route or unknown.
They are conditional on the supplied snapshot and supported model, not kernel
observations or reachability proofs. IPv6, VRF, ECMP, UID, transport selectors,
link state and NAT are outside this first implementation. No live operations
are performed. Exit 2 indicates unknown; exit 0 indicates a modeled result.
