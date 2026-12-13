# Linux routing lookup

```bash
nettwin route --dst 192.0.2.2 --src 192.0.2.1 --mark 0x42
```

This read-only command asks the live Linux kernel for its route selection
using iproute2 JSON output. It does not send a probe packet or modify routes
or rules. Source and mark are optional. Both IPv4 and IPv6 are supported.
The output preserves kernel route records and the exact query as evidence.

Exit 0 means route records were observed, 2 means the result is unknown
(including failed kernel queries), and 1 means invalid input or unsupported OS.
A route observation is not proof of connectivity. Firewall policy, NAT,
neighbor state, forwarded traffic ingress selectors, and reverse path are
not evaluated. Offline snapshot-based RPDB analysis is a separate milestone.
