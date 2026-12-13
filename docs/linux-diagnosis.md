# Linux diagnostic candidates

```bash
nettwin diagnose snapshot.json --src 192.0.2.1 --dst 198.51.100.2 --dport 443 --hook forward
```

Combines independent offline routing and selected nftables hook checks.
The report includes conditional blocker codes, rule handles, the complete
underlying evidence, and unknown checks. Caller-supplied packet fields, hook
and mark are assumptions. This is not a sequential packet traversal: it does
not infer NAT, connection state, ingress policy, or reverse routing.
No-blocker results are not reachability verdicts. Incomplete results retain
any conditional findings and exit 2; other modeled results exit 0.
Invalid CLI inputs exit 1. No network or configuration writes are performed.


## Conditional return lookup

```bash
nettwin diagnose snapshot.json --src 192.0.2.1 --dst 198.51.100.2 \
  --dport 443 --mark 0 --reverse-mark 0x42 --expected-return-oif eth0
```

The optional reverse lookup swaps IPv4 source/destination and uses the
explicitly supplied reverse mark. A missing return route is a conditional
blocker. A mismatch against an explicitly supplied expected egress interface
is an advisory, never proof that asymmetry causes a failure. No expected
interface is inferred from forward egress. This does not model reverse
firewall hooks, NAT, conntrack, reverse-path filtering or another host.

The read-only MCP tools `diagnose_linux` and `compare_linux_snapshots`
accept caller-supplied snapshot objects, not local file paths or arbitrary
commands. The graph-model tools remain available. No AI API is required.

## NAT and connection-state boundary

Use `--ct-state established` (or new, related, invalid, untracked) to model an explicitly assumed state. Missing required state remains unknown. `nettwin nat-inventory snapshot.json` lists configured translation statements and rule handles. A diagnosis with observed IPv4/inet NAT configuration stays incomplete until stage-specific translated packet fields can be established. This is not a NAT simulation or conntrack table reader.
