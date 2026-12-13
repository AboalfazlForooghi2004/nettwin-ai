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
