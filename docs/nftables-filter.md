# Offline nftables filter model

```bash
nettwin filter-offline snapshot.json --src 192.0.2.1 --dst 198.51.100.2 --dport 443 --hook input
```

This implementation models IPv4/inet base filter chains at the
chosen hook, with ordered rules, IPv4 address/prefix matches, TCP/UDP
port equality/inequality, counters, terminal accept/drop and chain policy.
Ambiguous base chain priorities, unsupported expressions and missing evidence
return unknown. Results describe only this hook for caller-supplied packet
fields. They do not prove packet delivery or evaluate NAT, conntrack,
other hooks, other firewall engines or actual network state. No commands
are executed by this offline model.

Base chains run in ascending numeric priority. Accept in one base chain
does not bypass later base chains; drop terminates evaluation. Regular
chains support jump, goto and return with bounded traversal. Missing targets
and cycles return unknown. Trace entries include chain identity and rule handle.

## Static sets, intervals and interfaces

The model supports anonymous scalar sets, IPv4 prefixes, inclusive IPv4/port
intervals, and explicitly typed named static sets in the same family/table.
Exact interface names can be supplied with `--iifname` and `--oifname`.
Missing interface context, wildcard patterns, dynamic/timed sets, maps and
unsupported expressions remain unknown. Set elements must be present in the
snapshot's named set object.

Connection-state matches support explicitly supplied `--ct-state` values and static sets; no state is inferred from packet headers. NAT is inventoried separately with `nettwin nat-inventory`, not simulated.
