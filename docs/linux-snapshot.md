# Linux Network Doctor — milestone 1: snapshot

Collect evidence from a Linux host's current network namespace:

```bash
pip install -e ".[dev]"
nettwin snapshot -o before.json
pytest
```

Requires Linux and iproute2. The nftables section additionally requires the nft
binary and sufficient privileges to list the ruleset. The collector does not
escalate privileges or execute arbitrary user commands. Run under an authorized
account; never grant extra privileges just to suppress an incomplete result.

## Contract

Schema version 1 records links, addresses, IPv4/IPv6 routes (all tables),
IPv4/IPv6 policy rules and nftables. Every section records the fixed command,
collection timestamp, status and either JSON data or error. Exit 0 means every
section returned valid JSON of the expected top-level type; exit 2 means a
partial snapshot was saved; exit 1 means an operational failure. Existing
output files are never overwritten. New files are created with mode 0600
(or stricter if the process umask requires it).

A snapshot is **not atomic**: kernel state may change between commands. It
does not collect all namespaces, legacy iptables rules, OVS state, conntrack,
neighbor state, remote devices, or runtime packet traces. Success does not
prove connectivity, rule semantics or full infrastructure coverage.

Snapshots contain sensitive network configuration, including addresses,
routing and firewall rules. Keep them local; inspect and redact before sharing.
Do not commit real snapshots to a public repository.

## Next milestones

- Stable semantic normalization and snapshot comparison.
- Explicitly scoped routing/PBR analysis with unknown results for unsupported
  cases.
- nftables interpretation with conservative handling of unsupported expressions.
- Reproducible namespace integration tests and evidence-backed diagnosis.
- MCP integration only after the standalone engine is validated.

No production writes, automatic remediation, or LLM-generated verdicts.
