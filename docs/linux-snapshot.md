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

## Record diff and isolated integration test

```bash
nettwin diff before.json after.json
```

Record comparison reports additions, removals and changed ordering of shared
record values, including when records are added in the same comparison. A
missing section produces an unknown result rather than an empty configuration.
The current comparison is not a semantic equivalence check; kernel counters
and record ordering can cause changes even when policy behavior is identical.

On a disposable Linux VM or CI runner with sudo, iproute2 and nftables:

```bash
bash scripts/linux_namespace_smoke.sh
```

The test creates a temporary network namespace, adds a dummy link and changes
a route and nftables policy inside that namespace only. It checks the CLI
against actual kernel-generated JSON and removes the namespace on exit.

## Configuration drift (opt-in)

```bash
nettwin diff before.json after.json --configuration --fail-on-change
```

Configuration mode ignores link statistics and anonymous nftables counter totals
while retaining the counter statement itself. Rule order, handles, quotas,
route contents and all other fields are preserved. This reduces known runtime
noise, not a proof of semantic equivalence. Missing evidence remains unknown.
Exit 3 means complete observed drift when `--fail-on-change` is set; exit 2
takes precedence for incomplete comparisons. Without this option a complete
comparison returns 0 even if changes exist. Host/namespace identity must still
be confirmed by the operator.
