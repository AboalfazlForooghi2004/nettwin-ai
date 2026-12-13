# Linux Network Doctor — v0.2.0 beta 2

Install with Python 3.12+ using `pip install .`. Linux iproute2 and nftables
are required for live collection, with operator-authorized read privileges.
Offline analysis does not require either binary. Run the namespace integration
script only on a disposable authorized runner.

## Supported scope

- Version 1 non-atomic snapshots, current network namespace only.
- Record-level drift with limited counter normalization, not semantic equivalence.
- IPv4 route/PBR model with explicit source and mark, simple ordered rules and
  longest-prefix/metric lookup; live kernel route queries also support IPv6.
- IPv4/inet filter hook analysis of supported expressions, static sets, exact
  interfaces, ordered chains and explicit connection state.
- NAT statement inventory, not translation simulation or live conntrack lookup.
- Conditional combined diagnosis and reverse route lookup, not delivery proof.
- Read-only offline MCP tools, plus opt-in Cloudflare explanation of fixed codes.

Unsupported features include ECMP, VRF-specific offline lookup, dynamic sets,
NAT binding simulation, actual connection tracking, reverse firewall traversal,
legacy iptables, OVS, full IPv6 offline analysis, and multi-host packet paths.
Do not interpret no modeled blocker as reachable. Do not send real snapshots
to external model providers. Inspect output before sharing.

## Release gates

- Full Python matrix, lint, isolated namespace smoke and installed-wheel smoke.
- Review security boundaries and unsupported behavior.
- Apache-2.0 distribution; GitHub prerelease only.
- Optional live Cloudflare acceptance remains unverified until the manual smoke
  workflow succeeds. Confirm Workers Free before running it.
- Release automation reruns full CI before publishing the wheel and SHA-256
  checksum. No PyPI upload or production change.

## Reproducible incident demo

After installation run `python scripts/linux_beta_demo.py` from the repository.
The synthetic baseline has no modeled blocker; adding a TCP/443 drop rule
produces a conditional firewall finding with handle 42 and configuration drift.
No device, cloud service or credential is needed. CI runs this scenario on both
Python versions. The demo proves only the stated model behavior.

## Distribution candidate

The distribution license is Apache-2.0 (see LICENSE). This beta is not
certification of production readiness or full packet-path coverage.
The installed wheel bundles a synthetic default topology for MCP startup;
set NETTWIN_TOPOLOGY explicitly to use a different local topology. CI checks
actual stdio initialization outside the repository. Keep real evidence in a
private directory, not in version control. The optional live AI acceptance
check remains separate from automated offline validation.
