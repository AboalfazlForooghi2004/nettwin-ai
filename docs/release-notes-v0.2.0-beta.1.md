# NetTwin AI v0.2.0-beta.1 — Linux Network Doctor

First Linux Network Doctor prerelease. Python package version: 0.2.0b1.

## Included
- Read-only snapshots and configuration drift.
- Scoped IPv4 policy routing and nftables filter analysis.
- Explicit connection-state matching, NAT inventory and conditional return-route diagnosis.
- Offline Linux MCP tools, bundled synthetic topology and incident demo.
- Optional GPT-OSS-120B explanations of allowlisted diagnostic codes.
- Apache-2.0 license, Python wheel and SHA-256 checksum.

## Install
Download the wheel and checksum, verify with `sha256sum -c SHA256SUMS`,
then use Python 3.12+:
`python -m pip install nettwin_ai-0.2.0b1-py3-none-any.whl`.

## Boundaries
NAT translation simulation, live conntrack lookup, full IPv6 offline analysis,
ECMP, multi-hop delivery proof and multi-vendor integration are outside this
release. Cloudflare live inference and Free-plan status are not certified by
offline tests. AI never controls deterministic verdicts. No real customer
evidence or PyPI upload is included.
