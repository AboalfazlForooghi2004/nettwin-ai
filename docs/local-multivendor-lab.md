# Local multi-vendor lab candidate

Status: experimental branch, not a public release or production-ready tool.
Use Python 3.12 or 3.13 on an isolated local workstation.

## Offline first

From the repository checkout of the integration branch:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev,collect,progress]'
python -m ruff check .
python -m pytest tests/test_candidate_path.py tests/test_lab_bundle.py
nettwin candidate-diagnose examples/multivendor-lab.json
nettwin candidate-what-if examples/multivendor-lab.json
nettwin candidate-what-if examples/multivendor-link-outage.json
```

The example is synthetic, using documentation IP ranges and explicitly supplied
table and time metadata. Expected status: candidate_loop; after hypothetical
route removal: no_observed_route. Neither indicates actual delivery or loss.
The evaluation time is deliberately fixed for replay, not the current time.
Both commands are local-only; no SSH, API key, AI inference or network writes.
Exit 0 means report generated, not reachability or a safe change. Exit 1 means
invalid or unsupported input. Reports may contain sensitive network metadata;
store securely and redact before sharing. Only use trusted local bundles.

## Lab acceptance gates before live use

- Verify clean CI and installed-wheel offline demo.
- Test Linux isolated namespace snapshot, route, nftables and PBR with expected
  results. Keep evidence private and record collection timestamps.
- Use an authorized Cisco IOS and FortiGate virtual lab. Obtain host keys through
  a trusted channel, install verified known_hosts records, and use read-only
  accounts. Verify direct SSH rejects unknown and mismatched keys.
- Live nested SSH stays disabled. An experimental direct FortiOS SSH exec
  collector is available; actual FortiGate exec support is not yet validated. Direct IOS command timestamps are now recorded; explicit table provenance
  and authorized live validation remain necessary before candidate path acceptance.
- Capture fixture cases for normal route, missing evidence, loop, discard,
  one-sided adjacency and stale state. Compare modeled findings with independent
  device diagnostics and controlled traffic observations.
- Do not use production credentials or modify production infrastructure.

Full forwarding, PBR/NAT/firewall composition, and protocol convergence are
outside the current multi-vendor candidate model.

The second what-if example assumes a bidirectional outage of the selected
reciprocal adjacency. Expected after status: `hypothetical_link_unavailable`.
This holds the route table fixed and does not model failover or convergence.
Supply exactly one change per bundle. Baseline evidence is never overwritten.

Next-hop scenario: `nettwin candidate-what-if examples/multivendor-next-hop.json`.
Expected after status: `insufficient_evidence` because the hypothetical gateway
is not observed on the peer port. No route change is applied. Explicit Cisco
single-table headers can now be preserved; unlabeled and multi-table outputs
remain unknown. This is not general VRF collection support.

## Experimental direct FortiOS capture

Use only an authorized isolated lab and a device-side read-only account. Install
independently verified host keys in the invoking user's known_hosts. Set the
existing NETTWIN_DEVICE_USERNAME and NETTWIN_DEVICE_PASSWORD environment variables
locally (never commit credentials). Run:

```bash
nettwin collect-fortios --authorized-lab --host 192.0.2.1 --device-id fw1 --scope-id root -o fw1-evidence.json
```

Replace the documentation address and scope with your lab values. The collector
uses SSH exec without a PTY, a fixed get-command allowlist, and strict host-key
verification. It does not enter configuration mode or change paging settings.
If the platform does not support exec, it fails rather than falling back to an
interactive shell. Output is local, exclusive, and mode 0600. Exit 2 means
required evidence is incomplete; exit 0 does not certify parser completeness.
Real FortiOS compatibility, identity trust and routing-context accuracy remain
lab acceptance gates. Never use production credentials.

## Assemble collected evidence offline

Convert a previously captured Linux snapshot with an explicit identity and scope:

```bash
nettwin evidence-linux linux-snapshot.json --device-id linux1 --scope-id ns-blue -o linux-evidence.json
```

Create a manifest containing the same analysis settings as the synthetic example
but without `envelopes`. Specify every input evidence file on the command line;
no JSON-supplied paths are followed. Choose real device/scope identifiers, table
selections, neighbor bindings and an explicit timezone-aware evaluation time.

```bash
nettwin bundle-build manifest.json linux-evidence.json fw1-evidence.json -o lab-bundle.json
nettwin candidate-diagnose lab-bundle.json
```

Output files are exclusive and private (0600). Combined input and output sizes
are bounded; duplicate scopes and references to unknown collected scopes are
rejected. Assembly does not attest device identity, freshness or connectivity.
Cisco direct evidence export remains a separate integration task.
