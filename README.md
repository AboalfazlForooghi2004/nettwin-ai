# NetTwin AI

Evidence-driven network intelligence and troubleshooting platform.

NetTwin AI loads a modeled network topology, diagnoses connectivity problems
between endpoints, explains findings with structured evidence, and evaluates
hypothetical changes — all without touching real devices.

## Linux Network Doctor (v0.2.0 beta 1)

```bash
nettwin snapshot -o snapshot.json
nettwin diff before.json after.json --configuration --fail-on-change
nettwin diagnose snapshot.json --src 192.0.2.1 --dst 198.51.100.2 --dport 443
nettwin nat-inventory snapshot.json
```

Run `python scripts/linux_beta_demo.py` for an offline before/after incident.
See [Linux beta scope](docs/linux-beta.md) and [diagnostic semantics](docs/linux-diagnosis.md).
Optional `--explain --language fa` sends only allowlisted diagnostic codes to Cloudflare.
No AI credentials are needed for deterministic analysis.

## Principles

- **The network model is the source of truth.** Deterministic code produces every
  finding; AI only explains results.
- **VRF context is mandatory.** Overlapping IP prefixes in different VRFs are
  distinct; connectivity is never inferred from IP equality alone.
- **Read-only MVP.** No device writes, no arbitrary shell execution, no configuration
  deployment. What-if simulations run on copies of the model.
- **Evidence-based diagnostics.** Every finding carries traceable evidence and
  explicit status (`reachable`, `unreachable`, `unknown`, `incomplete`).

## Quick start

```bash
# Install (editable) with dev dependencies
pip install -e ".[dev]"

# Run tests
pytest

# Lint
ruff check .

# Run the application entry point
python -m nettwin.main

# Run the read-only MCP server (stdio); topology from $NETTWIN_TOPOLOGY
# (default: bundled synthetic healthy topology)
nettwin-mcp            # or: python -m nettwin.mcp_server

# Reproduce the acceptance demonstration (six example MCP tool calls)
python scripts/demo_mcp.py
```

## MCP tools (read-only)

| Tool | Purpose |
|---|---|
| `list_devices` | Modeled devices + interface counts |
| `list_vrfs` | VRFs with interface/endpoint/route counts |
| `get_topology_summary` | Counts, components, boundary violations, services |
| `get_endpoint_details` | Endpoint by **id** (never IP alone) + VRF/device/service |
| `check_connectivity` | Explicit status + finding codes + limitations |
| `diagnose_connectivity` | Full findings with evidence + recommendations |
| `simulate_route_removal` | What-if route removal impact report |
| `simulate_link_failure` | What-if link failure impact report |
| `diagnose_linux` | Scoped offline Linux route and filter evidence, optional return lookup |
| `compare_linux_snapshots` | Compare caller-supplied Linux snapshot records |

The server exposes **no** shell, SSH, Python execution, or write operations.
Simulations run on deep copies; the original topology is never modified.

## HQ lab scenario (switches + firewalls, exact IPs)

Fixtures model a 6-device lab — `sw-blue-1`, `sw-green-1`, `sw-core-1`,
`sw-dmz-1` (switches) and `fw-edge-1`, `fw-branch-1` (firewalls) — with
exact IPs across 5 VRFs (BLUE, GREEN, DMZ, BRANCH, MGMT), overlapping
`10.10.1.0/24` in BLUE/GREEN, and a shared Web Portal (`10.100.0.10:443`)
explicitly allowed from all three tenant VRFs.

| Fixture | Purpose |
|---|---|
| `fixtures/lab_hq.yaml` | Healthy lab |
| `fixtures/lab_hq_missing_route.yaml` | Same lab without `r-blue-to-dmz` |

## Running on your machine (with LLM gateway access)

```bash
# 1. Python 3.12+ then:
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# 1b. Optional Cloudflare Workers AI configuration:
cp env.example .env    # set account ID and API token locally

# 2. Verify everything
pytest                     # full test suite
ruff check .

# 3. Verify the configured Workers AI model
python scripts/llm_check.py --list      # configured model ids
python scripts/llm_check.py            # ping configured models

# 4. Full lab demo: deterministic matrix + what-if + LLM evaluation loop
python scripts/lab_demo.py
#    (LLM part asks each model for VERDICT: <status> and prints an
#     accuracy table against the deterministic engine)

# 5. MCP server (topology from $NETTWIN_TOPOLOGY, bundled synthetic healthy fixture)
NETTWIN_TOPOLOGY=fixtures/lab_hq.yaml nettwin-mcp
```

Cloudflare Workers AI is the default optional LLM provider. See
[provider setup and privacy boundaries](docs/cloudflare-ai.md). The fixture
lab demo is modeled-only; do not send real network data to external AI
services without organizational authorization.

### Troubleshooting

- **`ModuleNotFoundError: No module named 'nettwin'` / `'mcp'`** — pytest is
  not running on the venv interpreter (or the editable install broke because
  the home path contains special characters like `@`). Fix:
  ```bash
  . .venv/bin/activate
  python -m pip install -e ".[dev]"
  python -m pytest            # always via `python -m`, never bare pytest
  ```
  Tests also run without any install (`pythonpath = ["src"]` in
  pyproject.toml). For the MCP server in that case:
  `PYTHONPATH=src python -m nettwin.mcp_server`.
- **LLM `HTTP 401`** — check the account-scoped token in `.env` (see `env.example`), then verify with
  `python scripts/llm_check.py`.

## Project layout

```text
src/nettwin/
├── main.py          # application entry point
├── domain/          # Pydantic domain models
├── data/            # YAML loading and validation
├── graph/           # NetworkX VRF-aware topology graph
├── diagnostics/     # deterministic diagnostic engine
├── simulation/      # what-if analysis on model copies
└── mcp_server/      # read-only MCP tool interface
tests/               # pytest test suite
fixtures/            # synthetic YAML topologies
```

## MVP scope

The MVP demonstrates: topology loading, multi-tenant VRF modeling,
connectivity diagnostics with evidence, what-if route/link simulation, and
read-only MCP tools. See `IMPLEMENTATION_STATUS.md` for progress and known
limitations.

## License

Apache-2.0; see [LICENSE](LICENSE).

## Releases

Python package version `0.2.0b1` corresponds to Git tag `v0.2.0-beta.1`.
Download the wheel and SHA-256 checksum from GitHub Releases after successful
publication. No PyPI upload is configured. Live Cloudflare inference is
optional and tracked separately from deterministic Linux beta validation.
