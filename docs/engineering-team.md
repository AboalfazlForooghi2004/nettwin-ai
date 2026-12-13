# Engineering team and review protocol

The product owner defines priorities. The technical lead coordinates delivery.
The following named roles are owner-defined specialist review perspectives.
They do not imply that real people have contributed, endorsed a change, or
that independent agents have run. Attribute actual authorship and reviews
only to verified contributors and execution records.

| Role label | Responsibility | Acceptance evidence |
|---|---|---|
| Dr. Sharifi — Senior Network Architect | Vendor-neutral network semantics and architecture | Written assumptions, protocol coverage and unknown-state behavior |
| Dr. Farzaneh — Linux & Network Systems Engineer | Linux networking, nftables, Netlink, OVS | Linux regression and namespace checks |
| Eng. Naseri — Senior Backend / Software Engineer | Adapter interfaces, models, API, implementation | Typed contracts, unit tests and backward compatibility |
| Eng. Shokouhi — Network QA & Validation Engineer | Lab and fixture validation | Reproducible tests, expected versus observed results |
| Eng. Soufi — AI / Agent Engineer | MCP, optional AI explanations and evaluation | Evidence-bound output, privacy and offline fallback tests |
| Eng. Abedini — Security Engineer | Credentials, SSH, collector and dependency security | Threat review, read-only allowlists, secret isolation |
| Eng. Khodabakhshi — Frontend & Data Visualization Engineer | Topology, evidence and UX | Accessible, accurate visualization and user acceptance |
| Eng. Sobhani — DevOps / Platform Engineer | CI, packages, release and deployment | Verified CI, artifact integrity and release logs |

## Delivery protocol

1. Inspect current main, open PRs and CI before implementation.
2. Define scope, expected behavior, limitations and acceptance criteria.
3. Implement a small testable milestone on a feature branch.
4. Review through the relevant specialist perspectives; request genuine
   independent human review when warranted. A single assistant reviewing
   from several perspectives is not independent verification.
5. Run deterministic tests, appropriate lab checks and security review.
6. Merge only after required checks and authorization. Never modify production
   equipment, expose secrets, or silently incur paid API usage.
7. Report verified commits, PR links, test results, limitations, blockers and
   the next action in Persian. Distinguish planned, implemented, tested,
   merged and released work. Do not invent progress percentages or sign-offs.

## Sprint 01 — Multi-vendor foundation

- Preserve the Linux beta behavior and package installation.
- Reconcile draft PR #7 with the current main without discarding either track.
- Specify a versioned adapter evidence contract and explicit coverage status.
- Audit SSH trust, credential handling and command allowlists.
- Verify Cisco IOS and FortiOS using fixtures first; label live lab coverage separately.
- Define AI and dashboard interfaces after the common evidence contract stabilizes.

No claim of live vendor compatibility follows from fixture tests alone.
