# Vendor evidence contract v1

The evidence envelope is an offline adapter foundation, not a unified forwarding
engine. All callers explicitly provide a device ID and scope ID. Neither an IP
address nor a hostname is inferred to be globally unique. IDs must match any
existing collector-assigned device ID. Preserve namespaces, VRFs, routing tables,
VDOMs and vendor-specific evidence; do not merge on IP equality.

Each section reports acquisition status: observed, failed, missing or unknown.
Observed means a known section was collected with the expected outer shape or
a successful, nonempty command response. It does not certify parser completeness,
current freshness or reachability. Missing data is never proof of absence.
Linux preserves the native non-atomic capture interval and section timestamps.
Cisco legacy run time remains in native payload; per-command times are unknown.
FortiOS parsed observations have no per-command status or timestamp, so their
sections are unknown until collector provenance is added. No current time is
substituted for missing time.

The envelope contains a defensive copy of the full native payload and must remain
local. It may contain sensitive topology, command output and identifying metadata.
Do not publish, send to an LLM, or expose it through MCP. The typed envelope
does not sanitize evidence, attest host identity, or validate forwarding semantics.

Next steps: capture FortiOS command outcomes and timestamps, define normalized
interface and route facts with evidence references and explicit unknown state,
then add offline cross-vendor validation. Secure live recursive SSH and
authorized lab acceptance remain separate gates.

## Explicit FortiOS command records and normalized facts

`from_fortios_commands` accepts caller-recorded allowlisted outcomes and optional
capture timestamps. Duplicate, failed and empty records are never parsed as
successful data. The original parsed-only adapter stays conservative. This does
not implement a live FortiOS collector.

`normalize_facts` exposes observed interface names, conservative link state,
route prefixes, explicit table/VRF values and reported next hops with JSON pointers
into native evidence. It does not resolve routes, infer default VRFs, select an
ECMP next hop, attest identity or establish reachability. Native data remains
local and is authoritative for semantics omitted from the normalized facts.

## Scoped digital twin inventory

`build_twin` combines offline envelopes without conflating device IDs or scopes.
It requires an explicit timezone-aware evaluation time and maximum age, preserves
per-section freshness, and rejects duplicate captures for a device/scope pair.
Address reuse across owners is review-required evidence, never automatic proof
of a conflict or link. Cisco interface-brief addresses have no inferred prefix.
FortiOS VDOM labels are preserved when supplied by the parser. The model contains
no inferred links or forwarding verdicts. Native envelopes must be retained for
resolving evidence pointers. Missing timestamps remain unknown; no timestamp
can establish that network state has not changed since collection.

## Scoped adjacency evidence

`build_scoped_topology` uses observed CDP/LLDP rows, exact interface names and
explicit operator-provided neighbor bindings scoped to the observer. It reports
reciprocal fresh, reciprocal with unverified time, one-sided, conflicting, and
unresolved claims. A reciprocal fresh claim is not a physical or forwarding
verification. Competing advertisements prevent promotion; missing scope bindings
are unresolved. Legacy Cisco capture timestamps remain unknown. Linux does not
yet collect neighbor-discovery protocol evidence. No IP or prefix is used to infer
adjacency. The graph is local-only and does not implement packet-path analysis.

## Candidate path analysis (offline)

`trace_candidate` walks a single candidate next hop under caller-selected tables.
It requires fresh route/interface evidence, a unique longest observed prefix,
a unique next hop, reciprocal fresh adjacency and a matching fresh peer-port
address. It stops on ambiguity or insufficient evidence, recognizes repeated
scoped device/table states, and reports explicit Linux discard route types.
The output never establishes reachability, actual loss or live packet traversal.
No observed route does not establish absence. Cisco legacy observations lack
per-command timestamps and explicit table labels and therefore cannot drive a
live-quality candidate walk without further provenance work. Synthetic tests
supply those fields explicitly. Linux lacks supported adjacency collection.
Policy rules, NAT, firewall, ECMP selection and FIB installation remain separate.

## Candidate diagnosis (offline)

`diagnose_candidate` recomputes the candidate walk and maps the first stopping
condition to a typed finding with deterministic guidance. Findings distinguish
candidate blockers, evidence gaps, observations and analysis limits. Native row
pointers include their owning device/scope and path-step index, including peer
address evidence. A modeled loop retains the repeated segment. No observed
route, missing data or a hop bound is not a confirmed network failure. The
report is local-only; it is not an exhaustive RCA or a live forwarding verdict.

## What-if route removal

`compare_route_removal` removes one explicitly selected normalized route row
from deep-copied offline evidence and compares the deterministic candidate
reports at the same evaluation time and table selections. Original evidence
is not changed; `remove_route_copy` reconstructs the hypothetical input used
for after-reference resolution. Original raw command transcripts and timestamps
are retained, not recaptured. A changed status is not a verdict on whether a
network change is beneficial. Convergence, link failures, and next-hop edits
remain outside this initial scope. No device connection or configuration write
is performed.

## Direct Cisco capture timestamps

Direct Cisco collection now records UTC start and finish for each command.
The adapter uses the start of a valid interval as a conservative freshness
bound; legacy and malformed intervals remain unknown. Timestamping does not
establish parser completeness or a routing table identifier. Existing route
rows are unchanged. Direct dispatch rejects control characters and sends only
canonical allowlisted commands. The shared vendor validator rejects control
characters as well. Live nested SSH remains disabled.

## What-if link outage

`compare_link_failure` requires an explicitly selected reciprocal fresh
adjacency and compares the candidate walk with a bidirectional hypothetical
outage. It preserves all observations, keeps the route table fixed and stops
at the affected edge with `hypothetical_link_unavailable`. This is an analysis
limit under a scenario assumption, not observed failure or predicted convergence.

## What-if next-hop replacement and Cisco context

A single existing gateway and outgoing interface may be replaced in a defensive
copy, provided the table and original next hop are unambiguous. The new interface
must be uniquely observed. The model rejects unsupported Linux next-hop forms
and mismatched IP families. No convergence or policy selection is modeled.
Cisco route evidence can preserve a single explicit leading `Routing Table:`
header when reparsed rows match the original rows. Unlabeled or multiple table
headers remain unknown; no global table is assumed.
