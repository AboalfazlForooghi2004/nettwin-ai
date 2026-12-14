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
