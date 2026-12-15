# Shared REST collection engine (experimental)

`nettwin.collect.rest_collection` is the library-level acquisition coordinator
for the two experimental HTTPS evidence profiles. It separates selection,
transport configuration, acquisition and normalization. It does not modify
the existing Cisco/FortiOS CLI collectors, Linux snapshots or discovery.

## Explicit target and profile

The immutable `RestCollectionTarget` carries a `RestProfile`, caller-defined
scope and device IDs, independently known serial, literal management IP and
port. FortiOS additionally requires an explicit expected VDOM. The profile
selects a fixed resource map and response media type:

| Profile | Native API | Identity check | Other resources |
| --- | --- | --- | --- |
| `FORTIOS_MONITOR` | JSON monitor API | Serial, VDOM and reported FortiGate identity | Interfaces, IPv4 routes |
| `IOSXE_RESTCONF` | operational YANG JSON | Single chassis serial and software version | Interfaces, IPv4 RIB observations |

Before calling `collect_rest_evidence(target, transport)`, the caller must
construct the existing `RestTransport` for this exact endpoint, resource map
and media type. Its authorized CIDR validation, trusted TLS verification and
operator-provisioned read-only credentials are unchanged. The engine compares
this configuration before any read and rejects a different endpoint, resource
map or media type. The scope ID is a logical evidence label, not a new network
authorization grant. No credentials are part of the target or result.

## Collection behavior

1. Read the profile's `identity` resource and normalize it through the vendor
   adapter. An unknown, failed or mismatched identity stops the sequence;
   interfaces and routes remain missing.
2. If identity is observed, read `interfaces` and `routes` in that order. Each
   response is independently normalized. Authentication, TLS or oversized
   response failures stop further reads; other section failures can coexist
   with successful observations. No retry or fallback is attempted.
3. Retain at most 8 MiB of raw response bytes across the capture. If a response
   would exceed the remaining retention budget, discard its body, mark it as
   `too_large` and stop. This is a retention bound, not a whole-request byte
   budget: the transport separately limits each response before returning it.
4. Return the existing `EvidenceEnvelope`, including per-resource status,
   capture timestamps, normalized inventory and private response provenance.
   Reads are sequential, not an atomic snapshot. Device identity comparisons
   are consistency checks, not independent identity attestation.

`normalize_rest_capture(target, results)` also accepts already acquired
`ReadResult` objects for offline workflows. It uses the same profile and
strict endpoint checks on successful reads. It cannot attest who acquired the
records or whether they came from the same atomic capture. The older FortiOS
adapter can still ingest endpoint-less evidence directly for compatibility;
this weaker legacy mode is not used by the shared engine.

## Verification and boundaries

Synthetic tests check the exact read sequence, both adapters, wrong identity,
transport/profile mismatch before any request, TLS and authentication failure,
retained evidence budget, partial success and endpoint/media consistency.
They use mock HTTPS responses; no live devices are contacted.

The supported profiles still need device-version validation. They preserve
routing inventory but do not produce a REST-derived forwarding verdict.
The engine does not discover addresses, expand scope, use jump hosts, configure
devices, grant privileges or choose credentials. There is no CLI integration or
automatic transport negotiation in this increment. A reachable, separately
authorized management path is required for real device testing.
