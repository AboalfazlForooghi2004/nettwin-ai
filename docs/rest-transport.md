# Experimental HTTPS transport

The `nettwin.collect.transport` module defines the common
`ReadOnlyTransport.read(resource_id)` contract and immutable `ReadResult`.
The first implementation is `RestTransport` in
`nettwin.collect.rest_transport`. Existing SSH collectors and the independently
authenticated SSH chain are unchanged; they have not been adapted to this
contract yet. The [shared REST collection engine](rest-collection.md) sequences approved
HTTPS reads through this transport; it introduces no CLI command or automatic
transport fallback.

## Request boundary

- One explicitly configured literal management IP within the caller's
  authorized CIDR scope. No hostname resolution, discovery, or bulk requests.
- Explicit resource IDs mapped to approved absolute API paths. A read call
  takes the ID, not an arbitrary URL or HTTP method. The initial path grammar
  excludes query strings, percent-encoding, fragments, and traversal segments.
  Explicit YANG JSON mode additionally accepts module-qualified identifiers
  only under `/restconf/data/`; operations and encoded list keys are rejected.
- HTTPS GET only, using the system trust store or an independently trusted CA
  bundle. Certificate verification and IP SAN matching are required, with TLS
  1.2 or newer. No verification bypass, HTTP upgrade, proxy, redirect, retry, or
  SSH fallback.
- The operator must independently verify that each API resource is read-only
  and provision device-side read-only authorization. GET by itself does not
  guarantee a server-side operation is harmless.
- Optional bearer or Basic authentication is mutually exclusive and passed in
  the Authorization header, never the path or result. Basic authentication
  requires explicit credentials and the same verified HTTPS connection. No token or response content is written to disk by this
  transport; downstream artifact handling must still protect private evidence.
- Each read has a configurable socket operation timeout (not an end-to-end
  deadline), and a bounded response size of at most 8 MiB. No compressed
  responses are decoded. Only HTTP 200 responses with supported JSON media
  types, valid UTF-8 JSON, and unambiguous object keys return body bytes.
  Explicit YANG mode requires `application/yang-data+json`.

## Result contract

Each result records the transport kind, approved resource ID, status and
timezone-aware timestamps. Approved reads also record the requested IP and
port; endpoint metadata is not additional identity attestation. HTTP status and media type are included where
available; success response bytes are kept out of the result's default repr.
Errors return no body, and fixed status categories rather than raw exception
messages or server-provided error text. HTTP success and syntactically valid
JSON are acquisition facts only: they do not prove vendor-level operation
success, trustworthy device identity beyond TLS, completeness, or reachability.

## Verification and next increment

Mock tests exercise request scope, authorization handling, TLS settings,
unsupported operation rejection, response limits, error classification and
cleanup. A loopback-only test creates ephemeral CA and server certificates,
checks a valid trusted connection, and rejects both an untrusted CA and a
trusted certificate with a mismatched IP SAN. It skips if OpenSSL is absent.
No real network equipment is contacted by these tests.

The experimental [FortiOS monitor adapter](fortios-rest-adapter.md) and
[Cisco IOS XE RESTCONF adapter](cisco-restconf-adapter.md) define candidate
resource maps and normalize acquired responses into offline evidence envelopes.
A shared library-level engine now selects the explicit profile and checks
identity before collecting inventory. Version-specific device verification,
CLI selection, and live PNETLab testing
remain separate next increments. The existing lab's
single reachable IOS seed does not by itself provide HTTPS access to internal
devices. A separately authorized reachable management path is required.
