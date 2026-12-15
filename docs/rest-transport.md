# Experimental HTTPS transport

The `nettwin.collect.transport` module defines the common
`ReadOnlyTransport.read(resource_id)` contract and immutable `ReadResult`.
The first implementation is `RestTransport` in
`nettwin.collect.rest_transport`. Existing SSH collectors and the independently
authenticated SSH chain are unchanged; they have not been adapted to this
contract yet. There is no new CLI command or automatic transport fallback.

## Request boundary

- One explicitly configured literal management IP within the caller's
  authorized CIDR scope. No hostname resolution, discovery, or bulk requests.
- Explicit resource IDs mapped to approved absolute API paths. A read call
  takes the ID, not an arbitrary URL or HTTP method. The initial path grammar
  excludes query strings, percent-encoding, fragments, and traversal segments.
- HTTPS GET only, using the system trust store or an independently trusted CA
  bundle. Certificate verification and IP SAN matching are required, with TLS
  1.2 or newer. No verification bypass, HTTP upgrade, proxy, redirect, retry, or
  SSH fallback.
- The operator must independently verify that each API resource is read-only
  and provision device-side read-only authorization. GET by itself does not
  guarantee a server-side operation is harmless.
- An optional bearer token is passed in the Authorization header, never the
  path or result. No token or response content is written to disk by this
  transport; downstream artifact handling must still protect private evidence.
- Each read has a configurable socket operation timeout (not an end-to-end
  deadline), and a bounded response size of at most 8 MiB. No compressed
  responses are decoded. Only HTTP 200 responses with supported JSON media
  types, valid UTF-8 JSON, and unambiguous object keys return body bytes.

## Result contract

Each result records the transport kind, approved resource ID, status and
timezone-aware timestamps. HTTP status and media type are included where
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

The experimental [FortiOS monitor adapter](fortios-rest-adapter.md) now
defines a candidate resource map and normalizes acquired responses into an
offline evidence envelope. FortiOS version-specific verification, IOS-XE API
profiles, CLI selection, and live PNETLab testing remain separate next increments. The existing lab's
single reachable IOS seed does not by itself provide HTTPS access to internal
devices. A separately authorized reachable management path is required.
