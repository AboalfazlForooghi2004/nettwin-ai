# Experimental FortiOS REST evidence

This increment defines three candidate monitor resource IDs for use with the
existing read-only HTTPS transport, and an offline adapter from acquired
`ReadResult` objects to a version 1 `EvidenceEnvelope`.

| Resource ID | Approved candidate path | Evidence extracted |
| --- | --- | --- |
| identity | /api/v2/monitor/system/status | Reported model, hostname, serial, firmware, VDOM |
| interfaces | /api/v2/monitor/system/interface | Named runtime interfaces, IPv4 address/prefix, explicit boolean link state |
| routes | /api/v2/monitor/router/ipv4/select | Individual observed IPv4 route rows, gateway, interface, protocol |

These are intentionally narrow candidate profiles based on publicly available
examples. They have not been verified against the PNETLab FortiOS 7.0.2 image.
There is no claim of support for every FortiOS release or all response shapes.

## Integration and limits

- `FORTIOS_REST_RESOURCES` supplies the exact resource ID/path map for the existing
  `RestTransport`. No new HTTP calls are performed by the adapter.
- The adapter accepts explicit device ID, scope ID, expected serial, and expected
  VDOM. An optional expected management IP and port also bind successful reads
  to the requested endpoint and JSON media type; the shared REST collection
  engine always requires this stronger binding. It compares response metadata
  with those inputs, requires an observed
  FortiGate identity before emitting any interface/route facts, and rejects
  mismatched firmware across the capture. These checks do not independently
  attest the identity reported by the API.
- HTTP success is not sufficient. The JSON must have a successful FortiOS
  operation, expected resource metadata, and supported result shape. Transport
  failures, absent resources, malformed responses, mismatches and explicit
  partial/permission-limited rows are distinguished conservatively. All caller
  inputs must originate from the same authorized capture.
- Native REST section names, per-request time bounds, acquisition outcomes, raw
  decoded responses, and source pointers are kept in the private evidence
  payload. The digital twin reads the REST interfaces and addresses separately
  from CLI evidence; an explicit boolean link is not confused with CLI admin
  state. An unspecified IPv4 address is not an assigned address.
- VDOM and VRF are separate. A missing numeric VRF stays unknown. Zero gateway
  is not a next-hop IP. Multiple reported rows with the same prefix remain
  separate observations, rather than silently selecting a path.
- Pagination signals that are present are checked, but absent signals do not
  establish a complete table. Therefore REST route rows are inventory only:
  candidate route diagnosis deliberately returns an experimental-profile
  evidence gap instead of claiming no route or a forwarding outcome.
- The transport does not currently permit query parameters. If a target's API
  defaults to an unexpected VDOM or requires pagination/selection parameters,
  do not merge or guess its results. More API parameter support will require
  its own constrained profile and tests.
- The library adapter is not yet a CLI collector. It does not configure a
  firewall, establish live access to internal lab devices, or perform automatic
  discovery. Device-side read-only API permissions and independently verified
  TLS trust remain required.

Synthetic tests cover matching/mismatched bindings, failed API responses,
partial/unsupported rows, raw evidence pointers, address and route
normalization, time freshness, and the explicit path-analysis boundary.

## Public source examples used for the candidate schema

- [Fortinet technical example for system status](https://community.fortinet.com/fortigate-3/python-script-example-for-fortigate-rest-api-211989):
  endpoint and metadata example for FortiOS 7.4.8.
- [FortiOS 7.0 administration guide: REST API administrator](https://docs.fortinet.com/document/fortigate/7.0.7/administration-guide/399023/rest-api-administrator):
  permissions and token configuration.
- [Zabbix FortiGate HTTP template](https://github.com/zabbix/zabbix/blob/master/templates/net/fortinet/fortigate_http/template_net_fortigate_http.yaml):
  public usage example for the interface monitor resource and object keys.
- [Interface monitor result example](https://stackoverflow.com/questions/78725355/enumerate-rest-api-result-returned-as-nested-pscustomobjects/78726004):
  public sample of runtime address, prefix and link fields.
- [FortiManager API guide, kernel routes example](https://how-to-fortimanager-api.readthedocs.io/en/latest/007_device_management/007_device_management.html):
  example monitor route response from a FortiOS 6.4 device, through a manager.

The latter examples are not a substitute for the version-specific Fortinet
API schema or a direct lab capture.
