# Vendor PoC release gates

These gates distinguish fixture-based validation from live equipment validation.
A green fixture job is not evidence of live SSH, REST, discovery or forwarding.

| Scope | Automated gate | Remaining live gate |
| --- | --- | --- |
| Linux | namespace-smoke | integrated VRF/PBR/NAT packet scenarios |
| Cisco IOS | Vendor fixture PoC (Cisco) | authorized SSH and RESTCONF collection on supported devices |
| FortiGate | Vendor fixture PoC (FortiGate) | authorized SSH and REST API collection |
| OVS | ovsdb-smoke, openflow-smoke | packet forwarding and cross-scope correlation |
| Multi-vendor | Vendor fixture PoC (MultiVendor) | seed-based discovery across authorized lab, verified host keys |

Record exact commit, platform/version, scope, command, expected and actual
result, and sanitized evidence. Mark unsupported capabilities explicitly.
Do not store credentials or private device output in CI artifacts.
Stable release requires explicit support boundaries, passing regression checks,
security review, and live validation of advertised capabilities.
