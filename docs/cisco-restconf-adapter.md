# Experimental Cisco IOS XE RESTCONF evidence profile

The IOS XE profile is an offline normalizer, not a live collector or a claim
of support for every Cisco platform. It is intentionally limited to a narrow
operational YANG representation. The existing Cisco IOS CLI evidence profile
is unchanged.

## Candidate resource map

| Resource ID | RESTCONF data resource |
| --- | --- |
| `identity` | `/restconf/data/Cisco-IOS-XE-device-hardware-oper:device-hardware-data` |
| `interfaces` | `/restconf/data/Cisco-IOS-XE-interfaces-oper:interfaces` |
| `routes` | `/restconf/data/ietf-routing:routing-state` |

An operator must establish that an actual IOS XE release supports these
resources, that a management IP is independently reachable and authorized,
and that a read-only account and trusted TLS certificate are in place.
The REST transport's explicit `application/yang-data+json` mode supports this
resource map. The [shared REST collection engine](rest-collection.md) can sequence these
three explicit resource reads after matching a configured transport and target.
No CLI command, automatic discovery, authorization expansion, or SSH-to-HTTPS
fallback is introduced.

## Evidence and limits

`nettwin.collect.cisco_restconf.from_cisco_restconf` accepts caller-supplied
`ReadResult` objects, a device ID, scope ID, expected chassis serial, and
expected management IP and port. The expected serial must be independently
known. The identity resource must match a single chassis. Transport kind,
resource ID, requested endpoint, success code, content type, valid timestamps,
and bounded JSON are checked before any normalized inventory is admitted.
Missing, failed, malformed, mismatched and unsupported sections stay explicit;
a capture is not assumed to be atomic or complete.

- Hardware: a single `hw-type-chassis` inventory entry, serial, software
  version, and optional part number. Stacks are not supported.
- Interfaces: names, operational state, explicit VRF, and primary IPv4
  address with a dotted subnet mask. Duplicate names or malformed addresses
  invalidate the section. IPv6 and secondary addresses are not modeled.
- Routes: the legacy `ietf-routing:routing-state` shape with named routing
  instances and RIBs, explicit IPv4 address family, prefixes, protocol labels,
  simple or list-form next hop, and optional special next hop. Each table is
  identified by its instance/RIB pair. Recognized IPv6 RIBs are skipped;
  unsupported shapes are not interpreted as an empty IPv4 routing table.
- Normalized inventory and provenance integrate with the common facts and
  digital twin. No LLDP, neighbor or link claims are inferred from RESTCONF
  route/interface data. Routing observations are not candidate-path inputs;
  differences across versions and incomplete ECMP reporting still need
  device-level verification.
- Raw decoded payloads are private evidence. The adapter does not store or
  manage credentials. Do not publish live captures or credentials in Git.

## Validation

Synthetic tests cover matching/mismatching identity and endpoint, partial
captures, malformed interfaces and routing schemas, multiple next hops,
scoped facts, provenance, roundtripping and candidate-path exclusion.
HTTPS tests use mocks or loopback, not physical equipment.

This profile has not been validated on a real IOS XE device. The existing
PNETLab legacy IOS/IOL images are not assumed to expose RESTCONF. The legacy
CLI collector remains the relevant profile for that lab until an appropriate
IOS XE image and management path are available.

## Reference models

- [Cisco IOS XE RESTCONF programming guide](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/prog/configuration/1713/b_1713_programmability_cg/m_1713_prog_restconf.html)
- [Cisco device hardware operational model](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/1681/Cisco-IOS-XE-device-hardware-oper.yang)
- [Cisco interfaces operational model](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/1681/Cisco-IOS-XE-interfaces-oper.yang)
- [Legacy routing-state model distributed by Cisco](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/1661/ietf-routing.yang)
