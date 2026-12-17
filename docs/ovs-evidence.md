# Open vSwitch database evidence

The OVSDB collector is a library-level, read-only inventory of one explicitly
authorized local Open_vSwitch database. No OVS query is run by the normal Linux
namespace collector. There is no remote discovery, credential handling, or CLI
entry point for this profile yet.

## Usage

Install the distribution's Open vSwitch client tools and identify the local
database socket. Run with only the permissions needed to read the authorized
socket.

```python
from datetime import UTC, datetime, timedelta

from nettwin.collect.digital_twin import build_twin
from nettwin.collect.ovs_evidence import from_ovs_snapshot
from nettwin.ovs_snapshot import collect_ovs_snapshot

snapshot = collect_ovs_snapshot("/run/openvswitch/db.sock", timeout=10)
evidence = from_ovs_snapshot(
    snapshot, device_id="lab-host", database_scope_id="local-ovsdb"
)
twin = build_twin(
    [], ovs_evidence=[evidence],
    evaluated_at=datetime.now(UTC), max_age=timedelta(minutes=5),
)
print(twin.ovs_databases[0].freshness.status)
```

The path must be a canonical absolute local socket path, not a remote endpoint
or list of endpoints. The fixed query selects only explicit columns of
Open_vSwitch, Bridge, Port and Interface. The command uses no shell and the
query transaction is abort-protected. The collector does not install flows,
write configuration, request interface options or collect external IDs.

The capture records the requested socket and start/end timestamps. A successful
reply contains exactly the selected table/column profile, even when no rows
exist. Unavailable client, timeout, command failure, unsupported reply and
oversized response are recorded separately. Raw error text is not retained.
Responses larger than 8 MiB are rejected after subprocess capture; this is not
a bound on peak subprocess output memory. Keep raw observations private.

## Normalization and limits

- Database and device identities are caller supplied, not attested.
- The database scope is distinct from a network namespace. The twin never joins
  Linux and OVS interfaces by their names.
- Relationships use native UUID references, not name matching. Missing,
  ambiguous or malformed identities and references are reported rather than
  fabricated. A port can reference multiple interfaces.
- Port tag, trunks, customer VLANs and explicit VLAN mode are inventory.
  A schema default mode hint is separate from an explicit mode.
- Empty optional state and an unassigned OpenFlow port remain separate from
  positive link state. No installed flow, forwarding or delivery verdict is
  inferred.
- Freshness is evaluated independently per database scope. The timestamps do
  not prove atomicity with kernel or other device observations.
- Tunnel endpoint correlation, OVS patch-peer resolution, OpenFlow and
  firewall policy analysis are outside this profile.

The tests cover synthetic OVSDB responses and offline normalization; a live OVS
instance is needed for end-to-end integration validation.

References: [Open vSwitch schema](https://www.openvswitch.org/support/dist-docs/ovs-vswitchd.conf.db.5.html),
[ovsdb-client manual](https://www.openvswitch.org/support/dist-docs/ovsdb-client.1.pdf),
[RFC 7047](https://datatracker.ietf.org/doc/html/rfc7047).
