# OpenFlow collection

`nettwin.openflow_snapshot.collect_openflow("/run/openvswitch/br0.mgmt")`
uses a fixed read-only OpenFlow 1.3 dump-flows command against an explicitly
authorized local Unix socket. It does not discover switches, fall back to
other protocols, modify flows, or infer a link to OVSDB.

The native text is sensitive network configuration. Keep it local and private.
The response-size limit applies after subprocess capture, not to peak memory.
A successful command is not a validated flow parser or forwarding verdict.
The snapshot records its own collection interval and failure status.
No live OpenFlow smoke test or Digital Twin integration is included yet.
