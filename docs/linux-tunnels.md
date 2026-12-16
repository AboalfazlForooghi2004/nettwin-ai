# Linux VXLAN and GENEVE inventory

The digital twin exposes `device.linux_tunnels` for Linux evidence. It reads
already collected detailed link rows and keeps namespace scope from the input
envelope. No additional collection command is needed.

Supported fields are the reported tunnel kind, interface name/index, VNI (`id`),
local/remote/group address, destination UDP port (`dstport`), and external mode.
Absent values remain unknown; no UDP port, remote endpoint or VNI is defaulted.
Unknown native parameters are listed by name in `unmodeled_fields`. Invalid
parameters generate limitations while valid fields remain available. Duplicate
interface names or indices cannot establish a tunnel identity.

Use `linux_tunnel_context(envelope)` for standalone offline normalization, or
`build_twin(...)` for scoped device inventory. Native row evidence pointers are
preserved. Source timestamps and freshness remain in the device's links section.

The inventory does not establish a remote peer, FDB entry, underlay route,
encapsulation policy or packet delivery. External metadata, OVS tunnel options
and namespace-to-namespace correlation require further evidence. Tests use
synthetic Linux link observations; real VXLAN/GENEVE integration remains pending.

Reference: https://man7.org/linux/man-pages/man8/ip-link.8.html
