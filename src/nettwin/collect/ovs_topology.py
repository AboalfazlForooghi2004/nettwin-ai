"""Conservative patch-peer correlation within one OVS database."""
from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from nettwin.collect.ovs_evidence import OvsDatabaseContext


@dataclass(frozen=True)
class PatchPair:
    left_interface: str
    right_interface: str
    left_bridge: str
    right_bridge: str


def patch_pairs(
    context: OvsDatabaseContext, peers: Mapping[str, str],
) -> tuple[PatchPair, ...]:
    """Correlate explicit peer names supplied from the same database capture.

    The caller must establish provenance of peers. This is configuration
    correlation, not evidence of installed flows or operational connectivity.
    """
    interfaces = {item.uuid: item for item in context.interfaces}
    names = Counter(item.name for item in context.interfaces)
    by_name = {item.name: item for item in context.interfaces if names[item.name] == 1}
    port_owners = Counter(rel.child_uuid for rel in context.bridge_ports)
    bridges = {
        rel.child_uuid: rel.parent_uuid for rel in context.bridge_ports
        if port_owners[rel.child_uuid] == 1 and rel.parent_uuid in context.root_bridge_ids
    }
    interface_owners = Counter(rel.child_uuid for rel in context.port_interfaces)
    owners = {
        rel.child_uuid: bridges[rel.parent_uuid] for rel in context.port_interfaces
        if interface_owners[rel.child_uuid] == 1 and rel.parent_uuid in bridges
    }
    pairs = []
    for uid, item in sorted(interfaces.items()):
        if item.interface_type != "patch" or uid not in owners or names[item.name] != 1:
            continue
        peer_name = peers.get(uid)
        if not isinstance(peer_name, str):
            continue
        peer = by_name.get(peer_name)
        if (
            peer is None or peer.uuid <= uid or peer.interface_type != "patch"
            or peer.uuid not in owners or peers.get(peer.uuid) != item.name
        ):
            continue
        pairs.append(PatchPair(uid, peer.uuid, owners[uid], owners[peer.uuid]))
    return tuple(pairs)
