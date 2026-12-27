"""Patch correlation must not infer missing or asymmetric peers."""
from nettwin.collect.ovs_evidence import normalize_ovs
from nettwin.collect.ovs_topology import patch_pairs
from test_ovs_evidence import capture, evidence, uid


def test_reciprocal_patch_pairs():
    raw = capture()
    for row in raw["tables"]["Interface"][:2]:
        row["type"] = "patch"
    facts = normalize_ovs(evidence(raw))
    a, b = uid(5)[1], uid(6)[1]
    assert patch_pairs(facts, {a: "eth1"}) == ()
    assert patch_pairs(facts, {a: "eth0"}) == ()
    assert patch_pairs(facts, {a: "eth1", b: "eth2"}) == ()
    pairs = patch_pairs(facts, {a: "eth1", b: "eth0"})
    assert len(pairs) == 1
    assert (pairs[0].left_interface, pairs[0].right_interface) == (a, b)
    assert pairs[0].left_bridge == uid(2)[1]
    raw["tables"]["Open_vSwitch"] = []
    assert patch_pairs(normalize_ovs(evidence(raw)), {a: "eth1", b: "eth0"}) == ()
