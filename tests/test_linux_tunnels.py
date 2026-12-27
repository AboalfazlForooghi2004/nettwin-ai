"""Offline tunnel regressions with no network changes."""
import unittest
from datetime import timedelta

from nettwin.collect.digital_twin import build_twin
from nettwin.collect.evidence import EvidenceStatus, from_linux
from nettwin.collect.linux_tunnels import linux_tunnel_context
from test_linux_l2 import NOW, link, snapshot


def tunnel(kind="vxlan", **data):
    return link("tun0", 8, linkinfo={"info_kind": kind, "info_data": data})


def envelope(rows):
    return from_linux(snapshot(links=rows), device_id="host", scope_id="ns-a")


class TestLinuxTunnels(unittest.TestCase):
    def test_vxlan_observation(self):
        facts = linux_tunnel_context(envelope([tunnel(id=100, local="192.0.2.1",
            remote="192.0.2.2", dstport=4789, external=False, learning=True)]))
        item = facts.tunnels[0]
        self.assertEqual((item.kind, item.vni, item.destination_port), ("vxlan", 100, 4789))
        self.assertEqual(item.remote, "192.0.2.2")
        self.assertEqual(item.unmodeled_fields, ("learning",))
        self.assertEqual(item.evidence.pointer, "/sections/links/data/0")

    def test_geneve_ipv6(self):
        item = linux_tunnel_context(envelope([tunnel("geneve", id=0,
            remote="2001:0db8::2", dstport=6081)])).tunnels[0]
        self.assertEqual(item.remote, "2001:db8::2")
        self.assertEqual(item.vni, 0)
        self.assertIsNone(item.external)

    def test_external_missing_values_not_defaulted(self):
        item = linux_tunnel_context(envelope([tunnel("geneve", external=True)])).tunnels[0]
        self.assertTrue(item.external)
        self.assertIsNone(item.vni)
        self.assertIsNone(item.destination_port)
        self.assertIsNone(item.remote)

    def test_invalid_parameters_remain_unknown(self):
        for data in ({"id": True}, {"id": 2**24}, {"dstport": 65536},
                     {"local": "hostname"}, {"remote": "fe80::1%eth0"}, {"external": "yes"}):
            with self.subTest(data=data):
                facts = linux_tunnel_context(envelope([tunnel(**data)]))
                self.assertEqual(len(facts.tunnels), 1)
                self.assertTrue(any("invalid" in note for note in facts.limitations))

    def test_duplicate_identity_rejected(self):
        row = tunnel(id=1)
        self.assertEqual(linux_tunnel_context(envelope([row, row])).tunnels, ())
        self.assertEqual(linux_tunnel_context(envelope([row, link("tun0", 9)])).tunnels, ())
        self.assertEqual(linux_tunnel_context(envelope([row, link("eth0", 8)])).tunnels, ())

    def test_failed_section_and_non_tunnel(self):
        raw = envelope([tunnel(id=1)])
        section = raw.sections["links"].model_copy(update={"status": EvidenceStatus.FAILED})
        failed = raw.model_copy(update={"sections": {**raw.sections, "links": section}})
        self.assertEqual(linux_tunnel_context(failed).tunnels, ())
        self.assertEqual(linux_tunnel_context(envelope([link("eth0", 2)])).tunnels, ())

    def test_twin_preserves_namespace(self):
        a = envelope([tunnel(id=100)])
        b = a.model_copy(update={"scope_id": "ns-b"})
        twin = build_twin([b, a], evaluated_at=NOW, max_age=timedelta(minutes=1))
        self.assertEqual(len(twin.devices), 2)
        self.assertEqual(twin.devices[0].linux_tunnels.tunnels[0].vni, 100)
        self.assertEqual(twin.ovs_databases, ())


if __name__ == "__main__":
    unittest.main()
