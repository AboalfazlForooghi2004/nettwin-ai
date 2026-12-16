"""Synthetic OVSDB transaction and scoped inventory regressions."""
import json
import subprocess
import unittest
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from unittest.mock import patch
from uuid import UUID

from nettwin.collect.digital_twin import Freshness, build_twin
from nettwin.collect.evidence import EvidenceStatus
from nettwin.collect.ovs_evidence import from_ovs_snapshot, normalize_ovs
from nettwin.ovs_snapshot import OVS_COLUMNS, collect_ovs_snapshot

NOW = datetime(2026, 12, 16, tzinfo=UTC)
SOCKET = "/run/openvswitch/db.sock"


def uid(number):
    return ["uuid", str(UUID(int=number))]


def ovs_set(*values):
    return ["set", list(values)]


def capture():
    return {
        "schema_version": 1, "source": "ovsdb_open_vswitch", "scope": "ovs-database",
        "requested_socket": SOCKET, "status": "ok",
        "started_at": NOW.isoformat(), "finished_at": NOW.isoformat(),
        "tables": {
            "Open_vSwitch": [{"_uuid": uid(1), "bridges": uid(2), "ovs_version": "3.3.0"}],
            "Bridge": [{"_uuid": uid(2), "name": "br0", "ports": ovs_set(uid(3), uid(4)),
                        "datapath_type": ""}],
            "Port": [
                {"_uuid": uid(3), "name": "bond0", "interfaces": ovs_set(uid(5), uid(6)),
                 "tag": 100, "trunks": ovs_set(), "cvlans": ovs_set(), "vlan_mode": ovs_set()},
                {"_uuid": uid(4), "name": "uplink", "interfaces": uid(7), "tag": 200,
                 "trunks": ovs_set(100, 200), "cvlans": ovs_set(), "vlan_mode": "native-tagged"},
            ],
            "Interface": [
                {"_uuid": uid(5), "name": "eth0", "type": "", "ofport": 1,
                 "admin_state": "up", "link_state": "up"},
                {"_uuid": uid(6), "name": "eth1", "type": "", "ofport": -1,
                 "admin_state": "up", "link_state": "down"},
                {"_uuid": uid(7), "name": "eth2", "type": "system", "ofport": ovs_set(),
                 "admin_state": ovs_set(), "link_state": ovs_set()},
            ],
        },
    }


def evidence(snapshot=None, scope="db"):
    return from_ovs_snapshot(
        capture() if snapshot is None else snapshot, device_id="host", database_scope_id=scope,
    )


def reply(snapshot=None):
    tables = (capture() if snapshot is None else snapshot)["tables"]
    return json.dumps([{"rows": tables[name]} for name in OVS_COLUMNS]).encode()


class TestOvsCollection(unittest.TestCase):
    @patch("nettwin.ovs_snapshot.subprocess.run")
    def test_fixed_query(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, stdout=reply())
        result = collect_ovs_snapshot(SOCKET, timeout=5)
        args, kwargs = run.call_args
        command = args[0]
        self.assertEqual(command[:4], ("ovsdb-client", "--timeout=5", "query", f"unix:{SOCKET}"))
        self.assertEqual(json.loads(command[4]), ["Open_vSwitch", *(
            {"op": "select", "table": name, "where": [], "columns": list(columns)}
            for name, columns in OVS_COLUMNS.items()
        )])
        self.assertEqual(kwargs["timeout"], 6)
        self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
        self.assertEqual(result["tables"], capture()["tables"])
        self.assertEqual(evidence(result).status, EvidenceStatus.OBSERVED)

    @patch("nettwin.ovs_snapshot.subprocess.run")
    def test_invalid_endpoint_and_timeout(self, run):
        for endpoint in ("tcp:host:6640", "unix:/run/db.sock", "db.sock", "/run/../db.sock",
                         "/run/db.sock,tcp:host:6640", "/run//db.sock", "/run/db.sock/"):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                collect_ovs_snapshot(endpoint)
        for timeout in (True, 0, 61, 1.5):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                collect_ovs_snapshot(SOCKET, timeout=timeout)
        run.assert_not_called()

    @patch("nettwin.ovs_snapshot.subprocess.run")
    def test_failures_do_not_retain_raw_output(self, run):
        for exc, status in (
            (FileNotFoundError(), "unavailable"),
            (subprocess.TimeoutExpired("ovsdb-client", 5), "timeout"),
            (PermissionError(), "error"),
        ):
            run.side_effect = exc
            result = collect_ovs_snapshot(SOCKET)
            self.assertEqual(result["status"], status)
            self.assertNotIn("tables", result)
            self.assertEqual(evidence(result).status, EvidenceStatus.FAILED)
        run.side_effect = None
        run.return_value = subprocess.CompletedProcess([], 1, stdout=b"private error")
        result = collect_ovs_snapshot(SOCKET)
        self.assertEqual(result["status"], "error")
        self.assertNotIn("private error", json.dumps(result))

    @patch("nettwin.ovs_snapshot.subprocess.run")
    def test_invalid_responses(self, run):
        malformed = capture()
        malformed["tables"]["Interface"][0]["options"] = {"private": "value"}
        for raw in (b"{}", b"[]", b"\xff", b'[{"rows":[],"rows":[]}]',
                    b'[{"error":"bad"}]', b"NaN", reply(malformed)):
            with self.subTest(raw=raw):
                run.return_value = subprocess.CompletedProcess([], 0, stdout=raw)
                result = collect_ovs_snapshot(SOCKET)
                self.assertEqual(result["status"], "invalid_response")
                self.assertNotIn("tables", result)
                self.assertEqual(evidence(result).status, EvidenceStatus.UNKNOWN)

    @patch("nettwin.ovs_snapshot.MAX_OVS_RESPONSE_BYTES", 10)
    @patch("nettwin.ovs_snapshot.subprocess.run")
    def test_response_limit(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, stdout=reply())
        self.assertEqual(collect_ovs_snapshot(SOCKET)["status"], "too_large")


class TestOvsInventory(unittest.TestCase):
    def test_native_relationships(self):
        facts = normalize_ovs(evidence())
        self.assertEqual(facts.root_uuid, uid(1)[1])
        self.assertEqual(facts.root_bridge_ids, (uid(2)[1],))
        self.assertEqual(facts.ovs_version, "3.3.0")
        self.assertEqual(len(facts.bridge_ports), 2)
        self.assertEqual(len(facts.port_interfaces), 3)
        self.assertEqual(facts.ports[0].schema_default_mode, "access")
        self.assertEqual(facts.ports[0].tag, 100)
        self.assertEqual(facts.ports[1].vlan_mode, "native-tagged")
        self.assertEqual(facts.ports[1].trunks, (100, 200))
        self.assertEqual(facts.interfaces[1].ofport, -1)
        self.assertIsNone(facts.interfaces[2].ofport)
        self.assertEqual(facts.port_interfaces[0].child_evidence.pointer, "/tables/Interface/0")

    def test_missing_and_duplicate_uuid_reference(self):
        raw = capture()
        raw["tables"]["Port"][0]["interfaces"] = ovs_set(uid(5), uid(99))
        facts = normalize_ovs(evidence(raw))
        self.assertEqual(len(facts.port_interfaces), 2)
        self.assertTrue(any("referenced row" in note for note in facts.limitations))
        raw["tables"]["Port"][0]["interfaces"] = ovs_set(uid(5), uid(5))
        facts = normalize_ovs(evidence(raw))
        self.assertEqual(facts.port_interfaces, ())

    def test_ambiguous_owner_in_malformed_parent(self):
        raw = capture()
        raw["tables"]["Port"][1].update(name="", interfaces=uid(5))
        facts = normalize_ovs(evidence(raw))
        self.assertEqual(len(facts.ports), 1)
        self.assertEqual([rel.child_uuid for rel in facts.port_interfaces], [uid(6)[1]])

    def test_duplicate_identity(self):
        raw = capture()
        raw["tables"]["Interface"].append(deepcopy(raw["tables"]["Interface"][0]))
        facts = normalize_ovs(evidence(raw))
        self.assertEqual(len(facts.interfaces), 2)
        self.assertNotIn(uid(5)[1], [rel.child_uuid for rel in facts.port_interfaces])

    def test_invalid_row_fields(self):
        for changes in ({"tag": True}, {"tag": 4096}, {"vlan_mode": "unknown"},
                        {"interfaces": ["named-uuid", "test"]}, {"tag": ovs_set(1, 2)}):
            with self.subTest(changes=changes):
                raw = capture()
                raw["tables"]["Port"][0].update(changes)
                self.assertEqual(len(normalize_ovs(evidence(raw)).ports), 1)

    def test_root_missing(self):
        raw = capture()
        raw["tables"]["Open_vSwitch"] = []
        facts = normalize_ovs(evidence(raw))
        self.assertIsNone(facts.root_uuid)
        self.assertEqual(facts.bridge_ports, ())
        self.assertEqual(len(facts.port_interfaces), 3)

    def test_empty_observation_distinct_from_failed(self):
        raw = capture()
        raw["tables"] = {name: [] for name in OVS_COLUMNS}
        self.assertEqual(evidence(raw).status, EvidenceStatus.OBSERVED)
        self.assertEqual(normalize_ovs(evidence(raw)).bridges, ())
        raw["status"] = "timeout"
        self.assertEqual(evidence(raw).status, EvidenceStatus.FAILED)

    def test_scope_and_freshness(self):
        current = evidence(scope="a")
        stale = evidence(scope="b").model_copy(update={"observed_at": NOW - timedelta(hours=2)})
        future = evidence(scope="c").model_copy(update={"observed_at": NOW + timedelta(seconds=1)})
        unknown = evidence(scope="d").model_copy(update={"observed_at": None})
        failed = evidence({"schema_version": 1, "source": "ovsdb_open_vswitch",
                           "scope": "ovs-database", "status": "timeout"}, scope="e")
        twin = build_twin([], evaluated_at=NOW, max_age=timedelta(hours=1),
                          ovs_evidence=[failed, future, stale, current, unknown])
        self.assertEqual(twin.devices, ())
        self.assertEqual([db.freshness.status for db in twin.ovs_databases],
                         [Freshness.FRESH, Freshness.STALE, Freshness.FUTURE,
                          Freshness.UNKNOWN, Freshness.NOT_OBSERVED])
        self.assertEqual(twin.ovs_databases[0].facts, twin.ovs_databases[1].facts)
        with self.assertRaises(ValueError):
            build_twin([], evaluated_at=NOW, max_age=timedelta(hours=1),
                       ovs_evidence=[current, current])
        self.assertEqual(build_twin([], evaluated_at=NOW, max_age=timedelta(0)).ovs_databases, ())

    def test_invalid_timestamp_interval(self):
        raw = capture()
        raw["finished_at"] = (NOW - timedelta(seconds=1)).isoformat()
        self.assertIsNone(evidence(raw).observed_at)
        raw["scope"] = "linux"
        with self.assertRaises(ValueError):
            evidence(raw)


if __name__ == "__main__":
    unittest.main()
