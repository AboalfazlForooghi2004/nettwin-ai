#!/usr/bin/env bash
# Private database only: no system OVS socket or datapath modifications.
set -euo pipefail
work=$(mktemp -d /tmp/nt-ovs.XXXXXX)
cleanup() {
    if [[ -f "$work/server.pid" ]]; then
        ovs-appctl -t "$work/control" exit || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT
ovsdb-tool create "$work/db" /usr/share/openvswitch/vswitch.ovsschema
ovsdb-server "$work/db" --remote="punix:$work/db.sock" \
    --unixctl="$work/control" --pidfile="$work/server.pid" --detach
db="unix:$work/db.sock"
ovs-vsctl --db="$db" --no-wait init
ovs-vsctl --db="$db" --no-wait add-br br-a -- add-br br-b
ovs-vsctl --db="$db" --no-wait add-port br-a patch-a \
    -- set Interface patch-a type=patch options:peer=patch-b \
    -- add-port br-b patch-b -- set Interface patch-b type=patch options:peer=patch-a
ovs-vsctl --db="$db" --no-wait add-port br-a vx-a \
    -- set Interface vx-a type=vxlan options:remote_ip=192.0.2.2 options:key=42
ovs-vsctl --db="$db" --no-wait add-port br-b gn-b \
    -- set Interface gn-b type=geneve options:remote_ip=flow options:key=flow
python - "$work/db.sock" <<'PY'
import sys
from nettwin.ovs_snapshot import collect_ovs_snapshot
from nettwin.collect.ovs_evidence import from_ovs_snapshot, normalize_ovs

raw = collect_ovs_snapshot(sys.argv[1], include_options=True)
assert raw["status"] == "ok", raw["status"]
facts = normalize_ovs(from_ovs_snapshot(raw, device_id="smoke", database_scope_id="private"))
assert len(facts.bridges) == 2
assert len(facts.patch_connections) == 1
by_name = {item.name: item for item in facts.interfaces}
assert by_name["vx-a"].tunnel.ingress_key.value == 42
assert by_name["gn-b"].tunnel.remote.mode == "flow"
print("PASS: real isolated OVSDB configuration inventory (no datapath)")
PY
