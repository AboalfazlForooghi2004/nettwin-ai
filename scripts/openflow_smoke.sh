#!/usr/bin/env bash
# Private userspace dummy datapath, no host bridge or system socket.
set -euo pipefail
work=$(mktemp -d /tmp/nt-of.XXXXXX)
export OVS_RUNDIR="$work"
cleanup() {
    ovs-appctl -t "$work/vswitch.ctl" exit 2>/dev/null || true
    ovs-appctl -t "$work/db.ctl" exit 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT
ovsdb-tool create "$work/db" /usr/share/openvswitch/vswitch.ovsschema
ovsdb-server "$work/db" --remote="punix:$work/db.sock" \
    --unixctl="$work/db.ctl" --pidfile="$work/db.pid" --detach
db="unix:$work/db.sock"
ovs-vsctl --db="$db" --no-wait init
ovs-vswitchd "$db" --enable-dummy --unixctl="$work/vswitch.ctl" \
    --pidfile="$work/vswitch.pid" --detach
ovs-vsctl --db="$db" --timeout=10 add-br nt-smoke \
    -- set Bridge nt-smoke datapath_type=dummy protocols=OpenFlow13 fail_mode=secure
target="unix:$work/nt-smoke.mgmt"
ovs-ofctl -O OpenFlow13 --timeout=10 add-flow "$target" 'cookie=0x42,table=0,priority=100,ip actions=drop'
python - "$work/nt-smoke.mgmt" <<'PY'
import sys
from nettwin.openflow_snapshot import collect_openflow
from nettwin.collect.openflow_inventory import parse_flow_inventory

raw = collect_openflow(sys.argv[1])
assert raw["status"] == "ok", raw["status"]
inventory = parse_flow_inventory(raw["native_text"])
assert inventory.complete, inventory.rejected_lines
assert any(f.cookie == 0x42 and f.table == 0 and f.priority == 100
           and f.match == ("ip",) and f.actions == "drop" for f in inventory.records)
print("PASS: real isolated OpenFlow inventory; no packet forwarding claim")
PY
