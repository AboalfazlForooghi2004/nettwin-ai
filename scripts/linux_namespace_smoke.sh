#!/usr/bin/env bash
# Run only on an authorized disposable Linux VM or CI runner.
set -euo pipefail

ns="nettwin-ci-$$"
work="$(mktemp -d)"
python="$(command -v python)"
created=0
cleanup() {
    if [[ "$created" == 1 ]]; then
        sudo ip netns delete "$ns"
    fi
    sudo rm -rf -- "$work"
}
trap cleanup EXIT

sudo ip netns add "$ns"
created=1
sudo ip -n "$ns" link set lo up
sudo ip -n "$ns" link add dummy0 type dummy
sudo ip -n "$ns" addr add 192.0.2.1/24 dev dummy0
sudo ip -n "$ns" link set dummy0 up

sudo ip netns exec "$ns" "$python" -m nettwin.main snapshot -o "$work/before.json"
sudo ip -n "$ns" route add 198.51.100.0/24 dev dummy0
sudo ip netns exec "$ns" nft add table inet nettwin_test
sudo ip netns exec "$ns" nft 'add chain inet nettwin_test input { type filter hook input priority 0; policy accept; }'
sudo ip netns exec "$ns" nft add rule inet nettwin_test input tcp dport 443 drop
sudo ip netns exec "$ns" "$python" -m nettwin.main snapshot -o "$work/after.json"
sudo "$python" -m nettwin.main diff "$work/before.json" "$work/after.json" > "$work/diff.json"

"$python" - "$work/diff.json" <<'PY'
import json
import sys
from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_text())
assert report["complete"]
assert report["changed"]
routes = report["sections"]["routes_v4"]
assert any(r.get("dst") == "198.51.100.0/24" for r in routes["added"])
rules = report["sections"]["nftables"]
assert any(r.get("rule", {}).get("table") == "nettwin_test" for r in rules["added"])
print("Namespace smoke test passed")
PY

# Verify mark-based policy routing against the actual kernel.
sudo ip -n "$ns" link add dummy1 type dummy
sudo ip -n "$ns" link set dummy1 up
sudo ip -n "$ns" route add 198.51.100.0/24 dev dummy1 table 100
sudo ip -n "$ns" rule add priority 100 fwmark 0x42 lookup 100
sudo ip netns exec "$ns" "$python" -m nettwin.main route --dst 198.51.100.2 > "$work/route-default.json"
sudo ip netns exec "$ns" "$python" -m nettwin.main route --dst 198.51.100.2 --mark 0x42 > "$work/route-marked.json"
"$python" - "$work" <<'PY'
import json
import sys
from pathlib import Path

directory = Path(sys.argv[1])
default = json.loads((directory / "route-default.json").read_text())
marked = json.loads((directory / "route-marked.json").read_text())
assert default["routes"][0]["dev"] == "dummy0"
assert marked["routes"][0]["dev"] == "dummy1"
print("Kernel fwmark routing test passed")
PY

# Compare the offline RPDB model against live kernel decisions.
sudo ip netns exec "$ns" "$python" -m nettwin.main snapshot -o "$work/pbr.json"
sudo "$python" -m nettwin.main route-offline "$work/pbr.json" --dst 198.51.100.2 --src 192.0.2.1 > "$work/offline-default.json"
sudo "$python" -m nettwin.main route-offline "$work/pbr.json" --dst 198.51.100.2 --src 192.0.2.1 --mark 0x42 > "$work/offline-marked.json"
sudo ip netns exec "$ns" "$python" -m nettwin.main route --dst 198.51.100.2 --src 192.0.2.1 > "$work/live-source-default.json"
sudo ip netns exec "$ns" "$python" -m nettwin.main route --dst 198.51.100.2 --src 192.0.2.1 --mark 0x42 > "$work/live-source-marked.json"
"$python" - "$work" <<'PY'
import json
import sys
from pathlib import Path

directory = Path(sys.argv[1])
for kind in ("default", "marked"):
    offline = json.loads((directory / f"offline-{kind}.json").read_text())
    live = json.loads((directory / f"live-source-{kind}.json").read_text())
    assert offline["status"] == "modeled_route", offline
    assert offline["route"]["dev"] == live["routes"][0]["dev"], (offline, live)
print("Offline RPDB matches live kernel for both tested marks")
PY

# Evaluate the actual nftables JSON previously collected in the namespace.
sudo "$python" -m nettwin.main filter-offline "$work/after.json" --src 192.0.2.2 --dst 192.0.2.1 --dport 443 > "$work/filter-drop.json"
sudo "$python" -m nettwin.main filter-offline "$work/after.json" --src 192.0.2.2 --dst 192.0.2.1 --dport 80 > "$work/filter-accept.json"
"$python" - "$work" <<'PY'
import json
import sys
from pathlib import Path

directory = Path(sys.argv[1])
drop = json.loads((directory / "filter-drop.json").read_text())
accept = json.loads((directory / "filter-accept.json").read_text())
assert drop["status"] == "modeled_drop", drop
assert accept["status"] == "modeled_accept", accept
print("Offline filter model accepted actual kernel-generated nftables JSON")
PY

# Exercise regular chains and later base-chain drop using real nft JSON.
sudo ip netns exec "$ns" nft add chain inet nettwin_test child
sudo ip netns exec "$ns" nft add rule inet nettwin_test child tcp dport 8080 drop
sudo ip netns exec "$ns" nft add rule inet nettwin_test input jump child
sudo ip netns exec "$ns" nft 'add chain inet nettwin_test later { type filter hook input priority 10; policy accept; }'
sudo ip netns exec "$ns" nft add rule inet nettwin_test later tcp dport 9090 drop
sudo ip netns exec "$ns" "$python" -m nettwin.main snapshot -o "$work/chains.json"
for port in 8080 9090 80; do
    sudo "$python" -m nettwin.main filter-offline "$work/chains.json" --src 192.0.2.2 --dst 192.0.2.1 --dport "$port" > "$work/filter-$port.json"
done
"$python" - "$work" <<'PY'
import json
import sys
from pathlib import Path

directory = Path(sys.argv[1])
for port, verdict in [(8080, "drop"), (9090, "drop"), (80, "accept")]:
    report = json.loads((directory / f"filter-{port}.json").read_text())
    assert report["status"] == f"modeled_{verdict}", report
print("Chain traversal validated with kernel-generated JSON")
PY

# Exercise static sets and exact interface names using actual nft JSON.
sudo ip netns exec "$ns" nft 'add set inet nettwin_test ports { type inet_service; elements = { 9443, 9444 }; }'
sudo ip netns exec "$ns" nft add rule inet nettwin_test input tcp dport @ports drop
sudo ip netns exec "$ns" nft 'add rule inet nettwin_test input iifname "dummy0" tcp dport 7070-7072 drop'
sudo ip netns exec "$ns" "$python" -m nettwin.main snapshot -o "$work/operands.json"
for port in 9443 7071 7073; do
    sudo "$python" -m nettwin.main filter-offline "$work/operands.json" --src 192.0.2.2 --dst 192.0.2.1 --iifname dummy0 --dport "$port" > "$work/operand-$port.json"
done
"$python" - "$work" <<'PY'
import json
import sys
from pathlib import Path

directory = Path(sys.argv[1])
for port, verdict in [(9443, "drop"), (7071, "drop"), (7073, "accept")]:
    report = json.loads((directory / f"operand-{port}.json").read_text())
    assert report["status"] == f"modeled_{verdict}", report
print("Static set and interface/range JSON tests passed")
PY

# Combined diagnosis on collected kernel evidence; not a packet-delivery test.
sudo "$python" -m nettwin.main diagnose "$work/operands.json" --src 192.0.2.1 --dst 198.51.100.2 --hook input --iifname dummy0 --dport 9443 > "$work/diagnosis.json"
"$python" - "$work/diagnosis.json" <<'PY'
import json
import sys
from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_text())
assert report["status"] == "candidate_blockers", report
assert report["routing"]["status"] == "modeled_route"
assert report["filtering"]["status"] == "modeled_drop"
assert any(f["code"] == "FILTER_BLOCKER" for f in report["findings"])
print("Combined diagnostic candidate validated with collected evidence")
PY

# Validate conntrack expressions and NAT inventory using real kernel JSON.
sudo ip netns exec "$ns" nft add rule inet nettwin_test later ct state established drop
sudo ip netns exec "$ns" nft add table ip nettwin_nat
sudo ip netns exec "$ns" nft 'add chain ip nettwin_nat pre { type nat hook prerouting priority -100; policy accept; }'
sudo ip netns exec "$ns" nft add rule ip nettwin_nat pre tcp dport 9999 dnat to 192.0.2.10:9998
sudo ip netns exec "$ns" "$python" -m nettwin.main snapshot -o "$work/state-nat.json"
sudo "$python" -m nettwin.main filter-offline "$work/state-nat.json" --src 192.0.2.2 --dst 192.0.2.1 --iifname dummy0 --dport 80 --ct-state established > "$work/ct.json"
sudo "$python" -m nettwin.main nat-inventory "$work/state-nat.json" > "$work/nat.json"
"$python" - "$work" <<'PY'
import json
import sys
from pathlib import Path
directory = Path(sys.argv[1])
ct = json.loads((directory / "ct.json").read_text())
nat = json.loads((directory / "nat.json").read_text())
assert ct["status"] == "modeled_drop", ct
assert any(s["kind"] == "dnat" for s in nat["statements"]), nat
PY

# Validate bridge/VLAN inventory using the same disposable namespace.
# These setup commands are test fixtures, not operations performed by NetTwin.
sudo ip -n "$ns" link add br-nettwin type bridge vlan_filtering 1
sudo ip -n "$ns" link add dummy2 type dummy
sudo ip -n "$ns" link set dummy2 master br-nettwin
sudo ip -n "$ns" link set br-nettwin up
sudo ip -n "$ns" link set dummy2 up
sudo ip netns exec "$ns" bridge vlan add dev dummy2 vid 120 pvid untagged
sudo ip netns exec "$ns" bridge vlan add dev dummy2 vid 130
sudo ip -n "$ns" link add link dummy1 name dummy1.120 type vlan id 120
sudo ip -n "$ns" link set dummy1.120 up
sudo ip netns exec "$ns" "$python" -m nettwin.main snapshot -o "$work/bridge-vlans.json"
sudo "$python" - "$work/bridge-vlans.json" <<'PY'
import json
import sys
from pathlib import Path

from nettwin.collect.evidence import EvidenceStatus, from_linux
from nettwin.collect.linux_l2 import linux_l2_context

snapshot = json.loads(Path(sys.argv[1]).read_text())
envelope = from_linux(snapshot, device_id="ci-host", scope_id="disposable-ci-namespace")
assert envelope.sections["bridge_vlans"].status == EvidenceStatus.OBSERVED
context = linux_l2_context(envelope)
assert any(b.interface == "br-nettwin" and b.vlan_filtering is True for b in context.bridges), context
assert any(p.interface == "dummy2" and p.bridge == "br-nettwin" for p in context.ports), context
assert any(v.interface == "dummy1.120" and v.vlan_id == 120 for v in context.vlan_interfaces), context
assert any(v.interface == "dummy2" and v.bridge == "br-nettwin" and v.vlan_start == 120
           and v.pvid and v.egress_untagged for v in context.bridge_vlans), context
assert any(v.interface == "dummy2" and v.bridge == "br-nettwin" and v.vlan_start == 130
           and not v.pvid and not v.egress_untagged for v in context.bridge_vlans), context
print("Bridge and VLAN inventory validated with actual kernel-generated JSON")
PY
