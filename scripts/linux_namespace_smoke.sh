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
