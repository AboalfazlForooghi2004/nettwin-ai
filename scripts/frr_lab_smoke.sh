#!/usr/bin/env bash
# Disposable FRR routers on a private Docker bridge.
set -euo pipefail
suffix="${GITHUB_RUN_ID:-$$}-${GITHUB_RUN_ATTEMPT:-1}"
net="nt-frr-$suffix"
a="nt-frr-a-$suffix"
b="nt-frr-b-$suffix"
work=$(mktemp -d)
cleanup() {
    docker rm -f "$a" "$b" >/dev/null 2>&1 || true
    docker network rm "$net" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
image="quay.io/frrouting/frr:10.2.1"
docker pull "$image"
docker network create --internal --subnet 192.0.2.0/24 "$net"
for side in a b; do
    mkdir "$work/$side"
    if [[ "$side" == a ]]; then ip=192.0.2.11; peer=192.0.2.12; asn=65001; remote=65002; else ip=192.0.2.12; peer=192.0.2.11; asn=65002; remote=65001; fi
    cat > "$work/$side/frr.conf" <<EOF
frr defaults traditional
hostname router-$side
router bgp $asn
 bgp router-id $ip
 no bgp ebgp-requires-policy
 neighbor $peer remote-as $remote
 address-family ipv4 unicast
  network 192.0.2.0/24
 exit-address-family
!
EOF
    printf 'zebra=yes\nbgpd=yes\nvtysh_enable=yes\n' > "$work/$side/daemons"
    name="$a"; [[ "$side" == b ]] && name="$b"
    docker run -d --name "$name" --network "$net" --ip "$ip" \
      --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_ADMIN \
      -v "$work/$side/frr.conf:/etc/frr/frr.conf:ro" \
      -v "$work/$side/daemons:/etc/frr/daemons:ro" "$image"
done
for attempt in $(seq 1 60); do
    if docker exec "$a" vtysh -c 'show bgp ipv4 unicast summary json' > "$work/a.json" 2>/dev/null &&
       docker exec "$b" vtysh -c 'show bgp ipv4 unicast summary json' > "$work/b.json" 2>/dev/null &&
       python3 - "$work/a.json" "$work/b.json" <<'PY'
import json
import sys
for path, peer in zip(sys.argv[1:], ("192.0.2.12", "192.0.2.11")):
    data = json.load(open(path))
    assert data["ipv4Unicast"]["peers"][peer]["state"] == "Established"
PY
    then
        echo "PASS: two real FRR BGP speakers established"
        exit 0
    fi
    sleep 2
done
docker logs "$a" || true
docker logs "$b" || true
exit 1
