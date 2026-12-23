#!/bin/bash
# IPv6 for a network of devnet/ipv6.yaml. Kurtosis's networks have only IPv4, so this makes
# a network of IPv6 alone, without a way out, and puts each consensus node of the enclave on
# it as soon as the package makes it, at the address that devnet/ipv6.yaml gives it. Then it
# starts another of our nodes on that network only, which has no IPv4 at all, and shows
# whom each node is connected with, and over which family. See docs/NETWORKS.md.
#
#   devnet/ipv6.sh attach ENCLAVE          before `kurtosis run`, until it is stopped
#   devnet/ipv6.sh alone ENCLAVE IMAGE [OPTION...]   once the chain has started
#   devnet/ipv6.sh peers ENCLAVE
#   devnet/ipv6.sh down ENCLAVE            after `kurtosis enclave rm`
set -euo pipefail

NETWORK=net-v6
SUBNET=fd42:6::/64
# The address of each participant's consensus node, by its number, as in devnet/ipv6.yaml.
declare -A ADDRESS=([1]=fd42:6::11 [2]=fd42:6::12 [3]=fd42:6::31 [4]=fd42:6::32)
ALONE=fd42:6::33

what=$1
E=$2
alone=ipv6-alone-$E

# The consensus services of the enclave, such as cl-1-lighthouse-geth.
services() {
    docker ps --filter network="kt-$E" --format '{{.Names}}' | grep '^cl-' | sed 's/--.*//' | sort
}

# What a node's Beacon API answers at a path.
ask() {
    if [ "$1" = alone ]; then
        docker exec "$alone" wget -qO- "http://127.0.0.1:5052$2"
    else
        curl -sf "$(kurtosis port print "$E" "$1" http)$2"
    fi
}

case $what in
attach)
    docker network inspect $NETWORK >/dev/null 2>&1 ||
        docker network create --ipv4=false --ipv6 --internal --subnet $SUBNET $NETWORK >/dev/null
    declare -A attached=()
    while true; do
        for name in $(docker ps --filter network="kt-$E" --format '{{.Names}}'); do
            [[ $name =~ ^cl-([0-9]+)- ]] || continue
            n=${BASH_REMATCH[1]}
            [[ -v ADDRESS[$n] && ! -v attached[$name] ]] || continue
            if docker network connect --ip6 "${ADDRESS[$n]}" $NETWORK "$name"; then
                attached[$name]=1
                echo "$(date +%T) $name ${ADDRESS[$n]}"
            fi
        done
        sleep 0.2
    done
    ;;
alone)
    image=$3
    shift 3
    docker rm -f "$alone" >/dev/null 2>&1 || true
    dir=$(mktemp -d)
    kurtosis files download "$E" el_cl_genesis_data "$dir/genesis" >/dev/null
    records=()
    for service in $(services); do
        records+=("$(ask "$service" /eth/v1/node/identity | python3 -c \
            'import json, sys; print(json.load(sys.stdin)["data"]["enr"])')")
    done
    docker create --name "$alone" --network $NETWORK --ip6 $ALONE "$image" \
        /usr/local/bin/beacon node --network /genesis --trusted-setup /trusted_setup_4096.json \
        --data-dir /data --listen-address $ALONE --discovery.advertise-ip $ALONE --disable-upnp \
        --bootnodes "$(IFS=,; echo "${records[*]}")" --api-port 5052 "$@" >/dev/null
    docker cp "$dir/genesis" "$alone:/genesis"
    rm -r "$dir"
    docker start "$alone" >/dev/null
    echo "$alone is at $ALONE"
    ;;
peers)
    for node in $(services) alone; do
        head=$(ask "$node" /eth/v1/node/syncing | python3 -c \
            'import json, sys; print(json.load(sys.stdin)["data"]["head_slot"])')
        ask "$node" '/eth/v1/node/peers?state=connected' | python3 -c '
import json, sys
peers = json.load(sys.stdin)["data"]
families = {}
for peer in peers:
    parts = (peer.get("last_seen_p2p_address") or "").split("/")
    family, ip = (parts[1], parts[2]) if len(parts) > 2 else ("?", "?")
    over = parts[3] if len(parts) > 3 else "?"
    families.setdefault(family, set()).add(ip + " " + peer["direction"] + " " + over)
counts = [family + ": " + ", ".join(sorted(ips)) for family, ips in sorted(families.items())]
print(sys.argv[1], "at slot", sys.argv[2] + ",", len(peers), "peers:", "; ".join(counts))
' "$node" "$head"
    done
    ;;
down)
    docker rm -f "$alone" >/dev/null 2>&1 || true
    docker network rm $NETWORK >/dev/null 2>&1 || true
    ;;
*)
    sed -n '8,11p' "$0"
    exit 1
    ;;
esac
