#!/bin/bash
# Charon clusters of distributed validators beside a network of devnet/distributed.yaml.
# ethereum-package can't start Charon, so this starts it with Charon's own image, in
# containers on the enclave's network. Each cluster has four operators, of which three are
# needed: each has a Charon node and a validator client. See docs/NETWORKS.md.
#
#   devnet/charon.sh up ENCLAVE FOLDER       after `kurtosis run`, before the genesis
#   devnet/charon.sh stop ENCLAVE CLUSTER OPERATOR...
#   devnet/charon.sh start ENCLAVE CLUSTER OPERATOR...
#   devnet/charon.sh down ENCLAVE
#
# Operators are counted from 0. The images can be chosen with CHARON, OURS, LIGHTHOUSE,
# TEKU, LODESTAR and ETHLAMBDA. Private networks and their keys only.
set -euo pipefail

CHARON=${CHARON:-obolnetwork/charon:v2.0.0-rc7}
OURS=${OURS:-eth-cl-rattle:dvt}
LIGHTHOUSE=${LIGHTHOUSE:-sigp/lighthouse:v8.4.0-rc.2}
TEKU=${TEKU:-consensys/teku:26.12.0}
LODESTAR=${LODESTAR:-chainsafe/lodestar:v2.0.0}
ETHLAMBDA=${ETHLAMBDA:-ghcr.io/lambdaclass/ethlambda:unstable}
# Who gets the fees: the package's address, which the clusters' locks have too.
FEES=0x8943545177806ED17B9F23F0a21ee5948eCaa776

# Each cluster: the participant that gives its keys, the nodes of its four Charon nodes,
# and the validator clients of its four operators.
CLUSTERS=(c1 c2 c3)
declare -A DONOR=([c1]=5 [c2]=6 [c3]=7)
declare -A NODES=([c1]="4 5 4 5" [c2]="1 2 3 6" [c3]="4 7 2 3")
declare -A CLIENTS=([c1]="ours ours ours ours" [c2]="ours lighthouse teku lodestar"
    [c3]="ours ethlambda lighthouse teku")

what=$1
E=$2

# The service of a participant whose name begins so, such as cl-4-.
service() {
    kurtosis enclave inspect "$E" 2>/dev/null | awk -v p="$1" '$2 ~ "^"p && !found++ {print $2}'
}

# The address of a node's Beacon API on the enclave's network.
api() {
    local name ip port
    name=$(service "cl-$1-")
    ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' \
        "$(docker ps -q --filter "name=^$name--" --filter "network=kt-$E")")
    port=$(kurtosis service inspect "$E" "$name" | awk '$1 == "http:" && !found++ {sub("/.*", "", $2); print $2}')
    echo "http://$ip:$port"
}

# The containers of an operator.
names() { echo "dvt-$E-$1-n$2 dvt-$E-$1-v$2"; }

case "$what" in
up)
    F=$3
    mkdir -p "$F"
    F=$(cd "$F" && pwd)
    rm -rf "$F/genesis" && kurtosis files download "$E" el_cl_genesis_data "$F/genesis" >/dev/null
    config="$F/genesis/config.yaml"
    fork=$(awk '$1 == "GENESIS_FORK_VERSION:" {print $2}' "$config")
    chain=$(awk '$1 == "DEPOSIT_CHAIN_ID:" {print $2}' "$config")
    genesis=$(curl -s "$(api 1)/eth/v1/beacon/genesis" | jq -r .data.genesis_time)
    testnet="--testnet-chain-id=$chain --testnet-fork-version=$fork --testnet-genesis-timestamp=$genesis --testnet-name=kurtosis"
    me="$(id -u):$(id -g)"
    # The donors' validator clients sign nothing more: they are stopped, and their keys split.
    for c in "${CLUSTERS[@]}"; do
        kurtosis service stop "$E" "$(service "vc-${DONOR[$c]}-")" >/dev/null || true
    done
    # A donor may have signed in this epoch, so after the genesis the clusters begin in the
    # next one, and sign no second vote for a target the donor voted for.
    now=$(date +%s)
    if [ "$now" -ge "$genesis" ]; then
        epoch=$(((now - genesis) / 384))
        wait=$((genesis + (epoch + 1) * 384 + 12 - now))
        echo "waiting $wait s for epoch $((epoch + 1))"
        sleep "$wait"
    fi
    mkdir -p "$F/relay"
    docker rm -f "dvt-$E-relay" >/dev/null 2>&1 || true
    docker run -d --restart unless-stopped --name "dvt-$E-relay" --network "kt-$E" --user "$me" -v "$F/relay:/opt/charon" \
        "$CHARON" relay --data-dir=/opt/charon --http-address=0.0.0.0:3640 \
        --p2p-tcp-address=0.0.0.0:3610 --monitoring-address=0.0.0.0:3620 \
        --p2p-external-hostname="dvt-$E-relay" --p2p-advertise-private-addresses=true >/dev/null
    for c in "${CLUSTERS[@]}"; do
        donor=${DONOR[$c]}
        artifact=$(kurtosis enclave inspect "$E" | awk -v d="$donor" '$2 ~ "^"d"-" && !found++ {print $2}')
        rm -rf "$F/$c" && mkdir -p "$F/$c/split"
        kurtosis files download "$E" "$artifact" "$F/$c/donor" >/dev/null
        i=0
        for key in "$F/$c/donor/keys"/0x*; do
            pubkey=${key##*/}
            cp "$key/voting-keystore.json" "$F/$c/split/keystore-$i.json"
            cp "$F/$c/donor/secrets/$pubkey" "$F/$c/split/keystore-$i.txt"
            i=$((i + 1))
        done
        docker run --rm --user "$me" -v "$F/$c:/work" "$CHARON" create cluster --name="$c" \
            --nodes=4 --fee-recipient-addresses=$FEES --withdrawal-addresses=$FEES \
            --split-existing-keys --split-keys-dir=/work/split $testnet --cluster-dir=/work/cluster \
            >/dev/null
        read -r -a nodes <<<"${NODES[$c]}"
        read -r -a clients <<<"${CLIENTS[$c]}"
        for n in 0 1 2 3; do
            dir="$F/$c/cluster/node$n"
            # The shares as the clients want them.
            keys="$F/$c/keys$n"
            mkdir -p "$keys/keys" "$keys/secrets" "$keys/teku-keys" "$keys/teku-secrets" "$keys/data"
            for share in "$dir/validator_keys"/keystore-*.json; do
                pubkey=0x$(jq -r .pubkey "$share")
                mkdir -p "$keys/keys/$pubkey"
                cp "$share" "$keys/keys/$pubkey/voting-keystore.json"
                cp "${share%.json}.txt" "$keys/secrets/$pubkey"
                cp "$share" "$keys/teku-keys/$pubkey.json"
                cp "${share%.json}.txt" "$keys/teku-secrets/$pubkey.txt"
            done
            read -r charon client <<<"$(names "$c" "$n")"
            docker run -d --restart unless-stopped --name "$charon" --network "kt-$E" --user "$me" \
                -v "$dir:/opt/charon/.charon" "$CHARON" run \
                --beacon-node-endpoints="$(api "${nodes[$n]}")" \
                --validator-api-address=0.0.0.0:3600 --p2p-tcp-address=0.0.0.0:3610 \
                --monitoring-address=0.0.0.0:3620 --p2p-relays="http://dvt-$E-relay:3640/enr" \
                --p2p-external-hostname="$charon" \
                --private-key-file=/opt/charon/.charon/charon-enr-private-key \
                --lock-file=/opt/charon/.charon/cluster-lock.json $testnet >/dev/null
            middleware="http://$charon:3600"
            mounts=(-v "$keys:/keys" -v "$F/genesis:/network-configs:ro")
            case ${clients[$n]} in
            ours)
                docker run -d --restart unless-stopped --name "$client" --network "kt-$E" "${mounts[@]}" "$OURS" \
                    validator run --beacon-nodes="$middleware" --data-dir=/keys/data \
                    --validators-dir=/keys/keys --secrets-dir=/keys/secrets \
                    --suggested-fee-recipient=$FEES --init-slashing-protection --distributed ;;
            lighthouse)
                docker run -d --restart unless-stopped --name "$client" --network "kt-$E" "${mounts[@]}" "$LIGHTHOUSE" \
                    lighthouse vc --testnet-dir=/network-configs --validators-dir=/keys/keys \
                    --secrets-dir=/keys/secrets --init-slashing-protection \
                    --beacon-nodes="$middleware" --suggested-fee-recipient=$FEES --distributed ;;
            teku)
                docker run -d --restart unless-stopped --name "$client" --network "kt-$E" --user "$me" "${mounts[@]}" "$TEKU" \
                    validator-client --network=/network-configs/config.yaml \
                    --beacon-node-api-endpoint="$middleware" \
                    --validator-keys=/keys/teku-keys:/keys/teku-secrets \
                    --validators-proposer-default-fee-recipient=$FEES --data-path=/keys/data \
                    --validators-keystore-locking-enabled=false \
                    --Xobol-dvt-integration-enabled ;;
            lodestar)
                docker run -d --restart unless-stopped --name "$client" --network "kt-$E" "${mounts[@]}" "$LODESTAR" \
                    validator --paramsFile=/network-configs/config.yaml --beaconNodes="$middleware" \
                    --keystoresDir=/keys/keys --secretsDir=/keys/secrets --dataDir=/keys/data \
                    --suggestedFeeRecipient=$FEES --disableKeystoresThreadPool --distributed ;;
            ethlambda)
                docker run -d --restart unless-stopped --name "$client" --network "kt-$E" "${mounts[@]}" "$ETHLAMBDA" \
                    validator --beacon-nodes="$middleware" --validators-dir=/keys/keys \
                    --secrets-dir=/keys/secrets --suggested-fee-recipient=$FEES \
                    --init-slashing-protection --distributed ;;
            esac >/dev/null
        done
        echo "$c: validators of participant $donor, Charon on nodes ${NODES[$c]}, clients ${CLIENTS[$c]}"
    done ;;
stop | start)
    c=$3
    shift 3
    for n in "$@"; do
        # shellcheck disable=SC2046
        docker "$what" $(names "$c" "$n") >/dev/null
        echo "$c: operator $n: $what"
    done ;;
down)
    docker ps -aq --filter "name=^dvt-$E-" | xargs -r docker rm -f >/dev/null ;;
*)
    sed -n '2,13p' "$0"
    exit 1 ;;
esac
