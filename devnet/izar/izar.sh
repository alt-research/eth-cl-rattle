#!/bin/sh
# As ../image/start.sh, but the network goes on to Izar at IZAR_FORK_EPOCH (10), and before a
# validator client starts, it makes a post-quantum key for each of its validators, but for the
# last WITHOUT_KEY ones (0). The keys are small, with 2^12 signatures. For each, it prints
#     register DATA
# which is what tools/register_keys.py sends to the contract. Only for private networks with
# test keys.
what=$1
shift
if [ "$what" = beacon ]; then
    mkdir -p /izar && cp -r /network-configs/. /izar/ || exit 1
    printf '\nIZAR_FORK_VERSION: 0xa0000038\nIZAR_FORK_EPOCH: %s\n' "${IZAR_FORK_EPOCH:-10}" \
        >> /izar/config.yaml
    for option; do
        shift
        case $option in
        --network=*) set -- "$@" --network=/izar ;;
        *) set -- "$@" "$option" ;;
        esac
    done
    exec /usr/local/bin/start beacon "$@"
fi
keys=/izar-keys secrets=/izar-secrets data=/validator-data
for option; do
    shift
    case $option in
    # The package waits only two minutes for this port.
    --metrics-port=*) nc -lk -p "${option#*=}" -e echo >/dev/null 2>&1 & ;;
    --beacon-nodes=*) node=${option#*=}; node=${node%%,*} ;;
    --validators-dir=*) cp -r "${option#*=}" $keys || exit 1; option=--validators-dir=$keys ;;
    --secrets-dir=*) cp -r "${option#*=}" $secrets || exit 1; option=--secrets-dir=$secrets ;;
    esac
    set -- "$@" "$option"
done
if [ ! -d $data ]; then
    # The folder of what was signed says of which network it is, so it takes that from the node.
    until root=$(wget -qO- "$node/eth/v1/beacon/genesis" |
        grep -o '"genesis_validators_root":"0x[0-9a-f]*"') 2>/dev/null; do
        sleep 1
    done
    printf '{"metadata":{"interchange_format_version":"5",%s},"data":[]}' "$root" > /empty.json
    /usr/local/bin/validator import --data-dir $data /empty.json || exit 1
fi
left=$(($(ls $keys | grep -c '^0x') - ${WITHOUT_KEY:-0}))
for name in $(ls $keys | grep '^0x'); do
    [ $left -gt 0 ] || break
    left=$((left - 1))
    [ -f "$keys/pq-$name.json" ] && continue
    /usr/local/bin/validator make-key --data-dir $data --validators-dir $keys --secrets-dir $secrets \
        --height 12 "pq-$name" > /made.txt 2>&1 || { cat /made.txt; exit 1; }
    /usr/local/bin/validator make-registration --data-dir $data --validators-dir $keys \
        --secrets-dir $secrets --chain-id "${CHAIN_ID:-3151908}" "pq-$name" "$name" \
        > /made.txt 2>&1 || { cat /made.txt; exit 1; }
    echo "register $(tail -n 1 /made.txt)"
done
exec /usr/local/bin/start validator "$@"
