#!/bin/sh
# Three made-up builders for devnet/bids.yaml, in a container of alpine on the network of an
# enclave. See docs/NETWORKS.md.
#
#     docker run -d --name bids-hostile --network kt-ENCLAVE --ip ADDRESS \
#         -v "$PWD/devnet/hostile_builder.sh:/hostile_builder.sh:ro" alpine:3.24 sh /hostile_builder.sh
#
# ADDRESS is a high one of the enclave's network, since Kurtosis gives the low ones to its
# services. On port 9000 one lies: for every request it bids for the slot and the parents that it
# is asked about, a thousand ether, with made-up fields and a signature that is wrong. On port
# 9001 one answers each request too late, and on port 9002 one never answers. Only the first
# takes preferences in time, and none takes a block.

mkdir -p /builders || exit 1

cat > /builders/answer.sh <<'EOF'
#!/bin/sh
# Answers one request on standard input and output: lie, late or silent.
mode=$1
read -r method path _
version=gloas
while read -r line; do
    line=$(printf %s "$line" | tr -d '\r')
    [ -z "$line" ] && break
    case $(printf %s "$line" | tr 'A-Z' 'a-z') in
    eth-consensus-version:*) version=$(printf %s "${line#*:}" | tr -d ' ') ;;
    esac
done
echo "$mode $method $path" >&2
answer() {
    printf 'HTTP/1.1 %s\r\nContent-Type: application/json\r\nEth-Consensus-Version: %s\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s' \
        "$1" "$version" "${#2}" "$2"
}
case $mode in
silent) sleep 60; exit 0 ;;
late) sleep 3 ;;
esac
case $path in
/eth/v1/builder/builder_preferences/*) answer '200 OK' '' ;;
/eth/v1/builder/execution_payload_bid/*)
    [ "$mode" = late ] && { answer '204 No Content' ''; exit 0; }
    IFS=/ read -r _ _ _ _ _ slot hash root _ <<PATH
$path
PATH
    ones=0x1111111111111111111111111111111111111111111111111111111111111111
    twos=0x2222222222222222222222222222222222222222222222222222222222222222
    bid="{\"parent_block_hash\":\"$hash\",\"parent_block_root\":\"$root\",\"block_hash\":\"$ones\",\"prev_randao\":\"$twos\",\"fee_recipient\":\"0x3333333333333333333333333333333333333333\",\"gas_limit\":\"60000000\",\"builder_index\":\"0\",\"slot\":\"$slot\",\"value\":\"1000000000000\",\"execution_payment\":\"0\",\"blob_kzg_commitments\":[],\"execution_requests_root\":\"$ones\"}"
    signature=0x$(printf '55%.0s' $(seq 96))
    answer '200 OK' "{\"version\":\"$version\",\"data\":{\"message\":$bid,\"signature\":\"$signature\"}}"
    ;;
*) answer '400 Bad Request' '{"code":400,"message":"no block, thanks"}' ;;
esac
EOF

nc -lk -p 9000 -e sh /builders/answer.sh lie &
nc -lk -p 9001 -e sh /builders/answer.sh late &
nc -lk -p 9002 -e sh /builders/answer.sh silent &
wait
