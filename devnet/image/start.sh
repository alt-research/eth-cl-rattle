#!/bin/sh
# Starts `beacon node` or `validator run` with the options that ethereum-package has for
# `ethlambda beacon` and `ethlambda validator`.
what=$1
shift
if [ "$what" = beacon ]; then
    exec /usr/local/bin/beacon node --trusted-setup=/trusted_setup_4096.json "$@"
fi
# These have no counterpart, or another name. The package waits until something listens on the
# metrics' port. With the key manager, it puts the token into the folder of the keystores,
# which may be open to all and read only, so the program reads a copy that only it may read.
address=
manager=
keys=
for option; do
    shift
    case $option in
    --metrics-port=*) nc -lk -p "${option#*=}" -e echo >/dev/null 2>&1 & ;;
    --http-address=*) address=${option#*=} ;;
    --enable-keymanager) manager=yes ;;
    --keymanager-port=*) set -- "$@" "--http-port=${option#*=}" ;;
    --validators-dir=*) keys=${option#*=}; set -- "$@" "$option" ;;
    *) set -- "$@" "$option" ;;
    esac
done
if [ -n "$manager" ]; then
    install -m 600 "$keys/api-token.txt" /keymanager-token.txt || exit 1
    set -- "$@" --http "--http-address=${address:-127.0.0.1}" --http-token-path=/keymanager-token.txt
fi
# The builders that the validators name, if the package mounts them (devnet/bids.yaml).
if [ -f /builders/builder_definitions.yml ]; then
    mkdir -p /validator-data && cp /builders/builder_definitions.yml /validator-data/ || exit 1
fi
exec /usr/local/bin/validator run --data-dir=/validator-data "$@"
