#!/bin/sh
# Starts `beacon node` or `validator run` with the options that ethereum-package has for
# `ethlambda beacon` and `ethlambda validator`.
what=$1
shift
if [ "$what" = beacon ]; then
    exec /usr/local/bin/beacon node --trusted-setup=/trusted_setup_4096.json "$@"
fi
# These have no counterpart. The package waits until something listens on the metrics' port.
for option; do
    shift
    case $option in
    --metrics-port=*) nc -lk -p "${option#*=}" -e echo >/dev/null 2>&1 & ;;
    --http-address=* | --gas-limit=*) ;;
    *) set -- "$@" "$option" ;;
    esac
done
exec /usr/local/bin/validator run --data-dir=/validator-data "$@"
