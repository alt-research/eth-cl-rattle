#!/bin/sh
# Starts `beacon node` or `validator run` with the options that ethereum-package has for
# `ethlambda beacon` and `ethlambda validator`.
what=$1
shift
if [ "$what" = beacon ]; then
    exec /usr/local/bin/beacon node --trusted-setup=/trusted_setup_4096.json "$@"
fi
# These have no counterpart, or another name. The package waits until something listens on the
# metrics' port. With the key manager, it puts the token into the folder of the keystores.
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
    chmod 600 "$keys/api-token.txt"
    set -- "$@" --http "--http-address=${address:-127.0.0.1}" "--http-token-path=$keys/api-token.txt"
fi
exec /usr/local/bin/validator run --data-dir=/validator-data "$@"
