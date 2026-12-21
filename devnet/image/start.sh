#!/bin/sh
# Starts `beacon node` with the options that ethereum-package has for `ethlambda beacon`.
shift
exec /usr/local/bin/beacon node --trusted-setup=/trusted_setup_4096.json "$@"
