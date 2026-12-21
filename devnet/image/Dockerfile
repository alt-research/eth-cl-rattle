# `beacon node` for ethereum-package of ethPandaOps. The package has no launcher for this
# node, but its one for ethlambda gives the same options, so the image has a script at the
# place where that looks for its program. See docs/NETWORKS.md.
#
# The folder to build from has `beacon`, which Bazel has built and proved,
# `trusted_setup_4096.json` from crates/kzg, and this folder's `start.sh`.

FROM alpine:3.24
COPY trusted_setup_4096.json /
COPY start.sh /usr/local/bin/ethlambda
COPY beacon /usr/local/bin/beacon
