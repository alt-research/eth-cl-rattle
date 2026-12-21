# `beacon node` and `validator run` for ethereum-package of ethPandaOps. The package has no
# launcher for them, but its one for ethlambda gives the same options, so the image has a
# script at the place where that looks for its program. See docs/NETWORKS.md.
#
# The folder to build from has `beacon` and `validator`, which Bazel has built and proved,
# `trusted_setup_4096.json` from crates/kzg, and this folder's `start.sh`.

FROM alpine:3.24
COPY trusted_setup_4096.json /
COPY start.sh /usr/local/bin/ethlambda
COPY beacon validator /usr/local/bin/
