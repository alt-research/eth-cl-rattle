# The image of ../image for a network that goes on to Izar, which ethereum-package doesn't know.
# The folder to build from has what that one has, and this folder's `izar.sh`.

FROM alpine:3.24
COPY trusted_setup_4096.json /
COPY start.sh /usr/local/bin/start
COPY izar.sh /usr/local/bin/ethlambda
COPY beacon validator /usr/local/bin/
