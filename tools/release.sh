#!/bin/bash
# Packs the programs with proofs for a release:
#
#     bazel build //...
#     tools/release.sh FOLDER
#
# It writes eth-cl-rattle-vVERSION-x86_64-linux.tar.gz and SHA256SUMS to FOLDER, and stops
# if a program isn't the very file that its verdict is about, or if something here isn't
# committed. The same commit gives the same archive. docs/RELEASES.md has the steps.
set -euo pipefail
mkdir -p "$1"
out=$(realpath "$1")
cd "$(dirname "$0")/.."

if [ -n "$(git status --porcelain)" ]; then
    echo "there are changes that aren't committed" >&2
    exit 1
fi
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
name=eth-cl-rattle-v$version-x86_64-linux
folder=$(mktemp -d)
trap 'rm -rf "$folder"' EXIT
mkdir -p "$folder/$name/licenses/rattle-library"

for program in beacon validator; do
    built=bazel-bin/bin/$program/$program
    cmp "$built" "$built.verdict"
    said=$("$built" --version)
    if [ "$said" != "eth-cl-rattle/v$version/x86_64-linux" ]; then
        echo "$program says that it is $said" >&2
        exit 1
    fi
    install -m 755 "$built" "$folder/$name/$program"
done
install -m 644 crates/kzg/trusted_setup_4096.json LICENSE THIRD_PARTY.md "$folder/$name"
sed "s/@VERSION@/$version/g; s/@COMMIT@/$(git rev-parse HEAD)/g" tools/release.md > "$folder/$name/README.md"

# The licenses of what is compiled into the programs.
external=$(realpath bazel-out)/../../../external
licenses=$folder/$name/licenses
install -m 644 crates/keystore/LICENSE-UNICODE "$licenses/unicode"
install -m 644 ../rattle/LICENSE "$licenses/rattle"
install -m 644 ../rattle/rattle/NOTICE "$licenses/rattle-notice"
for file in chacha20/LICENSE-APACHE chacha20/LICENSE-MIT openssl/LICENSE sidewinder/LICENSE; do
    install -m 644 "$external/libp2p_rattle+/licenses/$file" "$licenses/$(echo "$file" | tr / - | tr A-Z a-z)"
done

(
    cd ../rattle/rattle/library
    find . -path '*third_party/*' -type f \( -name 'LICENSE*' -o -name 'COPY*' -o -name 'NOTICE*' \
        -o -name 'UNLICENSE*' \) -exec cp --parents {} "$licenses/rattle-library" \;
)
chmod -R u=rwX,go=rX "$folder/$name"
tar -C "$folder" --sort=name --owner=0 --group=0 --numeric-owner \
    --mtime="@$(git log -1 --format=%ct)" -cf - "$name" | gzip -9n > "$out/$name.tar.gz"
cd "$out"
sha256sum "$name.tar.gz" > SHA256SUMS
cat SHA256SUMS
