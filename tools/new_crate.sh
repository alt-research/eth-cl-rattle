#!/bin/bash
# Makes the build files of a library crate, and the roots that say that it never panics:
#
#     tools/new_crate.sh NAME [DEPENDENCY]...
#
# Its code goes into modules, which both roots have to name.
set -euo pipefail
cd "$(dirname "$0")/.."
name=$1
shift
mkdir -p "crates/$name/src" "crates/$name/proofs"
{
    printf '[package]\nname = "%s"\nversion.workspace = true\nedition.workspace = true\n' "$name"
    printf 'license.workspace = true\npublish.workspace = true\n\n[lints]\nworkspace = true\n'
    [ $# = 0 ] || printf '\n[dependencies]\n'
    for below in "$@"; do printf '%s = { path = "../%s" }\n' "$below" "$below"; done
} > "crates/$name/Cargo.toml"
{
    printf 'load("@rattle//bazel:rules.bzl", "rattle_library")\n\nrattle_library(\n    name = "%s",\n' "$name"
    printf '    root = "src/total.rt",\n'
    printf '    visibility = ["//visibility:public"],\n'
    if [ $# = 0 ]; then
        printf '    deps = ["@rattle//library/std"],\n'
    else
        printf '    deps = [\n        "@rattle//library/std",\n'
        for below in "$@"; do printf '        "//crates/%s",\n' "$below"; done
        printf '    ],\n'
    fi
    printf ')\n'
} > "crates/$name/BUILD.bazel"
[ -e "crates/$name/src/lib.rs" ] || printf 'mod todo;\n' > "crates/$name/src/lib.rs"
{
    sed -n '1,/^#!\[targets/p' crates/table/src/total.rt
    echo
    grep -vE '^//' "crates/$name/src/lib.rs"
} > "crates/$name/src/total.rt"
cp crates/config/proofs/Lib.antt "crates/$name/proofs/"
