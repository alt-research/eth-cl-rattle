#!/bin/bash
# Runs all official vectors, several suites at a time, and adds up the results:
#
#     tools/run_suites.sh BINARY VECTORS LOGS [PATTERN]
#
# docs/TESTS.md says what VECTORS has to hold. Each suite writes its own file
# in LOGS. With a PATTERN, only the suites whose names match it run.
set -euo pipefail
binary=$(realpath "$1")
vectors=$(realpath "$2")
pattern=${4:-.}
mkdir -p "$3"
logs=$(realpath "$3")
rm -f "$logs"/*.log
cd "$(dirname "$0")/.."

list() {
    for preset in mainnet minimal; do
        for folder in "$vectors/consensus/tests/$preset"/*/*; do
            [ -d "$folder" ] || continue
            part=${folder#"$vectors/consensus/tests/"}
            echo "consensus-${part//\//-} consensus $vectors/consensus/tests $part"
        done
    done
    for folder in "$vectors/compliance/tests/minimal"/*/*/*; do
        [ -d "$folder" ] || continue
        part=${folder#"$vectors/compliance/tests/"}
        echo "compliance-${part//\//-} consensus $vectors/compliance/tests $part"
    done
    echo "bls bls $vectors/bls"
    echo "bls-general bls $vectors/consensus/tests/general/altair/bls"
    echo "bls-eth bls $vectors/crypto/tests/bls"
    echo "kzg kzg $vectors/crypto/tests/kzg"
    echo "ssz ssz $vectors/ssz/fixtures"
    echo "slashing slashing $vectors/slashing"
    echo "deposits deposits $vectors/deposits/test_cases.yaml"
}

# Keep running the other suites after a failure, but report it to the caller.
status=0
list | grep -E "$pattern" | xargs -P "${JOBS:-$(nproc)}" -I{} bash -c '
    read -r name runner folder part <<< "$3"
    if ! "$1" "$runner" "$folder" ${part:+"$part"} > "$2/$name.log" 2>&1; then
        echo "FAILED $name"
        exit 1
    fi
' _ "$binary" "$logs" '{}' || status=1

shopt -s nullglob
files=("$logs"/*.log)
if (( ${#files[@]} == 0 )); then
    echo "No suites ran for pattern $pattern" >&2
    exit 1
fi
awk '
    /^all:/ { passed += $2; failed += $4; skipped += $6; suites++ }
    END {
        print suites + 0 " suites: " passed + 0 " passed, " failed + 0 " failed, " skipped + 0 " not run"
        if (suites != ARGC - 1) print ARGC - 1 - suites " suites stopped before their end"
        if (!passed || failed || skipped || suites != ARGC - 1) exit 1
    }' "${files[@]}"
exit "$status"
