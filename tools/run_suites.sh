#!/bin/bash
# Runs all official vectors, several suites at a time, and adds up the results:
#
#     tools/run_suites.sh BINARY VECTORS LOGS [PATTERN]
#
# docs/TESTS.md says what VECTORS has to hold. Each suite writes its own file
# in LOGS. With a PATTERN, only the suites whose names match it run.
set -uo pipefail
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

# Quotes keep each suite's line together.
list | grep -E "$pattern" | while read -r name rest; do
    echo "'$binary' $rest > '$logs/$name.log' 2>&1 || echo 'FAILED $name'"
done | xargs -P "${JOBS:-$(nproc)}" -I{} bash -c '{}'

grep -h '^all:' "$logs"/*.log | awk '
    { passed += $2; failed += $4; skipped += ($6 == "" ? 0 : $6); suites += 1 }
    END { print suites " suites: " passed + 0 " passed, " failed + 0 " failed, " skipped + 0 " not run" }'
started=$(ls "$logs"/*.log | wc -l)
ended=$(grep -l '^all:' "$logs"/*.log | wc -l)
[ "$started" = "$ended" ] || echo "$((started - ended)) suites stopped before their end"
