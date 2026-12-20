#!/bin/bash
# Looks for input that stops a program, by running official cases with changes to
# their files, on all cores:
#
#     tools/fuzz.sh BINARY TESTS LOGS [ROUNDS [SEED [PATTERN]]]
#
# TESTS is the folder `consensus/tests` of docs/TESTS.md. An odd SEED changes
# states, and an even one everything else. After a crash, the next case goes on.
# All crashes are in LOGS/crashes, and all runs that took much longer than without
# changes in LOGS/slow. Both are empty if there were none.
set -uo pipefail
export binary=$(realpath "$1") tests=$(realpath "$2") rounds=${4:-8} seed=${5:-0}
pattern=${6:-.}
mkdir -p "$3"
export logs=$(realpath "$3")
rm -f "$logs"/*.log "$logs"/crashes "$logs"/slow

run() {
    local name=${1//\//-} first=0
    while true; do
        "$binary" fuzz "$tests" "$1" "$rounds" "$seed" "$first" \
            > "$logs/$name.log" 2> "$logs/$name.error.log" && break
        # A crash may have cut the line short if the output was buffered.
        local last=$(grep -E '^[0-9]+ ' "$logs/$name.log" | tail -n 1)
        [ -n "$last" ] || { echo "$1 can't start: $(tail -n 1 "$logs/$name.error.log")"; break; }
        echo "$last: $(grep -v '^note:' "$logs/$name.error.log" | tr '\n' ' ')" >> "$logs/crashes"
        first=$((${last%% *} + 1))
    done
    tail -n 1 "$logs/$name.log"
}
export -f run

cd "$tests"
touch "$logs/crashes"
ls -d m*/*/*/* | grep -E "$pattern" |
    xargs -P "$(nproc 2> /dev/null || sysctl -n hw.ncpu)" -I {} bash -c 'run {}' |
    awk '/runs, of/ {runs += $1; same += $5} END {print runs " runs, " same " as without changes"}'
grep -h '^slow' "$logs"/*.log > "$logs/slow"
echo "$(wc -l < "$logs/crashes") crashes, $(wc -l < "$logs/slow") slow runs"
