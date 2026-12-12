#!/bin/bash
# Stage 3 vs stage 4 on the same host: runs bench.py with the two argv files in one matrix.
#   stage3 = tools/bench/argv/stage3.txt, bench disk in a copy-on-write btrfs dir
#   stage4 = tools/bench/argv/stage4.txt, bench disk in a btrfs +C (NOCOW) dir, as VMForge now does
# Result: tools/bench/results/<date>-stage3-vs-stage4.{md,json}
#
# Usage: tools/bench/compare.sh [extra bench.py options]
#   full run (plug in AC first; ~10 min):   tools/bench/compare.sh
#   1-rep smoke:                            tools/bench/compare.sh --reps 1 --secs 2 --boot-reps 1 --idle 2 --tag smoke-stage3-vs-stage4
#   REGEN=1 tools/bench/compare.sh          re-dump stage4.txt from the current builder first
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
if [ "${REGEN:-0}" = 1 ]; then
    (cd "$ROOT" && cargo build -q)
    { sed -n '/^#/p' "$HERE/argv/stage4.txt"; "$ROOT/target/debug/vmforge" --print-argv; } > "$HERE/argv/stage4.txt.new"
    mv "$HERE/argv/stage4.txt.new" "$HERE/argv/stage4.txt"
fi
if [ "$(cat /sys/class/power_supply/A*/online 2>/dev/null | head -1)" = 0 ]; then
    echo "WARNING: running on battery — numbers are ~40 % lower and not comparable with AC runs" >&2
fi
exec python3 "$HERE/bench.py" \
    --argv-file "$HERE/argv/stage3.txt" \
    --argv-file "$HERE/argv/stage4.txt" \
    --nocow stage4 \
    --tag stage3-vs-stage4 \
    "$@"
