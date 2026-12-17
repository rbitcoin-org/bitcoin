#!/bin/sh
# Build, test and benchmark libbkcurves, and write the results with the
# machine details to one file to share. Needs a C compiler, make and git.
#
#   ./bench.sh                      # cc -O2
#   CC=clang ./bench.sh             # another compiler
#   CFLAGS="-O3 -march=native" ./bench.sh
#
# Close other programs first, and plug in a laptop: background load and power
# saving both change the numbers.
set -e
cd "$(dirname "$0")"
CC=${CC:-cc}
CFLAGS=${CFLAGS:-"-O2"}
export CC CFLAGS
host=$(uname -n 2>/dev/null | cut -d. -f1)
out="bench-results-${host:-host}.txt"

cpu=""
if command -v sysctl >/dev/null 2>&1; then
    cpu=$(sysctl -n machdep.cpu.brand_string 2>/dev/null || true)
fi
if [ -z "$cpu" ] && command -v lscpu >/dev/null 2>&1; then
    cpu=$(lscpu | grep -m1 -E '^Model name' | cut -d: -f2- | sed 's/^ *//')
fi
if [ -z "$cpu" ] && [ -r /proc/cpuinfo ]; then
    cpu=$(grep -m1 -E 'model name|Model|Hardware' /proc/cpuinfo | cut -d: -f2- | sed 's/^ *//')
fi
cpu=${cpu:-unknown}

# Pin to one core on Linux when taskset is there; it steadies the numbers.
pin=""
if command -v taskset >/dev/null 2>&1 && taskset -c 1 true 2>/dev/null; then pin="taskset -c 1"; fi

make clean >/dev/null
echo "building with $CC $CFLAGS ..."
make all >/dev/null
echo "running tests ..."
make check >/dev/null

{
    echo "libbkcurves benchmark"
    echo "commit:   $(git rev-parse --short HEAD 2>/dev/null || echo unknown)$(git diff --quiet 2>/dev/null || echo ' (modified)')"
    echo "date:     $(date -u '+%Y-%m-%d %H:%M UTC')"
    echo "cpu:      $cpu"
    echo "os:       $(uname -srm)"
    echo "compiler: $($CC --version 2>/dev/null | head -1)"
    echo "flags:    $CFLAGS${CPPFLAGS:+ (CPPFLAGS=$CPPFLAGS)}"
    echo "config:   ECMULT_WINDOW_SIZE=${ECMULT_WINDOW_SIZE:-15} BK_MODULES=${BK_MODULES-all}"
    dirty_status=$(git status --porcelain 2>/dev/null | wc -l | tr -d ' ')
    echo "dirty:    ${dirty_status} file(s)"
    echo "pinned:   ${pin:-no}"
    echo "tests:    passed"
    echo
    $pin ./build/verify_bench
    echo
    echo "Field operations, nanoseconds (microbenchmark)"
    echo
    $pin ./build/fe_bench
} > "$out"
cat "$out"
echo
echo "Saved to bk/$out. Please send that file back."
if [ -n "$BENCH_OUT_NAME" ]; then cp "$out" "$BENCH_OUT_NAME"; fi
