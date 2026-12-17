#!/bin/sh
# Runs all bk383/bk511 EXHAUSTIVE_TEST_ORDER small-order builds (-DVERIFY -Werror),
# all 14 standalone ASan/UBSan smoke-fuzz targets, and (when clang is present)
# all 14 Clang libFuzzer + ASan/UBSan harnesses.
set -eux

export LC_ALL=C

BK_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$BK_DIR"

cleanup() {
    rm -rf "$BK_DIR/build-ex-orders" "$BK_DIR/build-fuzz-smoke" "$BK_DIR/build-fuzz-lf"
}
trap cleanup EXIT
cleanup

# 1. All 6 EXHAUSTIVE_TEST_ORDER small-order configs (383: 7,19,97; 511: 7,19,43).
make B=build-ex-orders CFLAGS="-O2 -DVERIFY -Werror" check-exhaustive-orders

# 2. All 14 standalone ASan/UBSan smoke-fuzz harnesses.
make B=build-fuzz-smoke CFLAGS="-O2 -fsanitize=address,undefined -Werror" check-fuzz

# 3. All 14 Clang libFuzzer + ASan/UBSan harnesses (short CI smoke run).
if command -v clang >/dev/null 2>&1; then
    make B=build-fuzz-lf CC=clang fuzz-libfuzzer
    for f in build-fuzz-lf/fuzz-lf/fuzz_*; do
        case "$f" in *.o) continue ;; esac
        echo "=== libFuzzer smoke: $f ==="
        "./$f" -runs=1500 -max_total_time=5
    done
fi

echo "bk/ci/check_fuzz_exhaustive.sh: all checks passed"
