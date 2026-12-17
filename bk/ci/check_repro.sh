#!/bin/sh
# Verifies bk383/bk511 precomputed table & generator reproducibility, C89/C++
# public header co-inclusion against upstream libsecp256k1, static archive
# symbol hygiene, and 3x Valgrind constant-time checks (int128, int128_struct,
# int64) when valgrind is installed.
set -eux

export LC_ALL=C

BK_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$BK_DIR"

cleanup() {
    rm -rf "$BK_DIR/build-pre" "$BK_DIR/build-hdr" "$BK_DIR/build-core" "$BK_DIR/build-bench" \
           "$BK_DIR/build-ctime64" "$BK_DIR/build-ctime-struct" "$BK_DIR/build-ctime32"
}
trap cleanup EXIT
cleanup

# 0. Verify vendored vector/reference SHA-256 checksums and upstream blob ledger.
python3 -c '
import hashlib, re
with open("vectors/SOURCE") as f:
    text = f.read()
pairs = re.findall(r"(?m)^([0-9a-f]{64})\s+(\S+)$", text)
assert len(pairs) >= 2, "missing sha256 entries in vectors/SOURCE"
for want, rel in pairs:
    got = hashlib.sha256(open(rel, "rb").read()).hexdigest()
    assert got == want, "sha256 mismatch for %s: got %s want %s" % (rel, got, want)
print("vectors/SOURCE: %d sha256 checksums verified" % len(pairs))
'
python3 tools/check_upstream_sync.py

# 1. Precomputed table & generator reproducibility.
make B=build-pre CFLAGS="-O2" precompute-ecmult precompute-ecmult-gen
python3 tools/gen_curve.py
if [ -f tools/gen_exhaustive_groups.py ]; then
    python3 tools/gen_exhaustive_groups.py
fi
python3 tools/gen_testdata.py
python3 tools/gen_sigdata.py
python3 tools/gen_moduledata.py
python3 tools/check_headers.py
git diff --exit-code src/
dirty="$(git status --porcelain src/)"
if [ -n "$dirty" ]; then
    printf 'Unexpected dirty/untracked files under bk/src/:\n%s\n' "$dirty" >&2
    exit 1
fi

# 2. Static archive symbol hygiene, exported-API completeness, and C89/C++
#    3-library co-inclusion / full-module link tests with libsecp256k1.
make B=build-hdr CFLAGS="-O2" \
    build-hdr/libbk383.a build-hdr/libbk511.a \
    build-hdr/secp256k1.o build-hdr/precomputed_ecmult.o build-hdr/precomputed_ecmult_gen.o

NM383="$(nm -g --defined-only build-hdr/libbk383.a)"
NM511="$(nm -g --defined-only build-hdr/libbk511.a)"
BAD383="$(printf '%s\n' "$NM383" | awk '$2 ~ /^[A-Z]$/ { print $3 }' | grep -v '^bk383_' || true)"
BAD511="$(printf '%s\n' "$NM511" | awk '$2 ~ /^[A-Z]$/ { print $3 }' | grep -v '^bk511_' || true)"
if [ -n "$BAD383" ]; then
    echo "Unexpected libbk383.a symbols: $BAD383" >&2
    exit 1
fi
if [ -n "$BAD511" ]; then
    echo "Unexpected libbk511.a symbols: $BAD511" >&2
    exit 1
fi
python3 tools/check_headers.py --check-exports nm build-hdr/libbk383.a build-hdr/libbk511.a

ALL_MODS="-DENABLE_MODULE_ECDH -DENABLE_MODULE_RECOVERY -DENABLE_MODULE_EXTRAKEYS -DENABLE_MODULE_SCHNORRSIG -DENABLE_MODULE_MUSIG -DENABLE_MODULE_ELLSWIFT -DENABLE_MODULE_SILENTPAYMENTS"
gcc -std=c89 -pedantic -Wall -Wextra -Werror $ALL_MODS -DTEST_LINK_SECP256K1 -DBK383_STATIC -DBK511_STATIC \
    -I../include -Iinclude src/test_link.c \
    build-hdr/libbk383.a build-hdr/libbk511.a \
    build-hdr/secp256k1.o build-hdr/precomputed_ecmult.o build-hdr/precomputed_ecmult_gen.o \
    -o build-hdr/test_link_3lib_c89
./build-hdr/test_link_3lib_c89

g++ -Wall -Wextra -Werror $ALL_MODS -DTEST_LINK_SECP256K1 -DBK383_STATIC -DBK511_STATIC \
    -I../include -Iinclude -x c++ src/test_link.c -x none \
    build-hdr/libbk383.a build-hdr/libbk511.a \
    build-hdr/secp256k1.o build-hdr/precomputed_ecmult.o build-hdr/precomputed_ecmult_gen.o \
    -o build-hdr/test_link_3lib_cpp
./build-hdr/test_link_3lib_cpp

# Core-only (BK_MODULES="") archive + link check and benchmark compile-only check.
make B=build-core BK_MODULES="" CFLAGS="-O2" build-core/libbk383.a build-core/libbk511.a build-core/test_link
./build-core/test_link
make B=build-bench CFLAGS="-O2" build-bench/verify_bench build-bench/fe_bench

cat > build-hdr/coinclusion.c << 'EOF'
#include "secp256k1.h"
#include "secp256k1_preallocated.h"
#include "secp256k1_ecdh.h"
#include "secp256k1_recovery.h"
#include "secp256k1_extrakeys.h"
#include "secp256k1_schnorrsig.h"
#include "secp256k1_musig.h"
#include "secp256k1_ellswift.h"
#include "secp256k1_silentpayments.h"
#include "bk383.h"
#include "bk383_preallocated.h"
#include "bk383_ecdh.h"
#include "bk383_recovery.h"
#include "bk383_extrakeys.h"
#include "bk383_schnorrsig.h"
#include "bk383_musig.h"
#include "bk383_ellswift.h"
#include "bk383_silentpayments.h"
#include "bk511.h"
#include "bk511_preallocated.h"
#include "bk511_ecdh.h"
#include "bk511_recovery.h"
#include "bk511_extrakeys.h"
#include "bk511_schnorrsig.h"
#include "bk511_musig.h"
#include "bk511_ellswift.h"
#include "bk511_silentpayments.h"
int main(void) {
    return !(secp256k1_selftest(), bk383_selftest(), bk511_selftest(), 1);
}
EOF

gcc -std=c89 -pedantic -Wall -Wextra -Werror -I../include -Iinclude \
    build-hdr/coinclusion.c build-hdr/libbk383.a build-hdr/libbk511.a \
    build-hdr/secp256k1.o build-hdr/precomputed_ecmult.o build-hdr/precomputed_ecmult_gen.o \
    -o build-hdr/coinclusion_c89
./build-hdr/coinclusion_c89

g++ -Wall -Wextra -Werror -I../include -Iinclude -x c++ \
    build-hdr/coinclusion.c -x none build-hdr/libbk383.a build-hdr/libbk511.a \
    build-hdr/secp256k1.o build-hdr/precomputed_ecmult.o build-hdr/precomputed_ecmult_gen.o \
    -o build-hdr/coinclusion_cpp
./build-hdr/coinclusion_cpp

# 3. Constant-time tests under Valgrind across all 3 widemul backends.
if command -v valgrind >/dev/null 2>&1; then
    make B=build-ctime64 CFLAGS="-O2" check-ctime
    make B=build-ctime-struct CFLAGS="-O2 -DUSE_FORCE_WIDEMUL_INT128_STRUCT" check-ctime
    make B=build-ctime32 CFLAGS="-O2 -DUSE_FORCE_WIDEMUL_INT64" check-ctime
fi

echo "bk/ci/check_repro.sh: all checks passed"
