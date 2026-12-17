#!/bin/sh
# CI driver for bk383/bk511 mirroring upstream ci/ci.sh environment variables.
set -eux

export LC_ALL=C

BK_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$BK_DIR"

B="build-ci"
cleanup() {
    rm -rf "$BK_DIR/$B" "$BK_DIR/bk-make.log"
}
trap cleanup EXIT
rm -rf "$B"
mkdir -p "$B"

HOST="${HOST:-}"
WRAPPER_CMD="${WRAPPER_CMD:-}"
WERROR_CFLAGS="${WERROR_CFLAGS:-}"
ECMULTWINDOW="${ECMULTWINDOW:-15}"
WIDEMUL="${WIDEMUL:-auto}"
WITH_VALGRIND="${WITH_VALGRIND:-no}"
CTIMETESTS="${CTIMETESTS:-no}"
SYMBOL_CHECK="${SYMBOL_CHECK:-no}"
BUILD="${BUILD:-check}"
CFLAGS_IN="${CFLAGS:-}"
CPPFLAGS_IN="${CPPFLAGS:-}"

# Select compiler, archiver, and nm (respecting HOST cross-compilers).
if [ -n "${CC:-}" ]; then
    BK_CC="$CC"
elif [ -n "$HOST" ]; then
    BK_CC="${HOST}-gcc"
else
    BK_CC="cc"
fi

if [ -n "${AR:-}" ]; then
    BK_AR="$AR"
elif [ -n "$HOST" ] && command -v "${HOST}-ar" >/dev/null 2>&1; then
    BK_AR="${HOST}-ar"
else
    BK_AR="ar"
fi

if [ -n "${NM:-}" ]; then
    BK_NM="$NM"
elif [ -n "$HOST" ] && command -v "${HOST}-nm" >/dev/null 2>&1; then
    BK_NM="${HOST}-nm"
else
    BK_NM="nm"
fi

EXE=""
case "$HOST" in
    *mingw*) EXE=".exe" ;;
esac

# Detect C++ -fpermissive mode vs strict C89 mode.
CXX_MODE="no"
case "$BK_CC $CFLAGS_IN $CPPFLAGS_IN" in
    *g++*|*clang++*|*-fpermissive*|*SECP256K1_CPLUSPLUS_TEST_OVERRIDE*)
        CXX_MODE="yes"
        ;;
esac

# Default optimization level if CFLAGS doesn't specify one.
OPT_FLAG=""
case " $CFLAGS_IN " in
    *" -O"*) ;;
    *) OPT_FLAG="-O2" ;;
esac

if [ "$CXX_MODE" = "yes" ]; then
    BK_WARN="-Wall -Wextra -Wno-long-long -Wno-unused-function"
else
    BK_WARN="-std=c89 -pedantic -Wall -Wextra $WERROR_CFLAGS -Wno-long-long -Wno-unused-function"
fi

# Map WIDEMUL override.
BK_WIDE=""
case "$WIDEMUL" in
    int64)         BK_WIDE="-DUSE_FORCE_WIDEMUL_INT64" ;;
    int128_struct) BK_WIDE="-DUSE_FORCE_WIDEMUL_INT128_STRUCT" ;;
    int128)        BK_WIDE="-DUSE_FORCE_WIDEMUL_INT128" ;;
    auto|"")       BK_WIDE="" ;;
    *)             echo "Unknown WIDEMUL=$WIDEMUL" >&2; exit 1 ;;
esac

# Map enabled modules.
BK_MODS=""
[ "${ECDH:-no}" = "yes" ]           && BK_MODS="$BK_MODS -DENABLE_MODULE_ECDH"
[ "${RECOVERY:-no}" = "yes" ]       && BK_MODS="$BK_MODS -DENABLE_MODULE_RECOVERY"
[ "${EXTRAKEYS:-no}" = "yes" ]      && BK_MODS="$BK_MODS -DENABLE_MODULE_EXTRAKEYS"
[ "${SCHNORRSIG:-no}" = "yes" ]     && BK_MODS="$BK_MODS -DENABLE_MODULE_SCHNORRSIG"
[ "${MUSIG:-no}" = "yes" ]          && BK_MODS="$BK_MODS -DENABLE_MODULE_MUSIG"
[ "${ELLSWIFT:-no}" = "yes" ]       && BK_MODS="$BK_MODS -DENABLE_MODULE_ELLSWIFT"
[ "${SILENTPAYMENTS:-no}" = "yes" ] && BK_MODS="$BK_MODS -DENABLE_MODULE_SILENTPAYMENTS"

# Detect MSan.
MSAN_ACTIVE="no"
case "$CFLAGS_IN" in
    *-fsanitize=memory*) MSAN_ACTIVE="yes" ;;
esac

BK_DEFS="-DECMULT_WINDOW_SIZE=${ECMULTWINDOW} $BK_MODS"
BK_INC="-Isrc -I../src"
BK_ALL_CFLAGS="$OPT_FLAG $CFLAGS_IN $CPPFLAGS_IN $BK_WIDE $BK_WARN"

# Helper to compile and ignore known snapshot compiler ICEs (matching ci/ci.sh).
bk_compile() {
    rc=0
    $BK_CC "$@" > "$BK_DIR/bk-make.log" 2>&1 || rc=$?
    cat "$BK_DIR/bk-make.log"
    if [ "$rc" -ne 0 ]; then
        case "$BK_CC" in
            *snapshot*)
                if grep -q -e "internal compiler error:" -e "PLEASE submit a bug report" "$BK_DIR/bk-make.log"; then
                    echo "Ignoring snapshot compiler ICE in bk/ci/ci.sh"
                    exit 0
                fi
                ;;
        esac
        exit "$rc"
    fi
}

# 1. Build static libraries (bk383 and bk511) and verify symbol hygiene.
for c in 383 511; do
    bk_compile $BK_ALL_CFLAGS $BK_DEFS $BK_INC -c "src/bk${c}.c" -o "$B/bk${c}.o"
    bk_compile $BK_ALL_CFLAGS $BK_DEFS $BK_INC -c "src/precomputed_ecmult_bk${c}.c" -o "$B/precomputed_ecmult_bk${c}.o"
    bk_compile $BK_ALL_CFLAGS $BK_DEFS $BK_INC -c "src/precomputed_ecmult_gen_bk${c}.c" -o "$B/precomputed_ecmult_gen_bk${c}.o"
    "$BK_AR" rcs "$B/libbk${c}.a" "$B/bk${c}.o" "$B/precomputed_ecmult_bk${c}.o" "$B/precomputed_ecmult_gen_bk${c}.o"
done

if [ "$SYMBOL_CHECK" = "yes" ] && [ "$CXX_MODE" = "no" ]; then
    for c in 383 511; do
        # Check ALL globally defined symbols in the static archive (fail if nm fails).
        # Allow optional leading '_' (Mach-O / 32-bit COFF), MinGW PE-COFF
        # .refptr.<sym> data stubs, and i686 PIC thunks.
        NM_OUT="$("$BK_NM" -g --defined-only "$B/libbk${c}.a")"
        BAD="$(printf '%s\n' "$NM_OUT" \
            | awk '$2 ~ /^[A-Z]$/ { print $3 }' \
            | grep -v -E "^(\.refptr\.)?_?bk${c}_|^_?__x86\.get_pc_thunk\." || true)"
        if [ -n "$BAD" ]; then
            echo "Unexpected exported symbols in libbk${c}.a: $BAD" >&2
            exit 1
        fi
    done
fi

# Verify static archives link together cleanly against public headers only
# (exercising core + all enabled optional modules).
bk_compile $BK_ALL_CFLAGS $BK_MODS -DBK383_STATIC -DBK511_STATIC -Iinclude -I../include \
    src/test_link.c "$B/libbk383.a" "$B/libbk511.a" -o "$B/test_link${EXE}"
$WRAPPER_CMD "./$B/test_link${EXE}"

# Helper to run bk383 and bk511 test commands in parallel (sequential under Wine
# to avoid concurrent wineboot/wineserver races on first prefix creation).
bk_run_pair() {
    cmd383="$1"
    cmd511="$2"
    case "$WRAPPER_CMD" in
        *wine*)
            $cmd383
            $cmd511
            return 0
            ;;
    esac
    log383="$B/run_383.log"
    log511="$B/run_511.log"
    $cmd383 >"$log383" 2>&1 &
    pid383=$!
    $cmd511 >"$log511" 2>&1 &
    pid511=$!
    rc383=0
    wait "$pid383" || rc383=$?
    rc511=0
    wait "$pid511" || rc511=$?
    cat "$log383"
    cat "$log511"
    rm -f "$log383" "$log511"
    [ "$rc383" -eq 0 ] && [ "$rc511" -eq 0 ]
}

# 2. Build and run unit tests (field, verify/API, exhaustive, small-order).
for c in 383 511 256; do
    bk_compile $BK_ALL_CFLAGS $BK_INC -DBK_CURVE=${c} src/tests.c -o "$B/test_field_${c}${EXE}"
done
bk_run_pair "$WRAPPER_CMD ./$B/test_field_383${EXE}" "$WRAPPER_CMD ./$B/test_field_511${EXE}"
$WRAPPER_CMD "./$B/test_field_256${EXE}"

EX_ORD=19
if [ -n "$WRAPPER_CMD" ]; then
    EX_ORD=7
fi
for c in 383 511; do
    bk_compile $BK_ALL_CFLAGS $BK_DEFS $BK_INC -DBK_CURVE=${c} src/test_verify.c \
        "$B/precomputed_ecmult_bk${c}.o" "$B/precomputed_ecmult_gen_bk${c}.o" \
        -o "$B/test_verify_${c}${EXE}"

    bk_compile $BK_ALL_CFLAGS $BK_DEFS $BK_INC -DBK_CURVE=${c} src/tests_exhaustive.c \
        "$B/precomputed_ecmult_bk${c}.o" "$B/precomputed_ecmult_gen_bk${c}.o" \
        -o "$B/test_exhaustive_${c}${EXE}"

    bk_compile $BK_ALL_CFLAGS $BK_DEFS $BK_INC -DBK_CURVE=${c} -DEXHAUSTIVE_TEST_ORDER=${EX_ORD} \
        src/tests_exhaustive.c -o "$B/test_exhaustive_order_${c}${EXE}"
done
bk_run_pair "$WRAPPER_CMD ./$B/test_verify_383${EXE}" "$WRAPPER_CMD ./$B/test_verify_511${EXE}"
bk_run_pair "$WRAPPER_CMD ./$B/test_exhaustive_383${EXE}" "$WRAPPER_CMD ./$B/test_exhaustive_511${EXE}"
bk_run_pair "$WRAPPER_CMD ./$B/test_exhaustive_order_383${EXE}" "$WRAPPER_CMD ./$B/test_exhaustive_order_511${EXE}"

# 2b. Also run -DVERIFY builds on all non-Valgrind, non-MSan targets when not
# already enabled by caller CPPFLAGS/CFLAGS (ensuring every arch/compiler/widemul
# checks all internal limb/magnitude/coordinate invariants).
RUN_VERIFY="yes"
case " $CFLAGS_IN $CPPFLAGS_IN " in
    *" -DVERIFY "*) RUN_VERIFY="no" ;;
esac
case "$WRAPPER_CMD" in
    *valgrind*) RUN_VERIFY="no" ;;
esac
if [ "$MSAN_ACTIVE" = "yes" ]; then
    RUN_VERIFY="no"
fi
if [ "$RUN_VERIFY" = "yes" ]; then
    for c in 383 511 256; do
        bk_compile $BK_ALL_CFLAGS -DVERIFY $BK_INC -DBK_CURVE=${c} src/tests.c -o "$B/test_field_${c}_v${EXE}"
    done
    bk_run_pair "$WRAPPER_CMD ./$B/test_field_383_v${EXE}" "$WRAPPER_CMD ./$B/test_field_511_v${EXE}"
    $WRAPPER_CMD "./$B/test_field_256_v${EXE}"
    for c in 383 511; do
        bk_compile $BK_ALL_CFLAGS -DVERIFY $BK_DEFS $BK_INC -DBK_CURVE=${c} src/test_verify.c \
            "$B/precomputed_ecmult_bk${c}.o" "$B/precomputed_ecmult_gen_bk${c}.o" \
            -o "$B/test_verify_${c}_v${EXE}"
        bk_compile $BK_ALL_CFLAGS -DVERIFY $BK_DEFS $BK_INC -DBK_CURVE=${c} src/tests_exhaustive.c \
            "$B/precomputed_ecmult_bk${c}.o" "$B/precomputed_ecmult_gen_bk${c}.o" \
            -o "$B/test_exhaustive_${c}_v${EXE}"
        bk_compile $BK_ALL_CFLAGS -DVERIFY $BK_DEFS $BK_INC -DBK_CURVE=${c} -DEXHAUSTIVE_TEST_ORDER=${EX_ORD} \
            src/tests_exhaustive.c -o "$B/test_exhaustive_order_${c}_v${EXE}"
    done
    bk_run_pair "$WRAPPER_CMD ./$B/test_verify_383_v${EXE}" "$WRAPPER_CMD ./$B/test_verify_511_v${EXE}"
    bk_run_pair "$WRAPPER_CMD ./$B/test_exhaustive_383_v${EXE}" "$WRAPPER_CMD ./$B/test_exhaustive_511_v${EXE}"
    bk_run_pair "$WRAPPER_CMD ./$B/test_exhaustive_order_383_v${EXE}" "$WRAPPER_CMD ./$B/test_exhaustive_order_511_v${EXE}"
fi

# 3. Run constant-time tests (MSan or Valgrind) when requested.
if [ "$CTIMETESTS" = "yes" ] && [ "$CXX_MODE" = "no" ]; then
    if [ "$MSAN_ACTIVE" = "yes" ]; then
        # Match configure.ac: disable eager param/retval checks for MSan ctime_tests.
        CT_EXTRA="-fno-sanitize-memory-param-retval"
        CT_EXEC=""
    elif [ "$WITH_VALGRIND" = "yes" ]; then
        CT_EXTRA="-g -DVALGRIND"
        if [ -d /usr/local/include/valgrind ]; then
            CT_EXTRA="$CT_EXTRA -I/usr/local/include"
        fi
        CT_EXEC="valgrind --error-exitcode=42"
    else
        CT_EXTRA=""
        CT_EXEC=""
    fi

    if [ -n "$CT_EXTRA" ]; then
        for c in 383 511; do
            bk_compile $BK_ALL_CFLAGS $CT_EXTRA $BK_DEFS $BK_INC -DBK_CURVE=${c} src/ctime_tests.c \
                "$B/precomputed_ecmult_bk${c}.o" "$B/precomputed_ecmult_gen_bk${c}.o" \
                -o "$B/ctime_tests_${c}${EXE}"
        done
        bk_run_pair "$CT_EXEC ./$B/ctime_tests_383${EXE}" "$CT_EXEC ./$B/ctime_tests_511${EXE}"
    fi
fi

# 4. Header parity check on native host builds.
if [ -z "$HOST" ] && [ -z "$WRAPPER_CMD" ] && [ "$BUILD" != "distcheck" ] && [ "$MSAN_ACTIVE" = "no" ] && [ "$CXX_MODE" = "no" ]; then
    if command -v python3 >/dev/null 2>&1; then
        python3 tools/check_headers.py
    fi
fi

echo "bk/ci/ci.sh: all checks passed"
