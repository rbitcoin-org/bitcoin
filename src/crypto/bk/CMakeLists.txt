# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

# bk383 and bk511 Schnorr verification (bip-bk-curves, bip-bk-schnorr) from
# the src/bkcurves subtree (rbitcoin-org/libbkcurves), portable C. Each .c
# here includes one unit of the subtree: a curve's library, or one of its
# precomputed tables. An object library, so that bitcoin_consensus and the
# kernel library both carry it.
add_library(bitcoin_bkcurves OBJECT EXCLUDE_FROM_ALL
  bk383.c
  bk511.c
  precomputed_ecmult_bk383.c
  precomputed_ecmult_bk511.c
  precomputed_ecmult_gen_bk383.c
  precomputed_ecmult_gen_bk511.c
)
target_include_directories(bitcoin_bkcurves
  PRIVATE
    ${PROJECT_SOURCE_DIR}/src/bkcurves/bk/src
    ${PROJECT_SOURCE_DIR}/src/bkcurves/src
  PUBLIC
    $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/src/bkcurves/bk/include>
)
# Verification needs the schnorrsig module, and it the extrakeys module.
# BK*_STATIC: callers link the objects, not a DLL.
target_compile_definitions(bitcoin_bkcurves
  PRIVATE
    ECMULT_WINDOW_SIZE=15
    ENABLE_MODULE_EXTRAKEYS
    ENABLE_MODULE_SCHNORRSIG
  PUBLIC
    BK383_STATIC
    BK511_STATIC
)
# Vendored code, like the other subtrees: no compile commands for tidy and
# iwyu, and its warnings (unused static helpers of the one-file builds) do
# not fail the build.
set_target_properties(bitcoin_bkcurves PROPERTIES
  C_STANDARD 90
  C_EXTENSIONS ON
  POSITION_INDEPENDENT_CODE ON
  EXPORT_COMPILE_COMMANDS OFF
  COMPILE_WARNING_AS_ERROR OFF
)
