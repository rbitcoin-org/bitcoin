# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

# bk383 and bk511 Schnorr verification (bip-bk-curves, bip-bk-schnorr) from
# the src/bkcurves subtree (rbitcoin-org/libbkcurves), portable C. Each .c
# here includes one curve's library. An object library, so that
# bitcoin_consensus and the kernel library both carry it.
add_library(bitcoin_bkcurves OBJECT EXCLUDE_FROM_ALL
  bk383.c
  bk511.c
)
target_include_directories(bitcoin_bkcurves
  PRIVATE
    ${PROJECT_SOURCE_DIR}/src/bkcurves/bk/src
    ${PROJECT_SOURCE_DIR}/src/bkcurves/src
  PUBLIC
    $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/src/bkcurves/bk/include>
)
target_compile_definitions(bitcoin_bkcurves PRIVATE ECMULT_WINDOW_SIZE=15)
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
