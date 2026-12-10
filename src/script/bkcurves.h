// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_BKCURVES_H
#define BITCOIN_SCRIPT_BKCURVES_H

#include <uint256.h>

#include <span>

/** Verify a bk383 (48-byte key, 96-byte signature) or bk511 (64-byte key,
 *  128-byte signature) Schnorr signature over a 32-byte message
 *  (bip-bk-schnorr). Returns false for any other sizes, a key that is not a
 *  curve point, or an invalid signature. Thread-safe. */
bool BkVerify(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, const uint256& msg);

#endif // BITCOIN_SCRIPT_BKCURVES_H
