// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <script/bkcurves.h>

#include <bk383.h>
#include <bk383_schnorrsig.h>
#include <bk511.h>
#include <bk511_schnorrsig.h>
#include <uint256.h>

#include <cstddef>
#include <mutex>

namespace {
// bip-bk-curves key and bip-bk-schnorr signature sizes, 48 and 96 bytes for
// bk383 and 64 and 128 for bk511.
constexpr size_t BK383_PUBKEY_BYTES{48};
constexpr size_t BK383_SIG_BYTES{96};
constexpr size_t BK511_PUBKEY_BYTES{64};
constexpr size_t BK511_SIG_BYTES{128};

//! Runs both curves' self tests once, as the libraries ask before their
//! static contexts are used. A failure aborts.
void BkSelftest()
{
    static std::once_flag once;
    std::call_once(once, [] {
        bk383_selftest();
        bk511_selftest();
    });
}
} // namespace

bool BkVerify(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, const uint256& msg)
{
    BkSelftest();
    // Only the 48- and 64-byte compressed encodings: the parsers also take
    // 97- and 129-byte uncompressed and hybrid keys, which are not bk keys.
    if (pubkey.size() == BK383_PUBKEY_BYTES && sig.size() == BK383_SIG_BYTES) {
        bk383_pubkey pk;
        return bk383_ec_pubkey_parse(bk383_context_static, &pk, pubkey.data(), BK383_PUBKEY_BYTES) &&
               bk383_schnorrsig_verify(bk383_context_static, sig.data(), msg.begin(), msg.size(), &pk);
    }
    if (pubkey.size() == BK511_PUBKEY_BYTES && sig.size() == BK511_SIG_BYTES) {
        bk511_pubkey pk;
        return bk511_ec_pubkey_parse(bk511_context_static, &pk, pubkey.data(), BK511_PUBKEY_BYTES) &&
               bk511_schnorrsig_verify(bk511_context_static, sig.data(), msg.begin(), msg.size(), &pk);
    }
    return false;
}
