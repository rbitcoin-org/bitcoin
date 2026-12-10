// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <script/bkcurves.h>

#include <bk383.h>
#include <bk511.h>

#include <cassert>
#include <mutex>

namespace {
//! Builds both curves' tables once. bk511 picks its field backend for this
//! CPU; neither init can fail in the dispatching build.
void BkInit()
{
    static std::once_flag once;
    std::call_once(once, [] {
        const bool ok{bk383_init() && bk511_init()};
        assert(ok);
    });
}
} // namespace

bool BkVerify(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, const uint256& msg)
{
    BkInit();
    if (pubkey.size() == BK383_PUBKEY_BYTES && sig.size() == BK383_SIG_BYTES) {
        bk383_pubkey pk;
        return bk383_pubkey_parse(&pk, pubkey.data()) && bk383_schnorr_verify(sig.data(), msg.begin(), msg.size(), &pk);
    }
    if (pubkey.size() == BK511_PUBKEY_BYTES && sig.size() == BK511_SIG_BYTES) {
        bk511_pubkey pk;
        return bk511_pubkey_parse(&pk, pubkey.data()) && bk511_schnorr_verify(sig.data(), msg.begin(), msg.size(), &pk);
    }
    return false;
}
