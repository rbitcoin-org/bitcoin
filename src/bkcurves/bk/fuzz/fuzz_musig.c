/* libFuzzer target: MuSig2 parsing (pubnonce, aggnonce, partial_sig), key
 * aggregation, tweaking, nonce generation/aggregation/processing, partial
 * signing/verification, and final signature aggregation for bk383/bk511. */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "bk_impl.h"

#define FUZZ_CHECK(cond) do { if (!(cond)) abort(); } while (0)

static BK_CONTEXT *g_ctx = NULL;

static BK_CONTEXT *fuzz_ctx(void) {
    if (g_ctx == NULL) {
        g_ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
        FUZZ_CHECK(g_ctx != NULL);
    }
    return g_ctx;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    BK_CONTEXT *ctx = fuzz_ctx();

    /* 1. Arbitrary parser roundtrips for pubnonce, aggnonce, and partial_sig. */
    if (size >= 2 * BK_L) {
        BK_MUSIG_PUBNONCE pn;
        BK_MUSIG_AGGNONCE an;
        unsigned char out[2 * BK_L];
        if (BK_FN(musig_pubnonce_parse)(ctx, &pn, data)) {
            FUZZ_CHECK(BK_FN(musig_pubnonce_serialize)(ctx, out, &pn) == 1);
            FUZZ_CHECK(memcmp(out, data, 2 * BK_L) == 0);
        }
        if (BK_FN(musig_aggnonce_parse)(ctx, &an, data)) {
            FUZZ_CHECK(BK_FN(musig_aggnonce_serialize)(ctx, out, &an) == 1);
            FUZZ_CHECK(memcmp(out, data, 2 * BK_L) == 0);
        }
    }
    if (size >= BK_L) {
        BK_MUSIG_PARTIAL_SIG ps;
        unsigned char out[BK_L];
        if (BK_FN(musig_partial_sig_parse)(ctx, &ps, data)) {
            FUZZ_CHECK(BK_FN(musig_partial_sig_serialize)(ctx, out, &ps) == 1);
            FUZZ_CHECK(memcmp(out, data, BK_L) == 0);
        }
    }

    /* 2. Full 2-to-3 signer MuSig2 session driven by fuzz entropy. */
    if (size >= 4 * BK_L + 33) {
        unsigned int n_signers = (data[0] & 1U) ? 3U : 2U;
        int do_tweak = (data[0] >> 1) & 1;
        int dup_key = (data[0] >> 2) & 1;
        const unsigned char *msg32 = data + 1;
        const unsigned char *base = data + 33;
        BK_KEYPAIR kps[3];
        BK_PUBKEY pks[3], agg_pk;
        const BK_PUBKEY *pk_ptrs[3];
        BK_MUSIG_KEYAGG_CACHE cache;
        BK_MUSIG_SECNONCE secnonces[3];
        BK_MUSIG_PUBNONCE pubnonces[3];
        const BK_MUSIG_PUBNONCE *pn_ptrs[3];
        BK_MUSIG_AGGNONCE aggnonce;
        BK_MUSIG_SESSION session;
        BK_MUSIG_PARTIAL_SIG psigs[3];
        const BK_MUSIG_PARTIAL_SIG *psig_ptrs[3];
        unsigned char sks[3][BK_L];
        unsigned char sig[2 * BK_L];
        unsigned int i;

        for (i = 0; i < n_signers; i++) {
            if (dup_key && i == 1) {
                memcpy(sks[1], sks[0], BK_L);
            } else {
                memcpy(sks[i], base + (i % 2) * BK_L, BK_L);
                if (i == 2) {
                    sks[2][BK_L - 1] ^= 0x55;
                }
            }
            sks[i][0] &= 0x3f;
            if (!BK_FN(ec_seckey_verify)(ctx, sks[i])) {
                sks[i][BK_L - 1] |= 1;
            }
            FUZZ_CHECK(BK_FN(keypair_create)(ctx, &kps[i], sks[i]) == 1);
            FUZZ_CHECK(BK_FN(keypair_pub)(ctx, &pks[i], &kps[i]) == 1);
            pk_ptrs[i] = &pks[i];
        }

        if (!BK_FN(musig_pubkey_agg)(ctx, &agg_pk, &cache, pk_ptrs, n_signers)) {
            return 0;
        }
        if (do_tweak) {
            unsigned char tw[BK_L];
            memcpy(tw, base + 2 * BK_L, BK_L);
            tw[0] &= 0x3f;
            if (BK_FN(ec_seckey_verify)(ctx, tw)) {
                if (!BK_FN(musig_pubkey_ec_tweak_add)(ctx, &agg_pk, &cache, tw)) {
                    return 0;
                }
            }
        }

        for (i = 0; i < n_signers; i++) {
            unsigned char secrand[BK_L];
            unsigned char pn_ser[2 * BK_L];
            memcpy(secrand, base + 3 * BK_L, BK_L);
            secrand[0] ^= (unsigned char)(i + 1);
            FUZZ_CHECK(BK_FN(musig_nonce_gen)(ctx, &secnonces[i], &pubnonces[i], secrand,
                                              sks[i], &pks[i], msg32, &cache, NULL) == 1);
            FUZZ_CHECK(BK_FN(musig_pubnonce_serialize)(ctx, pn_ser, &pubnonces[i]) == 1);
            FUZZ_CHECK(BK_FN(musig_pubnonce_parse)(ctx, &pubnonces[i], pn_ser) == 1);
            pn_ptrs[i] = &pubnonces[i];
        }

        FUZZ_CHECK(BK_FN(musig_nonce_agg)(ctx, &aggnonce, pn_ptrs, n_signers) == 1);
        {
            unsigned char an_ser[2 * BK_L];
            FUZZ_CHECK(BK_FN(musig_aggnonce_serialize)(ctx, an_ser, &aggnonce) == 1);
            FUZZ_CHECK(BK_FN(musig_aggnonce_parse)(ctx, &aggnonce, an_ser) == 1);
        }
        FUZZ_CHECK(BK_FN(musig_nonce_process)(ctx, &session, &aggnonce, msg32, &cache) == 1);

        for (i = 0; i < n_signers; i++) {
            unsigned char ps_ser[BK_L];
            FUZZ_CHECK(BK_FN(musig_partial_sign)(ctx, &psigs[i], &secnonces[i], &kps[i], &cache, &session) == 1);
            FUZZ_CHECK(BK_FN(musig_partial_sig_serialize)(ctx, ps_ser, &psigs[i]) == 1);
            FUZZ_CHECK(BK_FN(musig_partial_sig_parse)(ctx, &psigs[i], ps_ser) == 1);
            FUZZ_CHECK(BK_FN(musig_partial_sig_verify)(ctx, &psigs[i], &pubnonces[i], &pks[i], &cache, &session) == 1);
            psig_ptrs[i] = &psigs[i];
        }

        FUZZ_CHECK(BK_FN(musig_partial_sig_agg)(ctx, sig, &session, psig_ptrs, n_signers) == 1);
        FUZZ_CHECK(BK_FN(schnorrsig_verify)(ctx, sig, msg32, 32, &agg_pk) == 1);
    }

    return 0;
}
