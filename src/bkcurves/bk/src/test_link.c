/* Headers-only link test verifying that libbk383 and libbk511 static archives
 * co-link cleanly with zero symbol collisions across core and all enabled
 * optional modules, and that all public headers compile standalone in strict
 * C89 and C++ alongside secp256k1.h. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "secp256k1.h"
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

#define DEFINE_CURVE_LINK_CHECK(PFX, UPFX, L) \
static int check_##PFX(void) { \
    unsigned char sk[L], sk2[L], msg[L], msg32[32], aux32[32]; \
    PFX##_context *ctx = NULL; \
    PFX##_context *pctx = NULL; \
    void *prebuf = NULL; \
    size_t presz; \
    PFX##_pubkey pk, pk2; \
    PFX##_ecdsa_signature sig; \
    int ok = 0; \
    size_t i; \
    for (i = 0; i < L; i++) { \
        sk[i] = (unsigned char)(i * 13 + 5); \
        sk2[i] = (unsigned char)(i * 17 + 9); \
        msg[i] = (unsigned char)(i * 23 + 11); \
    } \
    sk[0] &= 0x3f; \
    sk2[0] &= 0x3f; \
    for (i = 0; i < 32; i++) { \
        msg32[i] = (unsigned char)(i * 7 + 3); \
        aux32[i] = (unsigned char)(i * 19 + 1); \
    } \
    PFX##_selftest(); \
    ctx = PFX##_context_create(UPFX##_CONTEXT_NONE); \
    if (ctx == NULL) goto done; \
    /* Preallocated module (always built into core archive). */ \
    presz = PFX##_context_preallocated_size(UPFX##_CONTEXT_NONE); \
    prebuf = malloc(presz); \
    if (prebuf == NULL) goto done; \
    pctx = PFX##_context_preallocated_create(prebuf, UPFX##_CONTEXT_NONE); \
    if (pctx == NULL) goto done; \
    /* Core keys + ECDSA. */ \
    if (!PFX##_ec_pubkey_create(pctx, &pk, sk) || \
        !PFX##_ec_pubkey_create(ctx, &pk2, sk2) || \
        !PFX##_ecdsa_sign(ctx, &sig, msg, sk, NULL, NULL) || \
        !PFX##_ecdsa_verify(pctx, &sig, msg, &pk)) { \
        goto done; \
    } \
    /* Optional modules (exercised whenever compiled into the archive). */ \
    do { \
        (void)pk2; (void)msg32; (void)aux32; \
    } while (0); \
    ok = 1; \
done: \
    if (pctx != NULL) PFX##_context_preallocated_destroy(pctx); \
    free(prebuf); \
    if (ctx != NULL) PFX##_context_destroy(ctx); \
    return ok; \
}

DEFINE_CURVE_LINK_CHECK(bk383, BK383, 48)
DEFINE_CURVE_LINK_CHECK(bk511, BK511, 64)

static int check_optional_modules_383(void) {
    unsigned char sk[48], sk2[48], msg[48], msg32[32], aux32[32];
    bk383_context *ctx;
    bk383_pubkey pk, pk2;
    size_t i;
    int ok = 0;

    for (i = 0; i < 48; i++) {
        sk[i] = (unsigned char)(i * 13 + 5);
        sk2[i] = (unsigned char)(i * 17 + 9);
        msg[i] = (unsigned char)(i * 23 + 11);
    }
    sk[0] &= 0x3f;
    sk2[0] &= 0x3f;
    for (i = 0; i < 32; i++) {
        msg32[i] = (unsigned char)(i * 7 + 3);
        aux32[i] = (unsigned char)(i * 19 + 1);
    }

    ctx = bk383_context_create(BK383_CONTEXT_NONE);
    if (ctx == NULL) return 0;
    if (!bk383_ec_pubkey_create(ctx, &pk, sk) ||
        !bk383_ec_pubkey_create(ctx, &pk2, sk2)) {
        goto done;
    }
    (void)msg; (void)msg32; (void)aux32;

#ifdef ENABLE_MODULE_ECDH
    {
        unsigned char sec[32];
        if (!bk383_ecdh(ctx, sec, &pk2, sk, NULL, NULL)) goto done;
    }
#endif
#ifdef ENABLE_MODULE_RECOVERY
    {
        bk383_ecdsa_recoverable_signature rsig;
        bk383_pubkey rec_pk;
        if (!bk383_ecdsa_sign_recoverable(ctx, &rsig, msg, sk, NULL, NULL) ||
            !bk383_ecdsa_recover(ctx, &rec_pk, &rsig, msg) ||
            bk383_ec_pubkey_cmp(ctx, &rec_pk, &pk) != 0) {
            goto done;
        }
    }
#endif
#ifdef ENABLE_MODULE_EXTRAKEYS
    {
        bk383_keypair kp;
        bk383_pubkey kpk;
        if (!bk383_keypair_create(ctx, &kp, sk) ||
            !bk383_keypair_pub(ctx, &kpk, &kp) ||
            bk383_ec_pubkey_cmp(ctx, &kpk, &pk) != 0) {
            goto done;
        }
#ifdef ENABLE_MODULE_SCHNORRSIG
        {
            unsigned char ssig[96];
            if (!bk383_schnorrsig_sign32(ctx, ssig, msg32, &kp, aux32) ||
                !bk383_schnorrsig_verify(ctx, ssig, msg32, 32, &kpk)) {
                goto done;
            }
        }
#endif
#ifdef ENABLE_MODULE_MUSIG
        {
            const bk383_pubkey *pks[2];
            bk383_pubkey agg_pk;
            bk383_musig_keyagg_cache cache;
            bk383_musig_secnonce sn[2];
            bk383_musig_pubnonce pn[2];
            const bk383_musig_pubnonce *pns[2];
            bk383_musig_aggnonce an;
            bk383_musig_session sess;
            bk383_musig_partial_sig ps[2];
            const bk383_musig_partial_sig *pss[2];
            bk383_keypair kp2;
            unsigned char msig[96];
            if (!bk383_keypair_create(ctx, &kp2, sk2)) goto done;
            pks[0] = &pk; pks[1] = &pk2;
            pns[0] = &pn[0]; pns[1] = &pn[1];
            pss[0] = &ps[0]; pss[1] = &ps[1];
            if (!bk383_musig_pubkey_agg(ctx, &agg_pk, &cache, pks, 2) ||
                !bk383_musig_nonce_gen_counter(ctx, &sn[0], &pn[0], 1, &kp, msg32, &cache, NULL) ||
                !bk383_musig_nonce_gen_counter(ctx, &sn[1], &pn[1], 2, &kp2, msg32, &cache, NULL) ||
                !bk383_musig_nonce_agg(ctx, &an, pns, 2) ||
                !bk383_musig_nonce_process(ctx, &sess, &an, msg32, &cache) ||
                !bk383_musig_partial_sign(ctx, &ps[0], &sn[0], &kp, &cache, &sess) ||
                !bk383_musig_partial_sign(ctx, &ps[1], &sn[1], &kp2, &cache, &sess) ||
                !bk383_musig_partial_sig_verify(ctx, &ps[0], &pn[0], &pk, &cache, &sess) ||
                !bk383_musig_partial_sig_agg(ctx, msig, &sess, pss, 2) ||
                !bk383_schnorrsig_verify(ctx, msig, msg32, 32, &agg_pk)) {
                goto done;
            }
        }
#endif
    }
#endif
#ifdef ENABLE_MODULE_ELLSWIFT
    {
        unsigned char ell_a[96], ell_b[96], sec_a[32], sec_b[32];
        bk383_pubkey dec;
        if (!bk383_ellswift_create(ctx, ell_a, sk, aux32) ||
            !bk383_ellswift_create(ctx, ell_b, sk2, msg32) ||
            !bk383_ellswift_decode(ctx, &dec, ell_a) ||
            bk383_ec_pubkey_cmp(ctx, &dec, &pk) != 0 ||
            !bk383_ellswift_xdh(ctx, sec_a, ell_a, ell_b, sk, 0, bk383_ellswift_xdh_hash_function_bip324, NULL) ||
            !bk383_ellswift_xdh(ctx, sec_b, ell_a, ell_b, sk2, 1, bk383_ellswift_xdh_hash_function_bip324, NULL) ||
            memcmp(sec_a, sec_b, 32) != 0) {
            goto done;
        }
    }
#endif
#ifdef ENABLE_MODULE_SILENTPAYMENTS
    {
        unsigned char op36[36];
        bk383_silentpayments_recipient rec;
        const bk383_silentpayments_recipient *recs[1];
        bk383_pubkey out, *outs[1];
        const unsigned char *sks[1];
        const bk383_pubkey *prevs[1], *txo[1];
        bk383_silentpayments_prevouts_summary sum;
        bk383_silentpayments_found_output fo, *fos[1];
        uint32_t nf = 0;
        memset(op36, 0x42, sizeof(op36));
        rec.scan_pubkey = pk2; rec.spend_pubkey = pk; rec.index = 0;
        recs[0] = &rec; outs[0] = &out; sks[0] = sk; prevs[0] = &pk; fos[0] = &fo;
        if (!bk383_silentpayments_sender_create_outputs(ctx, outs, recs, 1, op36, NULL, 0, sks, 1) ||
            !bk383_silentpayments_recipient_prevouts_summary_create(ctx, &sum, op36, prevs, 1)) {
            goto done;
        }
        txo[0] = &out;
        if (!bk383_silentpayments_recipient_scan_outputs(ctx, fos, &nf, txo, 1, sk2, &sum, &pk, NULL, NULL) ||
            nf != 1) {
            goto done;
        }
    }
#endif
    ok = 1;
done:
    bk383_context_destroy(ctx);
    return ok;
}

static int check_optional_modules_511(void) {
    unsigned char sk[64], sk2[64], msg[64], msg32[32], aux32[32];
    bk511_context *ctx;
    bk511_pubkey pk, pk2;
    size_t i;
    int ok = 0;

    for (i = 0; i < 64; i++) {
        sk[i] = (unsigned char)(i * 13 + 5);
        sk2[i] = (unsigned char)(i * 17 + 9);
        msg[i] = (unsigned char)(i * 23 + 11);
    }
    sk[0] &= 0x3f;
    sk2[0] &= 0x3f;
    for (i = 0; i < 32; i++) {
        msg32[i] = (unsigned char)(i * 7 + 3);
        aux32[i] = (unsigned char)(i * 19 + 1);
    }

    ctx = bk511_context_create(BK511_CONTEXT_NONE);
    if (ctx == NULL) return 0;
    if (!bk511_ec_pubkey_create(ctx, &pk, sk) ||
        !bk511_ec_pubkey_create(ctx, &pk2, sk2)) {
        goto done;
    }
    (void)msg; (void)msg32; (void)aux32;

#ifdef ENABLE_MODULE_ECDH
    {
        unsigned char sec[32];
        if (!bk511_ecdh(ctx, sec, &pk2, sk, NULL, NULL)) goto done;
    }
#endif
#ifdef ENABLE_MODULE_RECOVERY
    {
        bk511_ecdsa_recoverable_signature rsig;
        bk511_pubkey rec_pk;
        if (!bk511_ecdsa_sign_recoverable(ctx, &rsig, msg, sk, NULL, NULL) ||
            !bk511_ecdsa_recover(ctx, &rec_pk, &rsig, msg) ||
            bk511_ec_pubkey_cmp(ctx, &rec_pk, &pk) != 0) {
            goto done;
        }
    }
#endif
#ifdef ENABLE_MODULE_EXTRAKEYS
    {
        bk511_keypair kp;
        bk511_pubkey kpk;
        if (!bk511_keypair_create(ctx, &kp, sk) ||
            !bk511_keypair_pub(ctx, &kpk, &kp) ||
            bk511_ec_pubkey_cmp(ctx, &kpk, &pk) != 0) {
            goto done;
        }
#ifdef ENABLE_MODULE_SCHNORRSIG
        {
            unsigned char ssig[128];
            if (!bk511_schnorrsig_sign32(ctx, ssig, msg32, &kp, aux32) ||
                !bk511_schnorrsig_verify(ctx, ssig, msg32, 32, &kpk)) {
                goto done;
            }
        }
#endif
#ifdef ENABLE_MODULE_MUSIG
        {
            const bk511_pubkey *pks[2];
            bk511_pubkey agg_pk;
            bk511_musig_keyagg_cache cache;
            bk511_musig_secnonce sn[2];
            bk511_musig_pubnonce pn[2];
            const bk511_musig_pubnonce *pns[2];
            bk511_musig_aggnonce an;
            bk511_musig_session sess;
            bk511_musig_partial_sig ps[2];
            const bk511_musig_partial_sig *pss[2];
            bk511_keypair kp2;
            unsigned char msig[128];
            if (!bk511_keypair_create(ctx, &kp2, sk2)) goto done;
            pks[0] = &pk; pks[1] = &pk2;
            pns[0] = &pn[0]; pns[1] = &pn[1];
            pss[0] = &ps[0]; pss[1] = &ps[1];
            if (!bk511_musig_pubkey_agg(ctx, &agg_pk, &cache, pks, 2) ||
                !bk511_musig_nonce_gen_counter(ctx, &sn[0], &pn[0], 1, &kp, msg32, &cache, NULL) ||
                !bk511_musig_nonce_gen_counter(ctx, &sn[1], &pn[1], 2, &kp2, msg32, &cache, NULL) ||
                !bk511_musig_nonce_agg(ctx, &an, pns, 2) ||
                !bk511_musig_nonce_process(ctx, &sess, &an, msg32, &cache) ||
                !bk511_musig_partial_sign(ctx, &ps[0], &sn[0], &kp, &cache, &sess) ||
                !bk511_musig_partial_sign(ctx, &ps[1], &sn[1], &kp2, &cache, &sess) ||
                !bk511_musig_partial_sig_verify(ctx, &ps[0], &pn[0], &pk, &cache, &sess) ||
                !bk511_musig_partial_sig_agg(ctx, msig, &sess, pss, 2) ||
                !bk511_schnorrsig_verify(ctx, msig, msg32, 32, &agg_pk)) {
                goto done;
            }
        }
#endif
    }
#endif
#ifdef ENABLE_MODULE_ELLSWIFT
    {
        unsigned char ell_a[128], ell_b[128], sec_a[32], sec_b[32];
        bk511_pubkey dec;
        if (!bk511_ellswift_create(ctx, ell_a, sk, aux32) ||
            !bk511_ellswift_create(ctx, ell_b, sk2, msg32) ||
            !bk511_ellswift_decode(ctx, &dec, ell_a) ||
            bk511_ec_pubkey_cmp(ctx, &dec, &pk) != 0 ||
            !bk511_ellswift_xdh(ctx, sec_a, ell_a, ell_b, sk, 0, bk511_ellswift_xdh_hash_function_bip324, NULL) ||
            !bk511_ellswift_xdh(ctx, sec_b, ell_a, ell_b, sk2, 1, bk511_ellswift_xdh_hash_function_bip324, NULL) ||
            memcmp(sec_a, sec_b, 32) != 0) {
            goto done;
        }
    }
#endif
#ifdef ENABLE_MODULE_SILENTPAYMENTS
    {
        unsigned char op36[36];
        bk511_silentpayments_recipient rec;
        const bk511_silentpayments_recipient *recs[1];
        bk511_pubkey out, *outs[1];
        const unsigned char *sks[1];
        const bk511_pubkey *prevs[1], *txo[1];
        bk511_silentpayments_prevouts_summary sum;
        bk511_silentpayments_found_output fo, *fos[1];
        uint32_t nf = 0;
        memset(op36, 0x42, sizeof(op36));
        rec.scan_pubkey = pk2; rec.spend_pubkey = pk; rec.index = 0;
        recs[0] = &rec; outs[0] = &out; sks[0] = sk; prevs[0] = &pk; fos[0] = &fo;
        if (!bk511_silentpayments_sender_create_outputs(ctx, outs, recs, 1, op36, NULL, 0, sks, 1) ||
            !bk511_silentpayments_recipient_prevouts_summary_create(ctx, &sum, op36, prevs, 1)) {
            goto done;
        }
        txo[0] = &out;
        if (!bk511_silentpayments_recipient_scan_outputs(ctx, fos, &nf, txo, 1, sk2, &sum, &pk, NULL, NULL) ||
            nf != 1) {
            goto done;
        }
    }
#endif
    ok = 1;
done:
    bk511_context_destroy(ctx);
    return ok;
}

int main(void) {
#ifdef TEST_LINK_SECP256K1
    secp256k1_selftest();
#endif
    if (!check_bk383() || !check_optional_modules_383()) {
        fprintf(stderr, "test_link: bk383 archive check failed\n");
        return 1;
    }
    if (!check_bk511() || !check_optional_modules_511()) {
        fprintf(stderr, "test_link: bk511 archive check failed\n");
        return 1;
    }
    printf("test_link: bk383 + bk511 static archive link test passed\n");
    return 0;
}
