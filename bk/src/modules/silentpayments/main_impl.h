/***********************************************************************
 * Copyright (c) 2024-2026 The Bitcoin Core developers                 *
 * Copyright (c) 2026 libbkcurves contributors                         *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef BK_MODULE_SILENTPAYMENTS_MAIN_H
#define BK_MODULE_SILENTPAYMENTS_MAIN_H

#if BK_CURVE == 383
#include "../../../include/bk383_silentpayments.h"
#define BK_SP_RECIPIENT_GROUP_LIMIT BK383_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT
#define BK_SP_RECIPIENT             bk383_silentpayments_recipient
#define BK_SP_LABEL                 bk383_silentpayments_label
#define BK_SP_PREVOUTS_SUMMARY      bk383_silentpayments_prevouts_summary
#define BK_SP_LABEL_LOOKUP          bk383_silentpayments_label_lookup
#define BK_SP_FOUND_OUTPUT          bk383_silentpayments_found_output
#define BK_SP_MAGIC_PREFIX_0        0xb3
#define BK_SP_MAGIC_PREFIX_1        0x83
#elif BK_CURVE == 511
#include "../../../include/bk511_silentpayments.h"
#define BK_SP_RECIPIENT_GROUP_LIMIT BK511_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT
#define BK_SP_RECIPIENT             bk511_silentpayments_recipient
#define BK_SP_LABEL                 bk511_silentpayments_label
#define BK_SP_PREVOUTS_SUMMARY      bk511_silentpayments_prevouts_summary
#define BK_SP_LABEL_LOOKUP          bk511_silentpayments_label_lookup
#define BK_SP_FOUND_OUTPUT          bk511_silentpayments_found_output
#define BK_SP_MAGIC_PREFIX_0        0xb5
#define BK_SP_MAGIC_PREFIX_1        0x11
#else
#error "silentpayments requires BK_CURVE 383 or 511"
#endif

static const unsigned char bk_sp_prevouts_summary_magic[4] = {
    BK_SP_MAGIC_PREFIX_0, BK_SP_MAGIC_PREFIX_1, 0xd3, 0x5e
};
static const unsigned char bk_sp_label_magic[4] = {
    BK_SP_MAGIC_PREFIX_0, BK_SP_MAGIC_PREFIX_1, 0x44, 0xba
};

static const unsigned char bk_sp_inputs_tag[] = BK_NAME "/SilentPayments/Inputs";
static const unsigned char bk_sp_sharedsecret_tag[] = BK_NAME "/SilentPayments/SharedSecret";
static const unsigned char bk_sp_label_tag[] = BK_NAME "/SilentPayments/Label";

/** Sort an array of Silent Payments recipients by scan pubkey, breaking ties
 *  by the recipient's original index so within each scan pubkey group the
 *  spend pubkeys retain their input order. */
static int bk_sp_recipient_sort_cmp(const void *pk1, const void *pk2, void *ctx) {
    const BK_SP_RECIPIENT *r1 = *(const BK_SP_RECIPIENT * const *)pk1;
    const BK_SP_RECIPIENT *r2 = *(const BK_SP_RECIPIENT * const *)pk2;
    const int ret = BK_FN(ec_pubkey_cmp)((const BK_CONTEXT *)ctx, &r1->scan_pubkey, &r2->scan_pubkey);
    if (ret != 0) {
        return ret;
    }
    return (r1->index > r2->index) - (r1->index < r2->index);
}

static void bk_sp_recipient_sort(const BK_CONTEXT *ctx, const BK_SP_RECIPIENT **recipients, size_t n_recipients) {
    /* Suppress wrong warning (fixed in MSVC 19.33) */
    #if defined(_MSC_VER) && (_MSC_VER < 1933)
    #pragma warning(push)
    #pragma warning(disable: 4090)
    #endif

    secp256k1_hsort(recipients, n_recipients, sizeof(*recipients), bk_sp_recipient_sort_cmp, (void *)ctx);

    #if defined(_MSC_VER) && (_MSC_VER < 1933)
    #pragma warning(pop)
    #endif
}

/** Callers must ensure that pubkey_sum is not the point at infinity. */
static int bk_sp_calculate_input_hash_scalar(const secp256k1_hash_ctx *hash_ctx, secp256k1_scalar *input_hash_scalar, const unsigned char *outpoint_smallest36, secp256k1_ge *pubkey_sum) {
    unsigned char pubkey_sum_ser[BK_L];
    unsigned char input_hash[BK_L];
    const unsigned char *piece[2];
    size_t len[2];
    int overflow;

    STATIC_ASSERT(BK_SC_BITS == 8 * BK_L - 1);
    secp256k1_eckey_pubkey_serialize_compressed(pubkey_sum, pubkey_sum_ser);
    piece[0] = outpoint_smallest36; len[0] = 36;
    piece[1] = pubkey_sum_ser;      len[1] = BK_L;
    bk_hash_wide(hash_ctx, input_hash, bk_sp_inputs_tag, sizeof(bk_sp_inputs_tag) - 1,
                 piece, len, 2);
    input_hash[0] &= 0x7f;

    /* Reject 0 or >= n (same rejection rule as BIP 352, adapted to full xy keys
     * and L-byte paired tagged hashes).
     * Both curves have n = 2^(8*BK_L - 1) - O(2^(4*BK_L)), so the rejection
     * probability (2^(8*BK_L - 1) - n) / 2^(8*BK_L - 1) is < 2^-190 (bk383)
     * and < 2^-254 (bk511). */
    secp256k1_scalar_set_bytes(input_hash_scalar, input_hash, &overflow);
    return (!secp256k1_scalar_is_zero(input_hash_scalar)) & (!overflow);
}

/** Compute compressed BK_L-byte ECDH shared secret in constant time. */
static void bk_sp_create_shared_secret(unsigned char *shared_secret, const secp256k1_ge *public_component, const secp256k1_scalar *secret_component) {
    secp256k1_gej ss_j;
    secp256k1_ge ss;

    VERIFY_CHECK(!secp256k1_ge_is_infinity(public_component));
    VERIFY_CHECK(!secp256k1_scalar_is_zero(secret_component));

    secp256k1_ecmult_const(&ss_j, public_component, secret_component);
    secp256k1_ge_set_gej(&ss, &ss_j);

    /* Serialize compressed point in constant time: bit 7 of byte 0 carries
     * y-parity because p < 2^(8*BK_L - 1). */
    secp256k1_fe_normalize(&ss.x);
    secp256k1_fe_normalize(&ss.y);
    secp256k1_fe_get_bytes(shared_secret, &ss.x);
    shared_secret[0] |= (unsigned char)(secp256k1_fe_is_odd(&ss.y) << 7);

    secp256k1_ge_clear(&ss);
    secp256k1_gej_clear(&ss_j);
}

static int bk_sp_create_output_tweak(const BK_CONTEXT *ctx, secp256k1_scalar *t_k_scalar, const unsigned char *shared_secret, uint32_t k) {
    const secp256k1_hash_ctx *hash_ctx = secp256k1_get_hash_context(ctx);
    unsigned char hash_ser[BK_L];
    unsigned char k_serialized[4];
    const unsigned char *piece[2];
    size_t len[2];
    int overflow;

    STATIC_ASSERT(BK_SC_BITS == 8 * BK_L - 1);
    secp256k1_write_be32(k_serialized, k);
    piece[0] = shared_secret; len[0] = BK_L;
    piece[1] = k_serialized;  len[1] = sizeof(k_serialized);
    bk_hash_wide(hash_ctx, hash_ser, bk_sp_sharedsecret_tag, sizeof(bk_sp_sharedsecret_tag) - 1,
                 piece, len, 2);
    hash_ser[0] &= 0x7f;

    /* Declassify all of hash_ser (t_k) because it is immediately consumed by
     * variable-time secp256k1_eckey_pubkey_tweak_add (matching upstream):
     * on the sender side it derives on-chain output pubkeys, and on the
     * scanner side the caller branches when a payment is found. */
    secp256k1_declassify(ctx, hash_ser, sizeof(hash_ser));

    secp256k1_scalar_set_bytes(t_k_scalar, hash_ser, &overflow);
    secp256k1_memclear_explicit(hash_ser, sizeof(hash_ser));
    return (!secp256k1_scalar_is_zero(t_k_scalar)) & (!overflow);
}

static int bk_sp_create_output_pubkey(const BK_CONTEXT *ctx, BK_PUBKEY *output_pubkey, const unsigned char *shared_secret, const BK_PUBKEY *spend_pubkey, uint32_t k) {
    secp256k1_ge output_ge;
    secp256k1_scalar t_k_scalar;

    if (!bk_sp_create_output_tweak(ctx, &t_k_scalar, shared_secret, k)) {
        secp256k1_scalar_clear(&t_k_scalar);
        return 0;
    }
    if (!secp256k1_pubkey_load(ctx, &output_ge, spend_pubkey)) {
        secp256k1_scalar_clear(&t_k_scalar);
        secp256k1_ge_clear(&output_ge);
        return 0;
    }
    if (!secp256k1_eckey_pubkey_tweak_add(&output_ge, &t_k_scalar)) {
        secp256k1_scalar_clear(&t_k_scalar);
        secp256k1_ge_clear(&output_ge);
        return 0;
    }
    /* Full (x, y) public key: no even-y negation. */
    secp256k1_pubkey_save(output_pubkey, &output_ge);
    secp256k1_scalar_clear(&t_k_scalar);
    secp256k1_ge_clear(&output_ge);
    return 1;
}

static void bk_sp_clear_generated_outputs(BK_PUBKEY **generated_outputs, size_t n_recipients) {
    size_t i;
    for (i = 0; i < n_recipients; i++) {
        memset(generated_outputs[i], 0, sizeof(*generated_outputs[i]));
    }
}

/* Restore recipients[] to its original index order in O(n) time and O(1) space.
 * Requires {recipients[i]->index} to be a permutation of 0..n_recipients-1. */
static void bk_sp_recipient_restore_order(const BK_SP_RECIPIENT **recipients, size_t n_recipients) {
    size_t i;
    for (i = 0; i < n_recipients; i++) {
        while (recipients[i]->index != i) {
            size_t target = recipients[i]->index;
            const BK_SP_RECIPIENT *tmp;
            VERIFY_CHECK(target < n_recipients);
            tmp = recipients[target];
            recipients[target] = recipients[i];
            recipients[i] = tmp;
        }
    }
}

int BK_FN(silentpayments_sender_create_outputs)(
    const BK_CONTEXT *ctx,
    BK_PUBKEY **generated_outputs,
    const BK_SP_RECIPIENT **recipients,
    size_t n_recipients,
    const unsigned char *outpoint_smallest36,
    const BK_KEYPAIR * const *keypairs,
    size_t n_keypairs,
    const unsigned char * const *seckeys,
    size_t n_seckeys
) {
    size_t i;
    uint32_t k;
    secp256k1_scalar seckey_sum_scalar, addend, input_hash_scalar;
    secp256k1_ge prevouts_pubkey_sum_ge, tmp_ge;
    unsigned char shared_secret[BK_L];
    BK_PUBKEY current_scan_pubkey;
    int ret, sum_is_zero;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(generated_outputs != NULL);
    ARG_CHECK(recipients != NULL);
    ARG_CHECK(n_recipients > 0);
    for (i = 0; i < n_recipients; i++) {
        ARG_CHECK(generated_outputs[i] != NULL);
        memset(generated_outputs[i], 0, sizeof(*generated_outputs[i]));
    }
    ARG_CHECK(outpoint_smallest36 != NULL);
    ARG_CHECK((n_seckeys > 0) || (n_keypairs > 0));
    if (n_keypairs > 0) {
        ARG_CHECK(keypairs != NULL);
        for (i = 0; i < n_keypairs; i++) {
            ARG_CHECK(keypairs[i] != NULL);
        }
    }
    if (n_seckeys > 0) {
        ARG_CHECK(seckeys != NULL);
        for (i = 0; i < n_seckeys; i++) {
            ARG_CHECK(seckeys[i] != NULL);
        }
    }
    /* Validate all recipient entries and their scan/spend pubkeys up front
     * before sorting so invalid pubkeys trigger illegal_callback exactly once
     * regardless of heapsort comparison order. */
    for (i = 0; i < n_recipients; i++) {
        ARG_CHECK(recipients[i] != NULL);
        ARG_CHECK(recipients[i]->index == i);
        if (!secp256k1_pubkey_load(ctx, &tmp_ge, &recipients[i]->scan_pubkey)) {
            return 0;
        }
        if (!secp256k1_pubkey_load(ctx, &tmp_ge, &recipients[i]->spend_pubkey)) {
            return 0;
        }
    }

    seckey_sum_scalar = secp256k1_scalar_zero;
    for (i = 0; i < n_seckeys; i++) {
        ret = secp256k1_scalar_set_bytes_seckey(&addend, seckeys[i]);
        secp256k1_declassify(ctx, &ret, sizeof(ret));
        if (!ret) {
            secp256k1_scalar_clear(&addend);
            secp256k1_scalar_clear(&seckey_sum_scalar);
            return 0;
        }
        secp256k1_scalar_add(&seckey_sum_scalar, &seckey_sum_scalar, &addend);
    }
    /* Full (x, y) keypairs do not negate odd-y keys: keypair pubkey == sk * G. */
    for (i = 0; i < n_keypairs; i++) {
        secp256k1_ge addend_point;
        ret = secp256k1_keypair_load(ctx, &addend, &addend_point, keypairs[i]);
        secp256k1_declassify(ctx, &ret, sizeof(ret));
        if (!ret) {
            secp256k1_scalar_clear(&addend);
            secp256k1_scalar_clear(&seckey_sum_scalar);
            return 0;
        }
        secp256k1_scalar_add(&seckey_sum_scalar, &seckey_sum_scalar, &addend);
    }

    sum_is_zero = secp256k1_scalar_is_zero(&seckey_sum_scalar);
    secp256k1_declassify(ctx, &sum_is_zero, sizeof(sum_is_zero));
    secp256k1_scalar_clear(&addend);
    if (sum_is_zero) {
        secp256k1_scalar_clear(&seckey_sum_scalar);
        return 0;
    }

    secp256k1_ecmult_gen_ge(&ctx->ecmult_gen_ctx, &prevouts_pubkey_sum_ge, &seckey_sum_scalar);
    secp256k1_declassify(ctx, &prevouts_pubkey_sum_ge, sizeof(prevouts_pubkey_sum_ge));

    if (!bk_sp_calculate_input_hash_scalar(secp256k1_get_hash_context(ctx), &input_hash_scalar, outpoint_smallest36, &prevouts_pubkey_sum_ge)) {
        secp256k1_scalar_clear(&seckey_sum_scalar);
        return 0;
    }
    secp256k1_scalar_mul(&seckey_sum_scalar, &seckey_sum_scalar, &input_hash_scalar);

    bk_sp_recipient_sort(ctx, recipients, n_recipients);
    current_scan_pubkey = recipients[0]->scan_pubkey;
    k = 0;
    for (i = 0; i < n_recipients; i++) {
        if ((i == 0) || (BK_FN(ec_pubkey_cmp)(ctx, &current_scan_pubkey, &recipients[i]->scan_pubkey) != 0)) {
            secp256k1_ge pk;
            if (!secp256k1_pubkey_load(ctx, &pk, &recipients[i]->scan_pubkey)) {
                secp256k1_scalar_clear(&seckey_sum_scalar);
                secp256k1_memclear_explicit(shared_secret, sizeof(shared_secret));
                bk_sp_recipient_restore_order(recipients, n_recipients);
                bk_sp_clear_generated_outputs(generated_outputs, n_recipients);
                return 0;
            }
            bk_sp_create_shared_secret(shared_secret, &pk, &seckey_sum_scalar);
            k = 0;
        }
        if (k >= BK_SP_RECIPIENT_GROUP_LIMIT) {
            secp256k1_scalar_clear(&seckey_sum_scalar);
            secp256k1_memclear_explicit(shared_secret, sizeof(shared_secret));
            bk_sp_recipient_restore_order(recipients, n_recipients);
            bk_sp_clear_generated_outputs(generated_outputs, n_recipients);
            return 0;
        }
        if (!bk_sp_create_output_pubkey(ctx, generated_outputs[recipients[i]->index], shared_secret, &recipients[i]->spend_pubkey, k)) {
            secp256k1_scalar_clear(&seckey_sum_scalar);
            secp256k1_memclear_explicit(shared_secret, sizeof(shared_secret));
            bk_sp_recipient_restore_order(recipients, n_recipients);
            bk_sp_clear_generated_outputs(generated_outputs, n_recipients);
            return 0;
        }
        current_scan_pubkey = recipients[i]->scan_pubkey;
        k++;
    }
    bk_sp_recipient_restore_order(recipients, n_recipients);
    secp256k1_scalar_clear(&seckey_sum_scalar);
    secp256k1_memclear_explicit(shared_secret, sizeof(shared_secret));
    return 1;
}

/* Saves a non-infinity group element into a label (constant time). */
static void bk_sp_label_save(BK_SP_LABEL *label, const secp256k1_ge *ge) {
    STATIC_ASSERT(sizeof(label->data) == 4 + 2 * BK_L);
    memcpy(&label->data[0], bk_sp_label_magic, 4);
    secp256k1_ge_to_bytes(label->data + 4, ge);
}

/* Loads a group element from a label and checks it lies on the curve. */
static int bk_sp_label_load(const BK_CONTEXT *ctx, secp256k1_ge *ge, const BK_SP_LABEL *label) {
    STATIC_ASSERT(sizeof(label->data) == 4 + 2 * BK_L);
    ARG_CHECK(memcmp(&label->data[0], bk_sp_label_magic, 4) == 0);
    secp256k1_ge_from_bytes(ge, label->data + 4);
    ARG_CHECK(!secp256k1_fe_is_zero(&ge->x));
    ARG_CHECK(secp256k1_ge_is_valid_var(ge));
    return 1;
}

int BK_FN(silentpayments_recipient_label_parse)(const BK_CONTEXT *ctx, BK_SP_LABEL *label, const unsigned char *in) {
    secp256k1_ge ge;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(label != NULL);
    memset(label, 0, sizeof(*label));
    ARG_CHECK(in != NULL);

    if (!secp256k1_eckey_pubkey_parse(&ge, in, BK_L)) {
        return 0;
    }

    bk_sp_label_save(label, &ge);
    return 1;
}

int BK_FN(silentpayments_recipient_label_serialize)(const BK_CONTEXT *ctx, unsigned char *out, const BK_SP_LABEL *label) {
    secp256k1_ge ge;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out != NULL);
    memset(out, 0, BK_L);
    ARG_CHECK(label != NULL);

    if (!bk_sp_label_load(ctx, &ge, label)) {
        return 0;
    }
    secp256k1_eckey_pubkey_serialize_compressed(&ge, out);
    return 1;
}

int BK_FN(silentpayments_recipient_label_create)(const BK_CONTEXT *ctx, BK_SP_LABEL *label, unsigned char *label_tweak, const unsigned char *scan_key, uint32_t m) {
    unsigned char m_serialized[4];
    const unsigned char *piece[2];
    size_t len[2];
    secp256k1_ge label_ge;
    secp256k1_scalar label_tweak_scalar;
    int ret;
    STATIC_ASSERT(BK_SC_BITS == 8 * BK_L - 1);

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(label != NULL);
    memset(label, 0, sizeof(*label));
    ARG_CHECK(label_tweak != NULL);
    memset(label_tweak, 0, BK_L);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(scan_key != NULL);

    ret = BK_FN(ec_seckey_verify)(ctx, scan_key);

    secp256k1_write_be32(m_serialized, m);
    piece[0] = scan_key;     len[0] = BK_L;
    piece[1] = m_serialized; len[1] = sizeof(m_serialized);
    bk_hash_wide(secp256k1_get_hash_context(ctx), label_tweak,
                 bk_sp_label_tag, sizeof(bk_sp_label_tag) - 1, piece, len, 2);
    label_tweak[0] &= 0x7f;

    ret &= secp256k1_ec_pubkey_create_helper(&ctx->ecmult_gen_ctx, &label_tweak_scalar, &label_ge, label_tweak);
    bk_sp_label_save(label, &label_ge);
    secp256k1_memczero(label, sizeof(*label), !ret);
    secp256k1_memczero(label_tweak, BK_L, !ret);

    secp256k1_scalar_clear(&label_tweak_scalar);
    secp256k1_ge_clear(&label_ge);
    secp256k1_memclear_explicit(m_serialized, sizeof(m_serialized));

    /* All secret-dependent work and conditional zeroing are finished;
     * declassify the public label and return status while keeping label_tweak
     * classified as secret spend-key material. */
    secp256k1_declassify(ctx, label, sizeof(*label));
    secp256k1_declassify(ctx, &ret, sizeof(ret));
    return ret;
}

int BK_FN(silentpayments_recipient_create_labeled_spend_pubkey)(const BK_CONTEXT *ctx, BK_PUBKEY *labeled_spend_pubkey, const BK_PUBKEY *unlabeled_spend_pubkey, const BK_SP_LABEL *label) {
    secp256k1_ge labeled_spend_pubkey_ge, label_addend;
    secp256k1_gej result_gej;
    secp256k1_ge result_ge;
    int ret;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(labeled_spend_pubkey != NULL);
    memset(labeled_spend_pubkey, 0, sizeof(*labeled_spend_pubkey));
    ARG_CHECK(unlabeled_spend_pubkey != NULL);
    ARG_CHECK(label != NULL);

    ret = secp256k1_pubkey_load(ctx, &labeled_spend_pubkey_ge, unlabeled_spend_pubkey);
    ret &= bk_sp_label_load(ctx, &label_addend, label);
    if (!ret) {
        return 0;
    }
    secp256k1_gej_set_ge(&result_gej, &labeled_spend_pubkey_ge);
    secp256k1_gej_add_ge_var(&result_gej, &result_gej, &label_addend, NULL);
    if (secp256k1_gej_is_infinity(&result_gej)) {
        return 0;
    }

    secp256k1_ge_set_gej_var(&result_ge, &result_gej);
    secp256k1_pubkey_save(labeled_spend_pubkey, &result_ge);

    return 1;
}

/* Prevouts summary layout (3*BK_L + 5 bytes):
 *   [magic: 4][reserved_combined: 1][prevouts_pubkey_sum: 2*BK_L][input_hash: BK_L]
 *
 * `reserved_combined` is always 0 (reserved for potential future light-client
 * combined-point mode, matching upstream libsecp256k1).
 */
int BK_FN(silentpayments_recipient_prevouts_summary_create)(
    const BK_CONTEXT *ctx,
    BK_SP_PREVOUTS_SUMMARY *prevouts_summary,
    const unsigned char *outpoint_smallest36,
    const BK_PUBKEY * const *pubkeys,
    size_t n_pubkeys
) {
    size_t i;
    secp256k1_ge prevouts_pubkey_sum_ge, addend;
    secp256k1_gej prevouts_pubkey_sum_gej;
    secp256k1_scalar input_hash_scalar;

    STATIC_ASSERT(sizeof(prevouts_summary->data) == 4 + 1 + 2 * BK_L + BK_L);

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(prevouts_summary != NULL);
    memset(prevouts_summary, 0, sizeof(*prevouts_summary));
    ARG_CHECK(outpoint_smallest36 != NULL);
    if (n_pubkeys > 0) {
        ARG_CHECK(pubkeys != NULL);
        for (i = 0; i < n_pubkeys; i++) {
            ARG_CHECK(pubkeys[i] != NULL);
        }
    }

    secp256k1_gej_set_infinity(&prevouts_pubkey_sum_gej);
    for (i = 0; i < n_pubkeys; i++) {
        if (!secp256k1_pubkey_load(ctx, &addend, pubkeys[i])) {
            return 0;
        }
        secp256k1_gej_add_ge_var(&prevouts_pubkey_sum_gej, &prevouts_pubkey_sum_gej, &addend, NULL);
    }
    if (secp256k1_gej_is_infinity(&prevouts_pubkey_sum_gej)) {
        return 0;
    }
    secp256k1_ge_set_gej_var(&prevouts_pubkey_sum_ge, &prevouts_pubkey_sum_gej);

    if (!bk_sp_calculate_input_hash_scalar(secp256k1_get_hash_context(ctx), &input_hash_scalar, outpoint_smallest36, &prevouts_pubkey_sum_ge)) {
        return 0;
    }
    memcpy(&prevouts_summary->data[0], bk_sp_prevouts_summary_magic, 4);
    prevouts_summary->data[4] = 0;
    secp256k1_ge_to_bytes(&prevouts_summary->data[5], &prevouts_pubkey_sum_ge);
    secp256k1_scalar_get_bytes(&prevouts_summary->data[5 + 2 * BK_L], &input_hash_scalar);
    return 1;
}

/* Batch Jacobian->affine conversion for label scanning via Montgomery's trick.
 * With full (x, y) outputs, each transaction output yields a single label
 * candidate (tx_output - unlabeled_output), avoiding y-parity ambiguity. */
enum { BK_SP_LABEL_BATCH_SIZE = 8 };

/* Check the label cache for each candidate in a batch.
 * Returns the first matching tx output index, or SIZE_MAX if none matches. */
static size_t bk_sp_check_label_batch(
    secp256k1_ge *label_ge,
    const unsigned char **label_tweak,
    const secp256k1_gej *label_candidates_gej,
    size_t n_batch,
    size_t j_start,
    BK_SP_LABEL_LOOKUP label_lookup,
    const void *label_context
) {
    secp256k1_ge label_candidates_ge[BK_SP_LABEL_BATCH_SIZE];
    unsigned char label_ser[BK_L];
    size_t i, j, found = SIZE_MAX;

    VERIFY_CHECK(n_batch > 0 && n_batch <= BK_SP_LABEL_BATCH_SIZE);
    *label_tweak = NULL;
    secp256k1_ge_set_all_gej_var(label_candidates_ge, label_candidates_gej, n_batch);
    for (i = 0; i < n_batch; i++) {
        /* Candidates are only collected when tx_output != unlabeled_output,
         * so tx_output - unlabeled_output cannot be infinity. */
        VERIFY_CHECK(!secp256k1_ge_is_infinity(&label_candidates_ge[i]));
        secp256k1_eckey_pubkey_serialize_compressed(&label_candidates_ge[i], label_ser);
        *label_tweak = label_lookup(label_ser, label_context);
        if (*label_tweak != NULL) {
            *label_ge = label_candidates_ge[i];
            found = j_start + i;
            break;
        }
    }
    secp256k1_memclear_explicit(label_ser, sizeof(label_ser));
    for (j = 0; j < n_batch; j++) {
        secp256k1_ge_clear(&label_candidates_ge[j]);
    }
    return found;
}

static void bk_sp_scan_iter_clear(
    secp256k1_scalar *t_k_scalar,
    BK_PUBKEY *unlabeled_output_pk,
    secp256k1_ge *unlabeled_output_ge,
    secp256k1_ge *unlabeled_output_negated_ge,
    secp256k1_ge *label_ge,
    secp256k1_gej label_candidates_gej[BK_SP_LABEL_BATCH_SIZE]
) {
    size_t i;
    secp256k1_scalar_clear(t_k_scalar);
    secp256k1_memclear_explicit(unlabeled_output_pk, sizeof(*unlabeled_output_pk));
    secp256k1_ge_clear(unlabeled_output_ge);
    secp256k1_ge_clear(unlabeled_output_negated_ge);
    secp256k1_ge_clear(label_ge);
    for (i = 0; i < BK_SP_LABEL_BATCH_SIZE; i++) {
        secp256k1_gej_clear(&label_candidates_gej[i]);
    }
}

static void bk_sp_clear_found_outputs(BK_SP_FOUND_OUTPUT **found_outputs, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        memset(found_outputs[i], 0, sizeof(*found_outputs[i]));
    }
}

int BK_FN(silentpayments_recipient_scan_outputs)(
    const BK_CONTEXT *ctx,
    BK_SP_FOUND_OUTPUT **found_outputs,
    uint32_t *n_found_outputs,
    const BK_PUBKEY * const *tx_outputs,
    size_t n_tx_outputs,
    const unsigned char *scan_key,
    const BK_SP_PREVOUTS_SUMMARY *prevouts_summary,
    const BK_PUBKEY *unlabeled_spend_pubkey,
    BK_SP_LABEL_LOOKUP label_lookup,
    const void *label_context
) {
    secp256k1_scalar scan_key_scalar, input_hash_scalar;
    secp256k1_ge unlabeled_spend_pubkey_ge, prevouts_pubkey_sum_ge, tx_output_ge;
    unsigned char shared_secret[BK_L];
    uint32_t k, k_max;
    size_t i, found_idx;
    int valid_scan_key, valid_input_hash, ret;

    STATIC_ASSERT(sizeof(prevouts_summary->data) == 4 + 1 + 2 * BK_L + BK_L);

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(n_found_outputs != NULL);
    *n_found_outputs = 0;
    if (n_tx_outputs > 0) {
        ARG_CHECK(found_outputs != NULL);
        ARG_CHECK(tx_outputs != NULL);
        for (i = 0; i < n_tx_outputs; i++) {
            ARG_CHECK(found_outputs[i] != NULL);
            memset(found_outputs[i], 0, sizeof(*found_outputs[i]));
        }
        for (i = 0; i < n_tx_outputs; i++) {
            ARG_CHECK(tx_outputs[i] != NULL);
            if (!secp256k1_pubkey_load(ctx, &tx_output_ge, tx_outputs[i])) {
                return 0;
            }
        }
    }
    ARG_CHECK(scan_key != NULL);
    ARG_CHECK(prevouts_summary != NULL);
    ARG_CHECK(unlabeled_spend_pubkey != NULL);
    if (label_context != NULL) {
        ARG_CHECK(label_lookup != NULL);
    }
    /* A transaction without any outputs is not a Silent Payments transaction. */
    if (n_tx_outputs == 0) {
        return 0;
    }
    /* Validate serialized prevouts_summary bytes as untrusted data (return 0
     * rather than aborting via illegal_callback so light clients / rescans
     * survive corrupted or tampered summaries).
     * b is a non-residue mod p for both bk383 (b=14) and bk511 (b=3), so x == 0
     * is never on the curve; both curves also have cofactor 1, so verifying the
     * point is on-curve guarantees membership in the prime-order group and
     * blocks invalid-curve attacks on tampered prevouts_summary bytes. */
    if (memcmp(&prevouts_summary->data[0], bk_sp_prevouts_summary_magic, 4) != 0) {
        return 0;
    }
    if (prevouts_summary->data[4] != 0) {
        return 0;
    }
    if (!bk_ge_from_bytes_checked(&prevouts_pubkey_sum_ge, &prevouts_summary->data[5])) {
        return 0;
    }
    if (secp256k1_fe_is_zero(&prevouts_pubkey_sum_ge.x) || !secp256k1_ge_is_valid_var(&prevouts_pubkey_sum_ge)) {
        return 0;
    }
    valid_input_hash = secp256k1_scalar_set_bytes_seckey(&input_hash_scalar, &prevouts_summary->data[5 + 2 * BK_L]);
    if (!valid_input_hash) {
        return 0;
    }

    valid_scan_key = secp256k1_scalar_set_bytes_seckey(&scan_key_scalar, scan_key);
    secp256k1_declassify(ctx, &valid_scan_key, sizeof(valid_scan_key));
    if (!valid_scan_key) {
        secp256k1_scalar_clear(&scan_key_scalar);
        return 0;
    }

    secp256k1_scalar_mul(&scan_key_scalar, &scan_key_scalar, &input_hash_scalar);

    ret = secp256k1_pubkey_load(ctx, &unlabeled_spend_pubkey_ge, unlabeled_spend_pubkey);
    if (!ret) {
        secp256k1_scalar_clear(&scan_key_scalar);
        return 0;
    }

    bk_sp_create_shared_secret(shared_secret, &prevouts_pubkey_sum_ge, &scan_key_scalar);
    secp256k1_scalar_clear(&scan_key_scalar);

    k_max = (n_tx_outputs < (size_t)BK_SP_RECIPIENT_GROUP_LIMIT)
        ? (uint32_t)n_tx_outputs : (uint32_t)BK_SP_RECIPIENT_GROUP_LIMIT;
    for (k = 0; k < k_max; k++) {
        secp256k1_scalar t_k_scalar;
        BK_PUBKEY unlabeled_output_pk;
        secp256k1_ge unlabeled_output_ge = unlabeled_spend_pubkey_ge;
        secp256k1_ge unlabeled_output_negated_ge;
        secp256k1_gej label_candidates_gej[BK_SP_LABEL_BATCH_SIZE];
        size_t label_batch_idx = 0;
        const unsigned char *label_tweak = NULL;
        secp256k1_ge label_ge;
        size_t j;

        if (!bk_sp_create_output_tweak(ctx, &t_k_scalar, shared_secret, k)) {
            bk_sp_scan_iter_clear(&t_k_scalar, &unlabeled_output_pk, &unlabeled_output_ge,
                                  &unlabeled_output_negated_ge, &label_ge, label_candidates_gej);
            secp256k1_memclear_explicit(shared_secret, sizeof(shared_secret));
            bk_sp_clear_found_outputs(found_outputs, k);
            return 0;
        }
        if (!secp256k1_eckey_pubkey_tweak_add(&unlabeled_output_ge, &t_k_scalar)) {
            bk_sp_scan_iter_clear(&t_k_scalar, &unlabeled_output_pk, &unlabeled_output_ge,
                                  &unlabeled_output_negated_ge, &label_ge, label_candidates_gej);
            secp256k1_memclear_explicit(shared_secret, sizeof(shared_secret));
            bk_sp_clear_found_outputs(found_outputs, k);
            return 0;
        }
        secp256k1_ge_neg(&unlabeled_output_negated_ge, &unlabeled_output_ge);
        secp256k1_pubkey_save(&unlabeled_output_pk, &unlabeled_output_ge);

        found_idx = SIZE_MAX;
        for (j = 0; j < n_tx_outputs; j++) {
            if (BK_FN(ec_pubkey_cmp)(ctx, &unlabeled_output_pk, tx_outputs[j]) == 0) {
                label_tweak = NULL;
                found_idx = j;
                /* An earlier label match takes precedence over this direct match. */
                if (label_batch_idx > 0) {
                    size_t label_found_idx = bk_sp_check_label_batch(
                        &label_ge, &label_tweak, label_candidates_gej, label_batch_idx,
                        j - label_batch_idx, label_lookup, label_context);
                    if (label_found_idx != SIZE_MAX) {
                        found_idx = label_found_idx;
                    }
                }
                break;
            }

            if (label_lookup != NULL) {
                secp256k1_gej tx_output_gej;
                int loaded;
                loaded = secp256k1_pubkey_load(ctx, &tx_output_ge, tx_outputs[j]);
#ifdef VERIFY
                VERIFY_CHECK(loaded);
#else
                (void)loaded;
#endif
                secp256k1_gej_set_ge(&tx_output_gej, &tx_output_ge);
                secp256k1_gej_add_ge_var(&label_candidates_gej[label_batch_idx],
                                         &tx_output_gej, &unlabeled_output_negated_ge, NULL);
                label_batch_idx++;
                if (label_batch_idx == BK_SP_LABEL_BATCH_SIZE || j == (n_tx_outputs - 1)) {
                    found_idx = bk_sp_check_label_batch(
                        &label_ge, &label_tweak, label_candidates_gej, label_batch_idx,
                        j + 1 - label_batch_idx, label_lookup, label_context);
                    label_batch_idx = 0;
                }
                if (found_idx != SIZE_MAX) {
                    break;
                }
            }
        }

        if (found_idx != SIZE_MAX) {
            found_outputs[k]->output = *tx_outputs[found_idx];
            if (label_tweak != NULL) {
                secp256k1_scalar label_tweak_scalar;
                int overflow = 0;
                /* Validate label_tweak strictly in [1, n - 1] so a corrupted
                 * label cache entry (0 or >= n) fails loudly instead of being
                 * confused with the degenerate t_k + label_tweak == 0 case. */
                secp256k1_scalar_set_bytes(&label_tweak_scalar, label_tweak, &overflow);
                if (overflow || secp256k1_scalar_is_zero(&label_tweak_scalar)) {
                    secp256k1_scalar_clear(&label_tweak_scalar);
                    bk_sp_scan_iter_clear(&t_k_scalar, &unlabeled_output_pk, &unlabeled_output_ge,
                                          &unlabeled_output_negated_ge, &label_ge, label_candidates_gej);
                    secp256k1_memclear_explicit(shared_secret, sizeof(shared_secret));
                    bk_sp_clear_found_outputs(found_outputs, (size_t)k + 1);
                    return 0;
                }
                /* If label_tweak == -t_k_scalar, scalar_add yields 0 and
                 * scalar_get_bytes writes all zeros (matching libsecp256k1's
                 * API convention: spend with the untweaked spend key). */
                secp256k1_scalar_add(&t_k_scalar, &t_k_scalar, &label_tweak_scalar);
                secp256k1_scalar_clear(&label_tweak_scalar);
                secp256k1_scalar_get_bytes(found_outputs[k]->tweak, &t_k_scalar);
                found_outputs[k]->found_with_label = 1;
                bk_sp_label_save(&found_outputs[k]->label, &label_ge);
            } else {
                secp256k1_scalar_get_bytes(found_outputs[k]->tweak, &t_k_scalar);
                found_outputs[k]->found_with_label = 0;
                memset(&found_outputs[k]->label, 0, sizeof(found_outputs[k]->label));
            }
            bk_sp_scan_iter_clear(&t_k_scalar, &unlabeled_output_pk, &unlabeled_output_ge,
                                  &unlabeled_output_negated_ge, &label_ge, label_candidates_gej);
            label_tweak = NULL;
        } else {
            bk_sp_scan_iter_clear(&t_k_scalar, &unlabeled_output_pk, &unlabeled_output_ge,
                                  &unlabeled_output_negated_ge, &label_ge, label_candidates_gej);
            break;
        }
    }
    *n_found_outputs = k;

    secp256k1_memclear_explicit(shared_secret, sizeof(shared_secret));
    return 1;
}

#endif /* BK_MODULE_SILENTPAYMENTS_MAIN_H */
