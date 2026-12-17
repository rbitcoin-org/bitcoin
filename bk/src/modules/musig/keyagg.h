/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef BK_MODULE_MUSIG_KEYAGG_H
#define BK_MODULE_MUSIG_KEYAGG_H

typedef struct {
    secp256k1_ge pk;
    /* If there is no "second" public key, second_pk is set to the point at
     * infinity. */
    secp256k1_ge second_pk;
    unsigned char pks_hash[32];
    /* tweak is the accumulated plain EC tweak scalar mod n. */
    secp256k1_scalar tweak;
} bk_keyagg_cache_internal;

static int bk_keyagg_cache_load(const BK_CONTEXT *ctx, bk_keyagg_cache_internal *cache_i, const BK_MUSIG_KEYAGG_CACHE *cache);

static void bk_musig_keyaggcoef(const secp256k1_hash_ctx *hash_ctx, secp256k1_scalar *r, const bk_keyagg_cache_internal *cache_i, secp256k1_ge *pk);

#endif /* BK_MODULE_MUSIG_KEYAGG_H */
