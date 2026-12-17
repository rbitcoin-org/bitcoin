/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef BK_MODULE_MUSIG_SESSION_H
#define BK_MODULE_MUSIG_SESSION_H

typedef struct {
    unsigned char fin_nonce[BK_L];
    secp256k1_scalar noncecoef;
    secp256k1_scalar challenge;
    secp256k1_scalar s_part;
} bk_musig_session_internal;

static int bk_musig_session_load(const BK_CONTEXT *ctx, bk_musig_session_internal *session_i, const BK_MUSIG_SESSION *session);

#endif /* BK_MODULE_MUSIG_SESSION_H */
