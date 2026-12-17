/**********************************************************************
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#ifndef BK_MODULE_MUSIG_MAIN_H
#define BK_MODULE_MUSIG_MAIN_H

#ifndef ENABLE_MODULE_EXTRAKEYS
# error "musig module requires ENABLE_MODULE_EXTRAKEYS"
#endif

#ifndef ENABLE_MODULE_SCHNORRSIG
# error "musig module requires ENABLE_MODULE_SCHNORRSIG"
#endif

#if BK_CURVE == 383
#include "../../../include/bk383_musig.h"
#define BK_MUSIG_KEYAGG_CACHE bk383_musig_keyagg_cache
#define BK_MUSIG_SECNONCE bk383_musig_secnonce
#define BK_MUSIG_PUBNONCE bk383_musig_pubnonce
#define BK_MUSIG_AGGNONCE bk383_musig_aggnonce
#define BK_MUSIG_SESSION bk383_musig_session
#define BK_MUSIG_PARTIAL_SIG bk383_musig_partial_sig
#define BK_MUSIG_MAGIC_PREFIX_0 0xb3
#define BK_MUSIG_MAGIC_PREFIX_1 0x83
#elif BK_CURVE == 511
#include "../../../include/bk511_musig.h"
#define BK_MUSIG_KEYAGG_CACHE bk511_musig_keyagg_cache
#define BK_MUSIG_SECNONCE bk511_musig_secnonce
#define BK_MUSIG_PUBNONCE bk511_musig_pubnonce
#define BK_MUSIG_AGGNONCE bk511_musig_aggnonce
#define BK_MUSIG_SESSION bk511_musig_session
#define BK_MUSIG_PARTIAL_SIG bk511_musig_partial_sig
#define BK_MUSIG_MAGIC_PREFIX_0 0xb5
#define BK_MUSIG_MAGIC_PREFIX_1 0x11
#else
#error "musig requires BK_CURVE 383 or 511"
#endif

#include "keyagg_impl.h"
#include "session_impl.h"

#endif /* BK_MODULE_MUSIG_MAIN_H */
