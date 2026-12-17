#ifndef BK383_RECOVERY_H
#define BK383_RECOVERY_H

#include "bk383.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Opaque data structure that holds a parsed ECDSA signature supporting
 *  public key recovery.
 *
 *  The exact representation of data inside is implementation defined and not
 *  guaranteed to be portable between different platforms or versions. It is
 *  however guaranteed to be 97 bytes in size, and can be safely copied/moved.
 *  If you need to convert to a format suitable for storage or transmission,
 *  use bk383_ecdsa_recoverable_signature_serialize_compact and
 *  bk383_ecdsa_recoverable_signature_parse_compact.
 *
 *  Furthermore, identical signatures (including their recoverability) are
 *  guaranteed to have identical representations, so they can be memcmp'ed.
 */
typedef struct bk383_ecdsa_recoverable_signature {
    unsigned char data[97];
} bk383_ecdsa_recoverable_signature;

/** Size in bytes of a bk383_ecdsa_recoverable_signature structure. */
#define BK383_ECDSA_RECOVERABLE_SIG_BYTES 97

/** Parse a compact ECDSA signature (96 bytes + recovery id).
 *
 *  Returns: 1 when the signature could be parsed, 0 otherwise.
 *  Args: ctx:     pointer to a context object.
 *  Out:  sig:     pointer to a signature object.
 *  In:   input96: pointer to a 96-byte compact signature.
 *        recid:   the recovery id (0, 1, 2 or 3).
 */
BK383_API int bk383_ecdsa_recoverable_signature_parse_compact(
    const bk383_context *ctx,
    bk383_ecdsa_recoverable_signature *sig,
    const unsigned char *input96,
    int recid
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3);

/** Convert a recoverable signature into a normal signature.
 *
 *  Returns: 1 always.
 *  Args: ctx:   pointer to a context object.
 *  Out:  sig:   pointer to a normal signature.
 *  In:   sigin: pointer to a recoverable signature.
 */
BK383_API int bk383_ecdsa_recoverable_signature_convert(
    const bk383_context *ctx,
    bk383_ecdsa_signature *sig,
    const bk383_ecdsa_recoverable_signature *sigin
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3);

/** Serialize an ECDSA signature in compact format (96 bytes + recovery id).
 *
 *  Returns: 1 always.
 *  Args: ctx:      pointer to a context object.
 *  Out:  output96: pointer to a 96-byte array for the compact signature.
 *        recid:    pointer to an integer to hold the recovery id.
 *  In:   sig:      pointer to an initialized recoverable signature object.
 */
BK383_API int bk383_ecdsa_recoverable_signature_serialize_compact(
    const bk383_context *ctx,
    unsigned char *output96,
    int *recid,
    const bk383_ecdsa_recoverable_signature *sig
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3) BK383_ARG_NONNULL(4);

/** Create a recoverable ECDSA signature.
 *
 *  Per SEC1 section 4.1.3 / FIPS 186, msghash48 is truncated to its leftmost
 *  383 bits (logical right shift by 1 bit) before reduction modulo the group
 *  order. The created signature is always in lower-S form.
 *
 *  Returns: 1: signature created.
 *           0: the nonce generation function failed, or the secret key was
 *              invalid.
 *  Args: ctx:       pointer to a context object (not bk383_context_static).
 *  Out:  sig:       pointer to a signature object.
 *  In:   msghash48: the 48-byte message hash being signed.
 *        seckey:    pointer to a 48-byte secret key.
 *        noncefp:   pointer to a nonce generation function (NULL uses
 *                   bk383_nonce_function_default).
 *        ndata:     pointer to arbitrary data for noncefp (can be NULL for
 *                   bk383_nonce_function_default).
 */
BK383_API int bk383_ecdsa_sign_recoverable(
    const bk383_context *ctx,
    bk383_ecdsa_recoverable_signature *sig,
    const unsigned char *msghash48,
    const unsigned char *seckey,
    bk383_nonce_function noncefp,
    const void *ndata
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3) BK383_ARG_NONNULL(4);

/** Recover an ECDSA public key from a signature.
 *
 *  Per SEC1 section 4.1.3 / FIPS 186, msghash48 is truncated to its leftmost
 *  383 bits (logical right shift by 1 bit) before reduction modulo the group
 *  order.
 *
 *  Successful public key recovery guarantees that the signature, after
 *  normalization, passes bk383_ecdsa_verify. However, a recoverable signature
 *  that succeeds here is not guaranteed to be normalized when converted via
 *  bk383_ecdsa_recoverable_signature_convert; call
 *  bk383_ecdsa_signature_normalize if a normalized signature is required.
 *
 *  Returns: 1: public key successfully recovered.
 *           0: otherwise.
 *  Args: ctx:       pointer to a context object.
 *  Out:  pubkey:    pointer to the recovered public key.
 *  In:   sig:       pointer to an initialized recoverable signature.
 *        msghash48: the 48-byte message hash assumed to be signed.
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_ecdsa_recover(
    const bk383_context *ctx,
    bk383_pubkey *pubkey,
    const bk383_ecdsa_recoverable_signature *sig,
    const unsigned char *msghash48
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3) BK383_ARG_NONNULL(4);

#ifdef __cplusplus
}
#endif

#endif /* BK383_RECOVERY_H */
