#ifndef BK511_RECOVERY_H
#define BK511_RECOVERY_H

#include "bk511.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Opaque data structure that holds a parsed ECDSA signature supporting
 *  public key recovery.
 *
 *  The exact representation of data inside is implementation defined and not
 *  guaranteed to be portable between different platforms or versions. It is
 *  however guaranteed to be 129 bytes in size, and can be safely copied/moved.
 *  If you need to convert to a format suitable for storage or transmission,
 *  use bk511_ecdsa_recoverable_signature_serialize_compact and
 *  bk511_ecdsa_recoverable_signature_parse_compact.
 *
 *  Furthermore, identical signatures (including their recoverability) are
 *  guaranteed to have identical representations, so they can be memcmp'ed.
 */
typedef struct bk511_ecdsa_recoverable_signature {
    unsigned char data[129];
} bk511_ecdsa_recoverable_signature;

/** Size in bytes of a bk511_ecdsa_recoverable_signature structure. */
#define BK511_ECDSA_RECOVERABLE_SIG_BYTES 129

/** Parse a compact ECDSA signature (128 bytes + recovery id).
 *
 *  Returns: 1 when the signature could be parsed, 0 otherwise.
 *  Args: ctx:      pointer to a context object.
 *  Out:  sig:      pointer to a signature object.
 *  In:   input128: pointer to a 128-byte compact signature.
 *        recid:    the recovery id (0, 1, 2 or 3).
 */
BK511_API int bk511_ecdsa_recoverable_signature_parse_compact(
    const bk511_context *ctx,
    bk511_ecdsa_recoverable_signature *sig,
    const unsigned char *input128,
    int recid
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3);

/** Convert a recoverable signature into a normal signature.
 *
 *  Returns: 1 always.
 *  Args: ctx:   pointer to a context object.
 *  Out:  sig:   pointer to a normal signature.
 *  In:   sigin: pointer to a recoverable signature.
 */
BK511_API int bk511_ecdsa_recoverable_signature_convert(
    const bk511_context *ctx,
    bk511_ecdsa_signature *sig,
    const bk511_ecdsa_recoverable_signature *sigin
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3);

/** Serialize an ECDSA signature in compact format (128 bytes + recovery id).
 *
 *  Returns: 1 always.
 *  Args: ctx:       pointer to a context object.
 *  Out:  output128: pointer to a 128-byte array for the compact signature.
 *        recid:     pointer to an integer to hold the recovery id.
 *  In:   sig:       pointer to an initialized recoverable signature object.
 */
BK511_API int bk511_ecdsa_recoverable_signature_serialize_compact(
    const bk511_context *ctx,
    unsigned char *output128,
    int *recid,
    const bk511_ecdsa_recoverable_signature *sig
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3) BK511_ARG_NONNULL(4);

/** Create a recoverable ECDSA signature.
 *
 *  Per SEC1 section 4.1.3 / FIPS 186, msghash64 is truncated to its leftmost
 *  511 bits (logical right shift by 1 bit) before reduction modulo the group
 *  order. The created signature is always in lower-S form.
 *
 *  Returns: 1: signature created.
 *           0: the nonce generation function failed, or the secret key was
 *              invalid.
 *  Args: ctx:       pointer to a context object (not bk511_context_static).
 *  Out:  sig:       pointer to a signature object.
 *  In:   msghash64: the 64-byte message hash being signed.
 *        seckey:    pointer to a 64-byte secret key.
 *        noncefp:   pointer to a nonce generation function (NULL uses
 *                   bk511_nonce_function_default).
 *        ndata:     pointer to arbitrary data for noncefp (can be NULL for
 *                   bk511_nonce_function_default).
 */
BK511_API int bk511_ecdsa_sign_recoverable(
    const bk511_context *ctx,
    bk511_ecdsa_recoverable_signature *sig,
    const unsigned char *msghash64,
    const unsigned char *seckey,
    bk511_nonce_function noncefp,
    const void *ndata
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3) BK511_ARG_NONNULL(4);

/** Recover an ECDSA public key from a signature.
 *
 *  Per SEC1 section 4.1.3 / FIPS 186, msghash64 is truncated to its leftmost
 *  511 bits (logical right shift by 1 bit) before reduction modulo the group
 *  order.
 *
 *  Successful public key recovery guarantees that the signature, after
 *  normalization, passes bk511_ecdsa_verify. However, a recoverable signature
 *  that succeeds here is not guaranteed to be normalized when converted via
 *  bk511_ecdsa_recoverable_signature_convert; call
 *  bk511_ecdsa_signature_normalize if a normalized signature is required.
 *
 *  Returns: 1: public key successfully recovered.
 *           0: otherwise.
 *  Args: ctx:       pointer to a context object.
 *  Out:  pubkey:    pointer to the recovered public key.
 *  In:   sig:       pointer to an initialized recoverable signature.
 *        msghash64: the 64-byte message hash assumed to be signed.
 */
BK511_API BK511_WARN_UNUSED_RESULT int bk511_ecdsa_recover(
    const bk511_context *ctx,
    bk511_pubkey *pubkey,
    const bk511_ecdsa_recoverable_signature *sig,
    const unsigned char *msghash64
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3) BK511_ARG_NONNULL(4);

#ifdef __cplusplus
}
#endif

#endif /* BK511_RECOVERY_H */
