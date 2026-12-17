#ifndef BK383_ECDH_H
#define BK383_ECDH_H

#include "bk383.h"

#ifdef __cplusplus
extern "C" {
#endif

/** A pointer to a function that hashes an EC point to obtain an ECDH secret.
 *
 *  Returns: 1 if the point was successfully hashed.
 *           0 will cause bk383_ecdh to fail and return 0.
 *           Other return values are not allowed, and the behavior of
 *           bk383_ecdh is undefined for other return values.
 *  Out: output: pointer to an array to be filled by the function.
 *  In:     x48: pointer to a 48-byte big-endian x coordinate.
 *          y48: pointer to a 48-byte big-endian y coordinate.
 *         data: arbitrary data pointer that is passed through.
 */
typedef int (*bk383_ecdh_hash_function)(
    unsigned char *output,
    const unsigned char *x48,
    const unsigned char *y48,
    void *data
);

/** An implementation of a SHA256 hash function that hashes the 48-byte
 *  compressed bk383 public key encoding (x big-endian with y parity in bit 7
 *  of byte 0). Populates the output parameter with 32 bytes.
 */
BK383_API const bk383_ecdh_hash_function bk383_ecdh_hash_function_sha256;

/** A default ECDH hash function (currently equal to
 *  bk383_ecdh_hash_function_sha256). Populates output with 32 bytes.
 */
BK383_API const bk383_ecdh_hash_function bk383_ecdh_hash_function_default;

/** Compute an EC Diffie-Hellman secret in constant time.
 *
 *  Returns: 1: exponentiation was successful.
 *           0: scalar was invalid (zero or overflow) or hashfp returned 0.
 *  Args:   ctx: pointer to a context object.
 *  Out: output: pointer to an array to be filled by hashfp.
 *  In:  pubkey: pointer to a bk383_pubkey containing an initialized public key.
 *       seckey: a 48-byte scalar with which to multiply the point.
 *       hashfp: pointer to a hash function. If NULL,
 *               bk383_ecdh_hash_function_sha256 is used (in which case 32 bytes
 *               will be written to output).
 *         data: arbitrary data pointer passed through to hashfp (can be NULL
 *               for bk383_ecdh_hash_function_sha256).
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_ecdh(
    const bk383_context *ctx,
    unsigned char *output,
    const bk383_pubkey *pubkey,
    const unsigned char *seckey,
    bk383_ecdh_hash_function hashfp,
    void *data
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3) BK383_ARG_NONNULL(4);

#ifdef __cplusplus
}
#endif

#endif /* BK383_ECDH_H */
