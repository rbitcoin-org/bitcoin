#ifndef BK383_ELLSWIFT_H
#define BK383_ELLSWIFT_H

#include "bk383.h"

#ifdef __cplusplus
extern "C" {
#endif

/** This module provides an implementation of ElligatorSwift for bk383 as well
 *  as x-only ECDH using ElligatorSwift-encoded public keys.
 *
 *  ElligatorSwift is described in https://eprint.iacr.org/2022/759 by
 *  Chavez-Saab, Rodriguez-Henriquez, and Tibouchi. It permits encoding
 *  uniformly chosen public keys as 96-byte arrays which are indistinguishable
 *  from uniformly random 96-byte arrays.
 *
 *  Let f be the function from pairs of field elements to point X coordinates,
 *  defined as follows (all operations modulo p = 2^383 - 1694677, b = 14):
 *  f(u, t):
 *  - Let beta =
 *      0x2fc3bfac54427934df2d3fc5284614a5649f8bf7e95ab7ef
 *      046e45eae2dbdefdaefb72c3d76297df33551abd4cc70fff
 *    (bk383's chosen nontrivial cube root of unity, beta^2 + beta + 1 = 0),
 *    and C = 2*beta + 1 mod p =
 *      0x5f877f58a884f269be5a7f8a508c294ac93f17efd2b56fde
 *      08dc8bd5c5b7bdfb5df6e587aec52fbe66aa357a998e1fff
 *    (a square root of -3 mod p).
 *  - If u = 0, set u = 1 instead.
 *  - If t = 0, set t = 1 instead.
 *  - If u^3 + t^2 + 14 = 0, multiply t by 2.
 *  - Let X = (u^3 + 14 - t^2) / (2 * t).
 *  - Let Y = (X + t) / (C * u).
 *  - Return the first in [u + 4 * Y^2, (-X/Y - u) / 2, (X/Y - u) / 2] that is
 *    an X coordinate on the curve (at least one of them is, for any u and t).
 *
 *  An ElligatorSwift encoding consists of two 48-byte big-endian unsigned
 *  integers (u_bytes, t_bytes) decoded modulo p. Because p = 2^383 - 1694677
 *  is close to 2^383 (half of 2^384), the encoder samples u_bytes uniformly
 *  across all 384 bits and randomly lifts t to t + p with probability 1/2.
 *  This byte-packing step adds statistical distance < 2^-362 per 48-byte half
 *  (negligible compared to ElligatorSwift's intrinsic O(p^(-1/2)) ~ 2^-191
 *  distance from uniform due to varying preimage counts across curve points).
 *
 *  If the Y coordinate is relevant, it is given the same parity as (t mod p).
 *
 *  For mathematical background about the scheme, see bk/doc/ellswift.md.
 */

/** Serialized byte length of a bk383 ElligatorSwift public key. */
#define BK383_ELLSWIFT_BYTES 96

/** A pointer to a function used by bk383_ellswift_xdh to hash the shared X
 *  coordinate along with the encoded public keys to a uniform shared secret.
 *
 *  Returns: 1 if a shared secret was successfully computed.
 *           0 will cause bk383_ellswift_xdh to fail and return 0.
 *           Other return values are not allowed, and the behaviour of
 *           bk383_ellswift_xdh is undefined for other return values.
 *  Out:     output:     pointer to an array to be filled by the function.
 *  In:      x48:        pointer to the 48-byte serialized X coordinate of the
 *                       resulting shared point (will not be NULL).
 *           ell_a96:    pointer to the 96-byte encoded public key of party A
 *                       (will not be NULL).
 *           ell_b96:    pointer to the 96-byte encoded public key of party B
 *                       (will not be NULL).
 *           data:       arbitrary data pointer that is passed through.
 */
typedef int (*bk383_ellswift_xdh_hash_function)(
    unsigned char *output,
    const unsigned char *x48,
    const unsigned char *ell_a96,
    const unsigned char *ell_b96,
    void *data
);

/** An implementation of a bk383_ellswift_xdh_hash_function which computes
 *  SHA256(prefix64 || ell_a96 || ell_b96 || x48), where prefix64 is the
 *  64-byte array pointed to by data (returns 0 if data is NULL). Direct calls
 *  use the default SHA-256 implementation; bk383_ellswift_xdh uses ctx. */
BK383_API const bk383_ellswift_xdh_hash_function bk383_ellswift_xdh_hash_function_prefix;

/** An implementation of a bk383_ellswift_xdh_hash_function for BIP324-style
 *  x-only ECDH on bk383. It returns H_tag(ell_a96 || ell_b96 || x48), where
 *  H_tag is the tagged SHA-256 hash with tag
 *  "bk383_bip324_ellswift_xonly_ecdh". The data argument is ignored. Direct
 *  calls use the default SHA-256 implementation; bk383_ellswift_xdh uses ctx.
 */
BK383_API const bk383_ellswift_xdh_hash_function bk383_ellswift_xdh_hash_function_bip324;

/** Construct a 96-byte ElligatorSwift encoding of a given pubkey.
 *
 *  Returns: 1 on success, 0 on invalid arguments.
 *  Args:    ctx:        pointer to a context object.
 *  Out:     ell96:      pointer to a 96-byte array to be filled.
 *  In:      pubkey:     pointer to a bk383_pubkey containing an initialized
 *                       public key.
 *           rnd32:      pointer to 32 bytes of randomness.
 *
 *  It is recommended that rnd32 consists of 32 uniformly random bytes, not
 *  known to any adversary trying to detect whether public keys are being
 *  encoded. The randomness in rnd32 must not be a deterministic function of
 *  the pubkey (it can be derived from the private key, though).
 *
 *  It is not guaranteed that the computed encoding is stable across versions
 *  of the library, even if all arguments to this function (including rnd32)
 *  are the same.
 *
 *  This function runs in variable time.
 */
BK383_API int bk383_ellswift_encode(
    const bk383_context *ctx,
    unsigned char *ell96,
    const bk383_pubkey *pubkey,
    const unsigned char *rnd32
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3) BK383_ARG_NONNULL(4);

/** Decode a 96-byte ElligatorSwift encoded public key.
 *
 *  Returns: 1 on success, 0 on invalid arguments.
 *  Args:    ctx:        pointer to a context object.
 *  Out:     pubkey:     pointer to a bk383_pubkey that will be filled.
 *  In:      ell96:      pointer to a 96-byte array to decode.
 *
 *  This function runs in variable time.
 */
BK383_API int bk383_ellswift_decode(
    const bk383_context *ctx,
    bk383_pubkey *pubkey,
    const unsigned char *ell96
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3);

/** Compute an ElligatorSwift public key for a secret key.
 *
 *  Returns: 1: secret was valid, public key was stored.
 *           0: secret was invalid, try again.
 *  Args:    ctx:        pointer to a context object (not bk383_context_static).
 *  Out:     ell96:      pointer to a 96-byte array to receive the
 *                       ElligatorSwift public key.
 *  In:      seckey48:   pointer to a 48-byte secret key.
 *           auxrnd32:   (optional) pointer to 32 bytes of randomness.
 *
 *  Constant time in seckey48 and auxrnd32, but not in the resulting public key.
 *
 *  It is recommended that auxrnd32 contains 32 uniformly random bytes, though
 *  it is optional (and does result in encodings that are indistinguishable
 *  from uniform even without any auxrnd32).
 *
 *  Like bk383_ellswift_encode, this function does not guarantee that the
 *  computed encoding is stable across versions of the library, even if all
 *  arguments (including auxrnd32) are the same.
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_ellswift_create(
    const bk383_context *ctx,
    unsigned char *ell96,
    const unsigned char *seckey48,
    const unsigned char *auxrnd32
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3);

/** Given a private key and ElligatorSwift public keys sent in both directions,
 *  compute a shared secret using x-only Elliptic Curve Diffie-Hellman (ECDH).
 *
 *  Returns: 1: shared secret was successfully computed.
 *           0: seckey48 was invalid (zero or >= group order) or hashfp
 *              returned 0.
 *  Args:    ctx:       pointer to a context object.
 *  Out:     output:    pointer to an array to be filled by hashfp (contents
 *                      are unspecified on failure).
 *  In:      ell_a96:   pointer to the 96-byte encoded public key of party A
 *                      (will not be NULL).
 *           ell_b96:   pointer to the 96-byte encoded public key of party B
 *                      (will not be NULL).
 *           seckey48:  pointer to our 48-byte secret key.
 *           party:     boolean indicating which party we are: zero if we are
 *                      party A, non-zero if we are party B. seckey48 must be
 *                      the private key corresponding to that party's ell_?96.
 *                      This correspondence is not checked.
 *           hashfp:    pointer to a hash function.
 *           data:      arbitrary data pointer passed through to hashfp.
 *
 *  Constant time in seckey48.
 *
 *  This function is more efficient than decoding the public keys and
 *  performing ECDH on them.
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_ellswift_xdh(
    const bk383_context *ctx,
    unsigned char *output,
    const unsigned char *ell_a96,
    const unsigned char *ell_b96,
    const unsigned char *seckey48,
    int party,
    bk383_ellswift_xdh_hash_function hashfp,
    void *data
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3) BK383_ARG_NONNULL(4) BK383_ARG_NONNULL(5) BK383_ARG_NONNULL(7);

#ifdef __cplusplus
}
#endif

#endif /* BK383_ELLSWIFT_H */
