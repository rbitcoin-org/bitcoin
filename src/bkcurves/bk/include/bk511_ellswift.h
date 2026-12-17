#ifndef BK511_ELLSWIFT_H
#define BK511_ELLSWIFT_H

#include "bk511.h"

#ifdef __cplusplus
extern "C" {
#endif

/** This module provides an implementation of ElligatorSwift for bk511 as well
 *  as x-only ECDH using ElligatorSwift-encoded public keys.
 *
 *  ElligatorSwift is described in https://eprint.iacr.org/2022/759 by
 *  Chavez-Saab, Rodriguez-Henriquez, and Tibouchi. It permits encoding
 *  uniformly chosen public keys as 128-byte arrays which are indistinguishable
 *  from uniformly random 128-byte arrays.
 *
 *  Let f be the function from pairs of field elements to point X coordinates,
 *  defined as follows (all operations modulo p = 2^511 - 66464101, b = 3):
 *  f(u, t):
 *  - Let beta =
 *      0x392f67a18414fa9c6b3f7e3b2567932ec1e3f5b4d86058db182dcd2c4a984e46
 *      d4a261a0b077a6c5806bee54d32c57204cfdf61a9716a2947cc42b41e670c85d
 *    (bk511's chosen nontrivial cube root of unity, beta^2 + beta + 1 = 0),
 *    and C = 2*beta + 1 mod p =
 *      0x725ecf430829f538d67efc764acf265d83c7eb69b0c0b1b6305b9a5895309c8d
 *      a944c34160ef4d8b00d7dca9a658ae4099fbec352e2d4528f9885683cce190bb
 *    (a square root of -3 mod p).
 *  - If u = 0, set u = 1 instead.
 *  - If t = 0, set t = 1 instead.
 *  - If u^3 + t^2 + 3 = 0, multiply t by 2.
 *  - Let X = (u^3 + 3 - t^2) / (2 * t).
 *  - Let Y = (X + t) / (C * u).
 *  - Return the first in [u + 4 * Y^2, (-X/Y - u) / 2, (X/Y - u) / 2] that is
 *    an X coordinate on the curve (at least one of them is, for any u and t).
 *
 *  An ElligatorSwift encoding consists of two 64-byte big-endian unsigned
 *  integers (u_bytes, t_bytes) decoded modulo p. Because p = 2^511 - 66464101
 *  is close to 2^511 (half of 2^512), the encoder samples u_bytes uniformly
 *  across all 512 bits and randomly lifts t to t + p with probability 1/2.
 *  This byte-packing step adds statistical distance < 2^-485 per 64-byte half
 *  (negligible compared to ElligatorSwift's intrinsic O(p^(-1/2)) ~ 2^-255
 *  distance from uniform due to varying preimage counts across curve points).
 *
 *  If the Y coordinate is relevant, it is given the same parity as (t mod p).
 *
 *  For mathematical background about the scheme, see bk/doc/ellswift.md.
 */

/** Serialized byte length of a bk511 ElligatorSwift public key. */
#define BK511_ELLSWIFT_BYTES 128

/** A pointer to a function used by bk511_ellswift_xdh to hash the shared X
 *  coordinate along with the encoded public keys to a uniform shared secret.
 *
 *  Returns: 1 if a shared secret was successfully computed.
 *           0 will cause bk511_ellswift_xdh to fail and return 0.
 *           Other return values are not allowed, and the behaviour of
 *           bk511_ellswift_xdh is undefined for other return values.
 *  Out:     output:     pointer to an array to be filled by the function.
 *  In:      x64:        pointer to the 64-byte serialized X coordinate of the
 *                       resulting shared point (will not be NULL).
 *           ell_a128:   pointer to the 128-byte encoded public key of party A
 *                       (will not be NULL).
 *           ell_b128:   pointer to the 128-byte encoded public key of party B
 *                       (will not be NULL).
 *           data:       arbitrary data pointer that is passed through.
 */
typedef int (*bk511_ellswift_xdh_hash_function)(
    unsigned char *output,
    const unsigned char *x64,
    const unsigned char *ell_a128,
    const unsigned char *ell_b128,
    void *data
);

/** An implementation of a bk511_ellswift_xdh_hash_function which computes
 *  SHA256(prefix64 || ell_a128 || ell_b128 || x64), where prefix64 is the
 *  64-byte array pointed to by data (returns 0 if data is NULL). Direct calls
 *  use the default SHA-256 implementation; bk511_ellswift_xdh uses ctx. */
BK511_API const bk511_ellswift_xdh_hash_function bk511_ellswift_xdh_hash_function_prefix;

/** An implementation of a bk511_ellswift_xdh_hash_function for BIP324-style
 *  x-only ECDH on bk511. It returns H_tag(ell_a128 || ell_b128 || x64), where
 *  H_tag is the tagged SHA-256 hash with tag
 *  "bk511_bip324_ellswift_xonly_ecdh". The data argument is ignored. Direct
 *  calls use the default SHA-256 implementation; bk511_ellswift_xdh uses ctx.
 */
BK511_API const bk511_ellswift_xdh_hash_function bk511_ellswift_xdh_hash_function_bip324;

/** Construct a 128-byte ElligatorSwift encoding of a given pubkey.
 *
 *  Returns: 1 on success, 0 on invalid arguments.
 *  Args:    ctx:        pointer to a context object.
 *  Out:     ell128:     pointer to a 128-byte array to be filled.
 *  In:      pubkey:     pointer to a bk511_pubkey containing an initialized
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
BK511_API int bk511_ellswift_encode(
    const bk511_context *ctx,
    unsigned char *ell128,
    const bk511_pubkey *pubkey,
    const unsigned char *rnd32
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3) BK511_ARG_NONNULL(4);

/** Decode a 128-byte ElligatorSwift encoded public key.
 *
 *  Returns: 1 on success, 0 on invalid arguments.
 *  Args:    ctx:        pointer to a context object.
 *  Out:     pubkey:     pointer to a bk511_pubkey that will be filled.
 *  In:      ell128:     pointer to a 128-byte array to decode.
 *
 *  This function runs in variable time.
 */
BK511_API int bk511_ellswift_decode(
    const bk511_context *ctx,
    bk511_pubkey *pubkey,
    const unsigned char *ell128
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3);

/** Compute an ElligatorSwift public key for a secret key.
 *
 *  Returns: 1: secret was valid, public key was stored.
 *           0: secret was invalid, try again.
 *  Args:    ctx:        pointer to a context object (not bk511_context_static).
 *  Out:     ell128:     pointer to a 128-byte array to receive the
 *                       ElligatorSwift public key.
 *  In:      seckey64:   pointer to a 64-byte secret key.
 *           auxrnd32:   (optional) pointer to 32 bytes of randomness.
 *
 *  Constant time in seckey64 and auxrnd32, but not in the resulting public key.
 *
 *  It is recommended that auxrnd32 contains 32 uniformly random bytes, though
 *  it is optional (and does result in encodings that are indistinguishable
 *  from uniform even without any auxrnd32).
 *
 *  Like bk511_ellswift_encode, this function does not guarantee that the
 *  computed encoding is stable across versions of the library, even if all
 *  arguments (including auxrnd32) are the same.
 */
BK511_API BK511_WARN_UNUSED_RESULT int bk511_ellswift_create(
    const bk511_context *ctx,
    unsigned char *ell128,
    const unsigned char *seckey64,
    const unsigned char *auxrnd32
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3);

/** Given a private key and ElligatorSwift public keys sent in both directions,
 *  compute a shared secret using x-only Elliptic Curve Diffie-Hellman (ECDH).
 *
 *  Returns: 1: shared secret was successfully computed.
 *           0: seckey64 was invalid (zero or >= group order) or hashfp
 *              returned 0.
 *  Args:    ctx:       pointer to a context object.
 *  Out:     output:    pointer to an array to be filled by hashfp (contents
 *                      are unspecified on failure).
 *  In:      ell_a128:  pointer to the 128-byte encoded public key of party A
 *                      (will not be NULL).
 *           ell_b128:  pointer to the 128-byte encoded public key of party B
 *                      (will not be NULL).
 *           seckey64:  pointer to our 64-byte secret key.
 *           party:     boolean indicating which party we are: zero if we are
 *                      party A, non-zero if we are party B. seckey64 must be
 *                      the private key corresponding to that party's ell_?128.
 *                      This correspondence is not checked.
 *           hashfp:    pointer to a hash function.
 *           data:      arbitrary data pointer passed through to hashfp.
 *
 *  Constant time in seckey64.
 *
 *  This function is more efficient than decoding the public keys and
 *  performing ECDH on them.
 */
BK511_API BK511_WARN_UNUSED_RESULT int bk511_ellswift_xdh(
    const bk511_context *ctx,
    unsigned char *output,
    const unsigned char *ell_a128,
    const unsigned char *ell_b128,
    const unsigned char *seckey64,
    int party,
    bk511_ellswift_xdh_hash_function hashfp,
    void *data
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3) BK511_ARG_NONNULL(4) BK511_ARG_NONNULL(5) BK511_ARG_NONNULL(7);

#ifdef __cplusplus
}
#endif

#endif /* BK511_ELLSWIFT_H */
