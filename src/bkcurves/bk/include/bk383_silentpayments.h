#ifndef BK383_SILENTPAYMENTS_H
#define BK383_SILENTPAYMENTS_H

#include <stddef.h>
#include <stdint.h>
#include "bk383.h"
#include "bk383_extrakeys.h"

#ifdef __cplusplus
extern "C" {
#endif

/** This module provides an implementation of Silent Payments adapted from
 *  BIP 352 for bk383's full (x, y) public keys.
 *
 *  Unlike secp256k1 (which splits inputs into plain and x-only taproot keys
 *  and outputs x-only keys), bk383 uses full (x, y) public keys (bk383_pubkey,
 *  serialized in 48 bytes with y-parity in bit 7 of byte 0) everywhere:
 *    - No parity negation is applied to keypair inputs or generated outputs.
 *    - Generated outputs and scanned transaction outputs are full bk383_pubkey
 *      values.
 *    - Prevouts summaries accept a single array of bk383_pubkey pointers.
 *    - Domain-separated scalar hashes use paired BIP340 tagged SHA-256 hashes
 *      (first 48 bytes of tag "/0" || tag "/1", bit 7 of byte 0 cleared,
 *      rejected if 0 or >= group order; rejection probability < 2^-190) under
 *      base tags:
 *        "BK383/SilentPayments/Inputs"
 *        "BK383/SilentPayments/SharedSecret"
 *        "BK383/SilentPayments/Label"
 *
 *  See bk/doc/silentpayments.md for the full specification.
 */

/** Maximum number of Silent Payments recipients per group (i.e. recipients
 *  sharing the same scan public key) as per BIP 352. */
#define BK383_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT 2323

/** Serialized byte length of a bk383 Silent Payments label. */
#define BK383_SILENTPAYMENTS_LABEL_SERIALIZED_BYTES 48

/** The data from a single recipient address.
 *
 *  This struct serves as an input argument to
 *  `bk383_silentpayments_sender_create_outputs`.
 *
 *  `index` must be set to the position (starting with 0) of this recipient in
 *  the `recipients` array passed to
 *  `bk383_silentpayments_sender_create_outputs`. It is used to map the
 *  returned generated outputs back to the original recipient.
 *
 *  Note:
 *  `spend_pubkey` may have been optionally tweaked with a label by the
 *  recipient. Whether `spend_pubkey` has been tweaked with a label is
 *  irrelevant for the sender. As a documentation convention in this API,
 *  `unlabeled_spend_pubkey` is used when the unlabeled spend public key must
 *  be used.
 */
typedef struct bk383_silentpayments_recipient {
    bk383_pubkey scan_pubkey;
    bk383_pubkey spend_pubkey;
    size_t index;
} bk383_silentpayments_recipient;

/** Create Silent Payments outputs for recipient(s).
 *
 *  Given a list of n secret keys a_1...a_n (one for each Silent Payments
 *  eligible input to spend), a serialized 36-byte smallest outpoint, and a
 *  list of recipients, create the full (x, y) output public keys.
 *
 *  `outpoint_smallest36` refers to the smallest outpoint lexicographically
 *  from all transaction inputs (both Silent Payments eligible and non-eligible
 *  inputs).
 *
 *  When creating more than one generated output, all of the generated outputs
 *  MUST be included in the final transaction.
 *
 *  Returns: 1 if creation of outputs was successful.
 *           0 on failure, i.e., when one of the following occurs:
 *             - Any secret key is invalid (0 or >= group order).
 *             - The size of any group (recipients sharing the same scan public
 *               key) exceeds BK383_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT.
 *             - The sum of all input secret keys is 0.
 *             - An input hash or derived tweak is 0 or >= group order
 *               (probability < 2^-190).
 *             - An invalid output public key is created (e.g., adversarially
 *               chosen recipient spend public key).
 *             - An illegal argument (NULL pointer, invalid keypair/pubkey, or
 *               recipient `index` not matching its array position) triggers the
 *               context illegal callback.
 *
 *  Args:                ctx: pointer to a context object
 *                            (not bk383_context_static).
 *  Out:   generated_outputs: pointer to an array of pointers to bk383_pubkey,
 *                            one per recipient, ordered to match the original
 *                            `index` field of each recipient (zeroed on error).
 *  In:           recipients: pointer to an array of pointers to recipients.
 *                            This function temporarily reorders pointers within
 *                            the array during execution and restores the
 *                            original order before returning. Multiple
 *                            recipients may share scan and/or spend pubkeys if
 *                            they carry distinct indices 0..n_recipients-1.
 *              n_recipients: the size of the recipients array (must be > 0).
 *       outpoint_smallest36: serialized 36-byte lexicographically smallest
 *                            outpoint from the transaction inputs.
 *                  keypairs: pointer to an array of pointers to keypair inputs
 *                            (ignored if n_keypairs == 0; may be NULL).
 *                n_keypairs: the size of the keypairs array.
 *                   seckeys: pointer to an array of pointers to 48-byte secret
 *                            keys (ignored if n_seckeys == 0; may be NULL).
 *                 n_seckeys: the size of the seckeys array (at least one of
 *                            n_keypairs or n_seckeys must be > 0).
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_silentpayments_sender_create_outputs(
    const bk383_context *ctx,
    bk383_pubkey **generated_outputs,
    const bk383_silentpayments_recipient **recipients,
    size_t n_recipients,
    const unsigned char *outpoint_smallest36,
    const bk383_keypair * const *keypairs,
    size_t n_keypairs,
    const unsigned char * const *seckeys,
    size_t n_seckeys
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3) BK383_ARG_NONNULL(5);

/** Opaque data structure that holds a Silent Payments label.
 *
 *  Guaranteed to be 100 bytes in size. Serialized and parsed with
 *  `bk383_silentpayments_recipient_label_serialize` and
 *  `bk383_silentpayments_recipient_label_parse`.
 */
typedef struct bk383_silentpayments_label {
    unsigned char data[100];
} bk383_silentpayments_label;

/** Parse a Silent Payments label.
 *
 *  Rejects invalid compressed encodings (including the point at infinity).
 *
 *  Returns: 1 when the label could be parsed, 0 otherwise.
 *  Args:    ctx: pointer to a context object.
 *  Out:   label: pointer to a label object.
 *  In:     in48: pointer to the 48-byte serialized label to be parsed.
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_silentpayments_recipient_label_parse(
    const bk383_context *ctx,
    bk383_silentpayments_label *label,
    const unsigned char *in48
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3);

/** Serialize a Silent Payments label.
 *
 *  Returns: 1 on success, 0 on invalid arguments.
 *  Args:    ctx: pointer to a context object.
 *  Out:   out48: pointer to a 48-byte array to store the serialized label.
 *  In:    label: pointer to the label.
 */
BK383_API int bk383_silentpayments_recipient_label_serialize(
    const bk383_context *ctx,
    unsigned char *out48,
    const bk383_silentpayments_label *label
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3);

/** Create Silent Payments label tweak and label.
 *
 *  Given a recipient's 48-byte scan secret key and a label integer m,
 *  calculate the corresponding label tweak and label:
 *
 *      label_tweak = hash_label(scan_key || be32(m))
 *            label = label_tweak * G
 *
 *  Constant time in scan_key48 and label_tweak48.
 *
 *  Returns: 1 if label tweak and label creation was successful.
 *           0 if scan_key48 is invalid or the derived label_tweak48 is not a
 *             valid scalar (probability < 2^-190).
 *
 *  Args:                ctx: pointer to a context object
 *                            (not bk383_context_static).
 *  Out:               label: pointer to the resulting label.
 *             label_tweak48: pointer to the 48-byte label tweak.
 *  In:           scan_key48: pointer to the recipient's 48-byte scan secret
 *                            key.
 *                         m: integer for the m-th label (0 is used for change).
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_silentpayments_recipient_label_create(
    const bk383_context *ctx,
    bk383_silentpayments_label *label,
    unsigned char *label_tweak48,
    const unsigned char *scan_key48,
    uint32_t m
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3) BK383_ARG_NONNULL(4);

/** Create Silent Payments labeled spend public key.
 *
 *  Given a recipient's spend public key and a label, calculate:
 *
 *      labeled_spend_pubkey = unlabeled_spend_pubkey + label
 *
 *  Returns: 1 if labeled spend public key creation was successful.
 *           0 if spend pubkey and label sum to zero (negligible probability
 *             for honestly generated labels).
 *
 *  Args:                    ctx: pointer to a context object.
 *  Out:    labeled_spend_pubkey: pointer to the resulting labeled spend pubkey.
 *  In:   unlabeled_spend_pubkey: pointer to the recipient's unlabeled spend
 *                                public key.
 *                         label: pointer to the recipient's label.
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_silentpayments_recipient_create_labeled_spend_pubkey(
    const bk383_context *ctx,
    bk383_pubkey *labeled_spend_pubkey,
    const bk383_pubkey *unlabeled_spend_pubkey,
    const bk383_silentpayments_label *label
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3) BK383_ARG_NONNULL(4);

/** Opaque data structure that holds Silent Payments prevouts summary data.
 *
 *  The exact representation of data inside is implementation defined and not
 *  guaranteed to be portable between different platforms or versions. It is
 *  however guaranteed to be 149 bytes in size, and can be safely copied/moved.
 *  This structure does not contain secret data. It can be created with
 *  `bk383_silentpayments_recipient_prevouts_summary_create`.
 */
typedef struct bk383_silentpayments_prevouts_summary {
    unsigned char data[149];
} bk383_silentpayments_prevouts_summary;

/** Compute Silent Payments prevouts summary from prevout public keys and
 *  smallest transaction outpoint.
 *
 *  Given a list of n public keys A_1...A_n (one for each Silent Payments
 *  eligible input) and a serialized outpoint_smallest36, create a
 *  `prevouts_summary` object summarizing the prevout data needed for scanning.
 *
 *  Returns: 1 if prevouts summary creation was successful.
 *           0 if n_pubkeys == 0, the public keys sum to infinity, or the input
 *             hash is not a valid scalar (not a valid Silent Payments
 *             transaction).
 *
 *  Args:                 ctx: pointer to a context object.
 *  Out:     prevouts_summary: pointer to prevouts_summary object containing
 *                             the summed public key and input_hash.
 *  In:   outpoint_smallest36: serialized 36-byte lexicographically smallest
 *                             outpoint from the transaction inputs.
 *                    pubkeys: pointer to an array of pointers to eligible
 *                             input public keys (may be NULL if
 *                             n_pubkeys == 0).
 *                  n_pubkeys: the size of the pubkeys array.
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_silentpayments_recipient_prevouts_summary_create(
    const bk383_context *ctx,
    bk383_silentpayments_prevouts_summary *prevouts_summary,
    const unsigned char *outpoint_smallest36,
    const bk383_pubkey * const *pubkeys,
    size_t n_pubkeys
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3);

/** Type of callback function for label lookups.
 *
 *  Returns: pointer to the 48-byte label tweak if there is a match.
 *           NULL pointer if there is no match.
 *
 *  In:       label48: pointer to the serialized 48-byte label to check
 *                     (computed during scanning).
 *      label_context: pointer to the recipient's label cache.
 */
typedef const unsigned char* (*bk383_silentpayments_label_lookup)(
    const unsigned char *label48,
    const void *label_context
);

/** Found output struct holding a matched output and spending data.
 *
 *            output: the full (x, y) public key for the matched output.
 *             tweak: the 48-byte tweak needed to spend the output (may be all
 *                    zeros if a label tweak negated the output tweak, in which
 *                    case the output is spendable with the untweaked key).
 *  found_with_label: boolean indicating whether the output matched a label.
 *             label: the label used. If found_with_label == 0, set to an
 *                    invalid (all-zero) value.
 */
typedef struct bk383_silentpayments_found_output {
    bk383_pubkey output;
    unsigned char tweak[48];
    int found_with_label;
    bk383_silentpayments_label label;
} bk383_silentpayments_found_output;

/** Scan for Silent Payments transaction outputs.
 *
 *  Given a prevouts_summary object, a recipient's 48-byte scan secret key and
 *  unlabeled spend public key, and the transaction outputs, scan for outputs
 *  belonging to the recipient and return the tweak(s) needed for spending.
 *
 *  If used, `label_lookup` must return a pointer to a 48-byte label tweak if
 *  the label is found, or NULL otherwise. The returned pointer must remain
 *  valid until the next call to `label_lookup` or until this function returns,
 *  whichever comes first.
 *
 *  Scanning is bounded by BK383_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT.
 *
 *  Returns: 1 if output scanning was successful.
 *           0 if n_tx_outputs == 0, prevouts_summary is invalid/corrupted,
 *             scan_key48 is invalid, a derived tweak/output or callback label
 *             tweak is invalid, or arguments are invalid.
 *
 *  Args:                   ctx: pointer to a context object.
 *  Out:          found_outputs: pointer to an array of pointers to found
 *                               output objects (must have length >=
 *                               n_tx_outputs; may be NULL if
 *                               n_tx_outputs == 0).
 *              n_found_outputs: pointer to uint32_t receiving the number of
 *                               outputs found (0 if none; at most
 *                               BK383_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT).
 *  In:              tx_outputs: pointer to the transaction's output public
 *                               keys in transaction (vout) order (may be NULL
 *                               if n_tx_outputs == 0).
 *                 n_tx_outputs: the size of the tx_outputs array.
 *                   scan_key48: pointer to the recipient's 48-byte scan secret
 *                               key.
 *             prevouts_summary: pointer to the transaction prevouts summary.
 *       unlabeled_spend_pubkey: pointer to the recipient's unlabeled spend
 *                               public key.
 *                 label_lookup: optional callback for label lookup (or NULL).
 *                label_context: optional context passed to label_lookup (must
 *                               be NULL if label_lookup is NULL).
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_silentpayments_recipient_scan_outputs(
    const bk383_context *ctx,
    bk383_silentpayments_found_output **found_outputs,
    uint32_t *n_found_outputs,
    const bk383_pubkey * const *tx_outputs,
    size_t n_tx_outputs,
    const unsigned char *scan_key48,
    const bk383_silentpayments_prevouts_summary *prevouts_summary,
    const bk383_pubkey *unlabeled_spend_pubkey,
    bk383_silentpayments_label_lookup label_lookup,
    const void *label_context
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(3) BK383_ARG_NONNULL(6) BK383_ARG_NONNULL(7) BK383_ARG_NONNULL(8);

#ifdef __cplusplus
}
#endif

#endif /* BK383_SILENTPAYMENTS_H */
