Silent Payments for bk383 and bk511
===================================

The `silentpayments` module (`bk/include/bk383_silentpayments.h` and
`bk/include/bk511_silentpayments.h`) adapts upstream libsecp256k1's BIP 352
Silent Payments implementation to `bk383` (`L = 48`) and `bk511` (`L = 64`).

## Full `(x, y)` public keys

Because `bk383` and `bk511` use full `(x, y)` public keys (`bk*_pubkey`,
serialized in `L` bytes with y-parity in bit 7 of byte 0) rather than x-only
keys:

- **Sender inputs**: both `keypairs` and `seckeys` correspond directly to
  their full public keys (`sk * G`); no parity negation is applied.
- **Generated & scanned outputs**: `generated_outputs` and `tx_outputs` are
  full `bk*_pubkey` values (`spend_pubkey + t_k * G`); no parity negation is
  applied.
- **Prevouts summaries**: `bk*_silentpayments_recipient_prevouts_summary_create`
  takes a single array of `bk*_pubkey` pointers.
- **Label scanning**: each non-matching transaction output has a single unique
  label candidate `tx_output - unlabeled_output` (no `+/-y` parity ambiguity),
  batched in groups of `8` with Montgomery batch inversion.

## Domain-separated scalar hashing

All scalar hashes use paired BIP340 tagged SHA-256 hashes (matching
`bip-bk-schnorr`): take the first `L` bytes of
`TaggedSHA256(tag "/0", msg) || TaggedSHA256(tag "/1", msg)`, clear bit 7 of
byte 0 (so the integer lies in `[0, 2^(8*L - 1))`), and reject `0` or values
`>= n` (same rejection rule as BIP 352, adapted to full xy keys and `L`-byte
paired tagged hashes; rejection probability `< 2^-190` for `bk383` and
`< 2^-254` for `bk511`):

- **Inputs hash**: base tag `BK_NAME "/SilentPayments/Inputs"`, message
  `outpoint_smallest36 || ser_compressed(A_sum)`.
- **Output tweak `t_k`**: base tag `BK_NAME "/SilentPayments/SharedSecret"`,
  message `ser_compressed(shared_secret) || be32(k)` (where `shared_secret` is
  the `L`-byte compressed point).
- **Label tweak for integer `m`**: base tag `BK_NAME "/SilentPayments/Label"`,
  message `scan_secret_key (L bytes) || be32(m)`.

where `BK_NAME` is `"BK383"` or `"BK511"` and `ser_compressed(P)` is the
`L`-byte compressed point serialization.

## Spending found outputs

For each entry in `found_outputs[0..n_found_outputs-1]`, `tweak` already
includes the label tweak when `found_with_label != 0`:

- Add `tweak` to the recipient's unlabeled `spend_seckey` using
  `bk*_ec_seckey_tweak_add` (which accepts an all-zero tweak as a no-op, so
  even the degenerate case where `label_tweak == -t_k` produces an all-zero
  `tweak` and works seamlessly with the same code path).
- The resulting secret key matches `found_outputs[i]->output` directly and can
  sign directly with `bk*_schnorrsig_sign32` / `bk*_schnorrsig_sign_custom`.
