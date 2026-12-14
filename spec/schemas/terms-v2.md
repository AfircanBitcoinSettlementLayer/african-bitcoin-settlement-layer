# ABSL-TERMS/2 — implementation proposal

**Status:** Draft proposal; not ratified or frozen. The record below makes the
current implementation baseline executable. Interoperability must wait until
the field layout and vectors are ratified and a separately written encoder
reproduces them.

## Purpose

This private, fixed-width record binds one order to a Bitcoin chain, a Lightning
invoice, an exact satoshi principal, an on-chain refund commitment, the
collateral set and policy, and the keys/committee that authorize its exposure
record. It contains no free-form text, invoice string, refund script, preimage,
or payer identity. Those values are either validated elsewhere or kept private.

## Canonical byte layout

All offsets are zero-based. Integers are unsigned big-endian. Hashes and keys
are raw fixed-width bytes. The record has exactly 337 bytes; decoders MUST reject
short, long, unknown-version, and semantically invalid records.

| Offset | Width | Field | Validation |
|---:|---:|---|---|
| 0 | 12 | ASCII tag `ABSL-TERMS/2` | Exact bytes |
| 12 | 32 | Bitcoin chain genesis hash | Display-order bytes; nonzero |
| 44 | 32 | Order identifier | Nonzero |
| 76 | 32 | BOLT invoice payment hash | Nonzero; cross-check against invoice |
| 108 | 8 | Exact invoice principal in sats | `u64` big-endian; greater than zero |
| 116 | 8 | Invoice creation Unix time, seconds | Cross-check against invoice |
| 124 | 8 | Invoice expiry Unix time, seconds | Greater than creation; at most 60 seconds later |
| 132 | 4 | Delivery window duration, seconds | `u32` big-endian; greater than zero |
| 136 | 32 | On-chain refund commitment | Nonzero; script and salt remain private |
| 168 | 32 | Collateral-set hash | Nonzero |
| 200 | 32 | Collateral-policy hash | Nonzero |
| 232 | 8 | Provider log-key epoch | `u64` big-endian; starts at 1 and increases on key rotation |
| 240 | 32 | Provider log-key reference | Valid x-only secp256k1 point |
| 272 | 33 | Lightning payee node ID | Valid compressed secp256k1 point |
| 305 | 32 | Parameter-set hash | Nonzero; commits to the versioned canonical admission-parameter record |

The record intentionally has no variable-length or text fields. This draft replaces the earlier, unratified committee-epoch and board-set meanings at the same offsets with provider-key epoch and parameter-set hash. Because no interoperable version has been ratified, the earlier draft vector is superseded. After ratification, any field-layout or meaning change requires a new version tag and new vectors.

## Digest

`terms_digest = SHA256(ASCII("ABSL/TERMS/2/digest") || 0x00 || canonical_record)`.
The digest is a binding identifier, not a provider signature or payment proof.
Signatures and invoice settlement evidence use their own protocol records and
domain separation. The parameter-set hash MUST be the SHA-256 digest under
`ABSL/PARAMSET/1/hash\0` of the canonical parameter record for the order. The
parameter-record wire schema and digest vector are not yet frozen, so this
Terms proposal is not yet ready for independent interoperability.

## Cross-checks outside the record

Before payment, the wallet/provider must parse the actual BOLT invoice and
require that its payment hash, whole-sat amount, creation time, expiry, and
payee identity match these fields. It must also verify the chain genesis hash
against the selected Bitcoin network. This module validates structure and
cryptographic key encodings; it does not query a node, verify a Lightning
payment, or prove collateral exists.

## Open ratification items

- Confirm the exact field list and order above against the current master
  Rulebook and independent protocol review.
- Define and ratify the canonical parameter-registry record and its `ABSL/PARAMSET/1/hash\0` vector; it must cover cap formulas and any active limits without duplicating the collateral-policy hash.
- Confirm the timestamp convention and invoice parser's creation-time
  interpretation.
- The existing Reserve/1 route uses a provider-local signed log for compatibility. The current target design is a shared sequencer that commits public per-pool blocks; that design is still a working draft and is not wired into the live order API. Optional provider-signed checkpoints in the legacy format are not independent witnesses.
- Obtain a second implementation by a different author and compare all bytes
  and digest outputs before freezing the format.
