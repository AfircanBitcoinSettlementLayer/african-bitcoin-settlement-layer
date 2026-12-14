# ABSL-RESERVE/1 (draft)

**Status:** implementation draft; not ratified and not independently cross-implemented.

This record is the provider's signed statement that one order reserves a sats
amount under a particular Terms record. The wallet must already know which
provider identity it selected and must compare the embedded Terms digest with
the exact Terms record it received.

## Canonical record bytes

All integers are unsigned big-endian. Hashes and public keys are raw fixed-width
bytes. No text, optional fields, or alternate encodings are allowed.

| Offset | Width | Field |
| ---: | ---: | --- |
| 0 | 14 | ASCII `ABSL-RESERVE/1` |
| 14 | 32 | Bitcoin chain genesis hash |
| 46 | 32 | Provider ABSL log key, secp256k1 x-only public key |
| 78 | 32 | Order ID |
| 110 | 32 | `TermsV2::digest()` for this invoice/order |
| 142 | 8 | Reserved principal, sats |
| 150 | 8 | Provider log sequence, starting at 1 |
| 158 | 32 | Previous canonical record hash; all zero for the first record |

The record is exactly **190 bytes**. Its signature is a 64-byte BIP340
Schnorr signature over:

```text
SHA256("ABSL/RESERVE/1/sign\0" || canonical_record_bytes)
```

The full signed wire item is exactly **254 bytes**: the 190 record bytes
followed by the 64 signature bytes. The linked record hash is:

```text
SHA256("ABSL/RESERVE/1/hash\0" || canonical_record_bytes)
```

## Wallet checks

Before accepting the reservation, a wallet checks the exact length and tag,
field constraints, signature, expected provider key, and the complete Terms
record. The reservation's Terms digest, chain genesis, order ID, and sats amount
MUST equal the values in that Terms record. When the wallet has the prior log
record, it also checks sequence increment and parent hash. The Rust wallet
entry point for this full comparison is `verify_reservation_for_terms`; the
digest-only helper is a lower-level check and is not sufficient by itself for
order admission. A record signature authenticates a provider statement. By
itself, it does not prove that collateral exists, capacity was calculated
honestly, payment settled, or no conflicting branch exists.

Sequence numbers start at 1. The first record MUST use an all-zero previous
record hash. Every later record MUST use a nonzero previous record hash and
MUST be checked against the actual preceding record: same chain and provider,
sequence incremented by exactly one, and parent hash equal to the preceding
record's canonical record hash. A nonzero parent alone is not proof of a valid
history.

This draft defines only the initial reservation receipt and its linear hash
link. It does not define signed lifecycle transitions, checkpoints,
cross-provider fork detection, key rotation/revocation, or durable atomic
storage of the signature alongside the reservation. Those need their own
specification before an insured service.
