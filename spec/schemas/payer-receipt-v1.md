# ABSL payer payment receipt v1 (draft)

**Status:** implemented draft; not ratified or independently cross-implemented.

This record is a wallet-signed claim that the payer says a specific invoice was
paid. It is attribution and dispute evidence, not a Lightning settlement proof.
It contains no preimage. The invoice creator already knows a BOLT11 invoice's
preimage, so learning that preimage does not independently establish payment to
an outside verifier.

## Canonical bytes

All integers are unsigned big-endian. Hashes and keys are fixed-width raw
bytes. The record is exactly 214 bytes; the signed wire item is exactly 278
bytes with the 64-byte BIP340 signature appended.

| Offset | Width | Field | Validation |
|---:|---:|---|---|
| 0 | 14 | ASCII `ABSL-PAYMENT/1` | Exact bytes |
| 14 | 32 | Bitcoin chain genesis hash | Nonzero; exact Terms match |
| 46 | 32 | Payer wallet x-only public key | Valid secp256k1 point |
| 78 | 32 | Order ID | Nonzero; exact Terms match |
| 110 | 32 | Terms digest | Nonzero; recomputed from exact Terms |
| 142 | 32 | Invoice payment hash | Nonzero; exact Terms match |
| 174 | 8 | Paid principal sats | `u64` big-endian; positive; exact Terms match |
| 182 | 32 | Random report ID | Nonzero; unique per payer report |

Signature digest:

```text
SHA256(ASCII("ABSL/PAYMENT/1/sign") || 0x00 || canonical_record)
```

The payer key must be bound to the order by the wallet/provider session that
requested the invoice. The receipt is not self-authenticating evidence of a
real-world identity. Providers must deduplicate `report_id` and reject replay
across a different order or Terms digest.

## Verification and limits

The verifier checks the signature, selected payer key, Terms digest, chain,
order ID, payment hash, and exact amount. A valid receipt proves only that the
selected key signed the statement. The provider's authenticated Lightning
backend remains the operational source of invoice settlement state in the
current design. Backend status is an attestation, not public cryptographic
proof. A missing or conflicting status remains unknown; this receipt alone
must not promote the order to settled.

The current Rust type is
`receipts::SignedPayerPaymentReceiptV1`. Its fixed test key and expected bytes
are in `spec/vectors/payer-receipt-v1/`.
