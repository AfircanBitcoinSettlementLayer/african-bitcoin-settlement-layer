# Fiat Offer v1 (working draft)

**Status:** working-draft record implemented in Rust. Not ratified, not independently cross-implemented, not for real funds.

**Why it exists.** Terms v2 binds the sats, the invoice, and the refund commitment. It does not say what the provider promised to deliver. Without that, a dispute panel has no signed record to judge "the right amount, to the right recipient, in time" (security gap G3). The fiat offer is that record.

**Who signs.** The provider signs the offer. The payer countersigns to accept it. Only the accepted form belongs in an order package. A payer that wants ABSL protection must not pay an invoice that has no accepted offer, and a provider must not report `FIAT_PAID` without one.

**Privacy class.** D1, party-only. No field of this record is published. It is shown to authorized reviewers in a dispute.

## Canonical bytes

The offer is 345 bytes. Integers are unsigned big-endian.

| # | Field | Bytes | Notes |
|---|---|---|---|
| 1 | tag | 16 | `ABSL-OFFER/1` padded with four zero bytes |
| 2 | chain_genesis_hash | 32 | |
| 3 | pool_id | 32 | |
| 4 | order_id | 32 | |
| 5 | sats_amount | 8 | exact invoice principal |
| 6 | request_commitment | 32 | commitment of the payer's signed order intent |
| 7 | terms_digest | 32 | digest of the Terms v2 record that carries the invoice |
| 8 | provider_key | 32 | x-only |
| 9 | payer_key | 32 | x-only; must be the key that signed the intent |
| 10 | currency | 3 | ISO 4217, three uppercase ASCII letters |
| 11 | local_amount_minor | 8 | amount the recipient must receive, minor units, excluding rail fees |
| 12 | rail_id | 32 | `SHA256("ABSL/RAIL/1\0" || rail_name)` |
| 13 | delivery_kind | 1 | 1 = money to the recipient, 2 = service paid for the recipient |
| 14 | delivery_class | 1 | 1 = fast (max 900 s), 2 = standard (max 2,700 s) |
| 15 | delivery_window_seconds | 4 | must equal the Terms `window_seconds` |
| 16 | recipient_commitment | 32 | see below |
| 17 | issued_at | 8 | Unix seconds |
| 18 | expires_at | 8 | Unix seconds; at most 180 s after `issued_at` |

Signed offer: the 345 bytes followed by the provider's 64-byte BIP340 signature (409 bytes). Accepted offer: the signed offer followed by the payer's 64-byte BIP340 signature (473 bytes).

## Digests and signatures

- Offer digest (how other records and case files name the offer): `SHA256("ABSL/OFFER/1/digest\0" || offer_bytes)`.
- Provider signs `SHA256("ABSL/OFFER/1/sign\0" || offer_bytes)`.
- Payer signs `SHA256("ABSL/OFFER/1/accept\0" || offer_bytes || provider_signature)`. Because the provider signature is inside the payer's message, a provider cannot re-sign different terms and reuse the payer's acceptance.

## Rail and recipient

`rail_name` is a registry name of lowercase ASCII letters, digits, and hyphens, 1 to 64 bytes, for example `mpesa-tz`. The rail registry that maps each name to a delivery class is not yet published.

`recipient_commitment = SHA256("ABSL/RECIPIENT/1\0" || rail_id || salt_32 || len_u16_be || identifier)`. The identifier is the phone number, account, or meter number, 1 to 128 bytes. The salt is 32 fresh random bytes and must not be all zero. The payer keeps the salt and identifier and opens the commitment to reviewers only in a dispute. A plain hash of a phone number is guessable and is not a private commitment.

## Validation

Reject: any all-zero identifier, commitment, or rail; zero `sats_amount` or `local_amount_minor`; a currency that is not three uppercase ASCII letters; an unknown kind or class; a window of zero or above the class limit; `provider_key` equal to `payer_key`; invalid x-only keys; `expires_at` not after `issued_at` or more than 180 seconds later; wrong length; wrong tag.

## Binding to the order

`verify_for_order` requires all of the following to match: chain, pool, order, and sats against the signed intent and the invoice binding; `request_commitment` against the signed intent; `payer_key` against the intent's signing key; `terms_digest` against the Terms record and the invoice binding; `delivery_window_seconds` against the Terms; `provider_key` against the invoice binding.

## What it proves and what it does not

It proves the provider promised these delivery terms for this order and the payer accepted them. It does not prove the Lightning payment settled, that anything was delivered, or that the recipient identifier belongs to the intended person.

## Open items

- Which event starts the delivery window. The working reading is payment settlement as recorded by the sequencer; the lifecycle rule must adopt it. The relay records when the payer accepted, which is a second candidate.
- The rail registry and its class mapping.
- How a `Service` delivery is evidenced (token, receipt number). The five-point delivery test in the Rulebook was written for money transfers.
- Retention of the relayed offer after an order closes. Storage and private relay are defined in [`relay-access-v1.md`](relay-access-v1.md): the sequencer stores the provider's signed offer, records the payer's acceptance, and refuses `FIAT_PAID` without it.
- An exchange-rate field is deliberately absent. The promise is the local amount; the rate is whatever those two numbers imply.

Vector: [`../vectors/fiat-offer-v1/`](../vectors/fiat-offer-v1/).
