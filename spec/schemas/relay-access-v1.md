# Relay Access v1 and the private order relay (working draft)

**Status:** working-draft record and routes implemented in Rust. Not ratified, not independently cross-implemented, not for real funds.

**Why it exists.** The sequencer's public ledger carries only commitments. The records an order needs to proceed are private to its two parties: the signed intent, the invoice, the Terms, the invoice binding, and the fiat offer. The sequencer relays these between payer and provider and refuses a `FIAT_PAID` report until the payer's accepted offer is on record. This is the same path for every payer: a wallet, an NGO, a betting company, or another provider.

**Privacy class.** The relay record is D1 (party-only). The access record itself carries only keys, identifiers and a time.

## Access record: canonical bytes

The record is 120 bytes. Integers are unsigned big-endian.

| # | Field | Bytes | Notes |
|---|---|---|---|
| 1 | tag | 16 | `ABSL-RELAY/1` padded with four zero bytes |
| 2 | pool_id | 32 | |
| 3 | order_id | 32 | |
| 4 | party_key | 32 | x-only; the payer's intent key or the pool's provider key |
| 5 | issued_at | 8 | Unix seconds, caller's clock |

Signed record: the 120 bytes, then the party's 64-byte BIP340 signature (184 bytes). The party signs `SHA256("ABSL/RELAY/1/sign\0" || record_bytes)`.

Reject: all-zero pool or order ID; `issued_at` of zero; invalid x-only key; wrong length; wrong tag; bad signature. A relay also rejects a record whose pool or order differs from the one requested, or whose `issued_at` is more than 60 seconds from the relay's clock.

## Routes (prototype sequencer)

| Step | Who | Route | Authenticated by |
|---|---|---|---|
| 1 | payer | `POST /v1/intents` | the signed intent; the payer must hold a current `ABSL-PAYER/1` registration |
| 2 | sequencer | commits the pool block that accepts or rejects the order | sequencer signature on the block |
| 3 | provider | `GET /v1/pools/{pool}/orders/{order}/relay` | header `x-absl-relay-access` (hex signed access record) from the pool's provider key |
| 4 | provider | `POST /v1/pools/{pool}/orders/{order}/package` | the provider signatures on the invoice binding and the fiat offer |
| 5 | payer | `GET /v1/pools/{pool}/orders/{order}/relay` | header `x-absl-relay-access` from the intent's payer key |
| 6 | payer | `POST /v1/pools/{pool}/orders/{order}/offer-acceptance` | the payer countersignature on the offer |
| 7 | payer | pays the Lightning invoice | outside ABSL |
| 8 | provider | `POST /v1/pools/{pool}/orders/{order}/actions` with `FIAT_PAID` | provider signature on the action |

The package body is JSON: `invoice_bolt11`, `terms_hex`, `signed_invoice_binding_hex`, `signed_fiat_offer_hex`. The relay read returns `party`, `intent_hex`, `signed_pool_registration_hex`, `signed_pool_block_hex`, `package` (or null), `accepted_fiat_offer_hex` (or null) and `accepted_at` (or null).

## Relay rules

- Nothing is readable or deliverable for an order until a committed block accepted it. A read that fails for any reason returns the same refusal, so the route does not reveal which orders exist.
- Only the order's payer key and the pool's provider key can read. A registered payer of another order is refused.
- A package is stored only if the binding and offer are signed by the pool's registered provider and every record matches the accepted intent, the accepting block, the Terms digest, and the pool's collateral policy. The offer and invoice must still be valid by the relay's clock.
- One package per order. An exact retry succeeds; a different second package is refused, because the payer may already be reading the first.
- Only the exact offer the provider delivered can be accepted, by the payer it names, inside the offer's validity window by the relay's clock. One acceptance per order.
- `FIAT_PAID` is refused with a distinct error until an acceptance is recorded. The silent-provider appeal is unaffected: a payer whose provider never delivers a package can still appeal after the public delay.

## What it proves and what it does not

It proves the provider delivered these exact signed terms for this accepted order and the payer countersigned them before any `FIAT_PAID` report. The relay does not parse the BOLT11 string: the payer must decode the invoice and compare its payment hash, amount, expiry and payee with the Terms before paying. It does not prove the Lightning payment settled or that anything was delivered. Without TLS the relay read is not confidential and an access record can be replayed for up to 60 seconds.

## Open items

- Transport security, rate limits and operator authentication (work order G7).
- An independent BOLT11 decoder at the relay (work order G8).
- Whether the delivery window starts at the relay's recorded `accepted_at`. The relay stores that time; no rule uses it yet.
- Retention and deletion of relay records after an order closes.
- The provider service does not yet call these routes itself; a provider operator drives them with its own client.
