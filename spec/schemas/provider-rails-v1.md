# ABSL-RAILS/1: a provider's signed list of delivery rails

Status: draft, implemented in `crates/absl-protocol/src/provider_rails.rs`.

## Purpose

A provider says which rails it pays out on, and for each one the proof it will hand the judges if a payout is disputed. An order can only use a rail on the provider's current list. A rail cannot be listed without a proof, so a rail that leaves no record a judge can check, such as cash in hand, cannot be used at all.

## Record

Variable length, big-endian integers.

| Field | Length | Meaning |
|---|---:|---|
| tag | 16 | `ABSL-RAILS/1`, zero padded |
| chain genesis hash | 32 | |
| provider key | 32 | x-only key of the provider; it signs the list |
| sequence | 8 | each new list must be higher than the last one accepted |
| issued at | 8 | Unix seconds |
| rail count | 1 | 1 to 16 |
| for each rail: name length | 1 | 1 to 64 |
| name | variable | registry name, lowercase letters, digits and hyphens, for example `mpesa-tz`. Its `rail_id` (`spec/schemas/fiat-offer-v1.md`) is what an offer names. |
| currency | 3 | ISO 4217, three uppercase letters |
| proof | 1 | 1 operator statement, 2 bank statement, 3 biller receipt |

The signed list is the record followed by the provider's 64-byte BIP340 signature over `SHA256("ABSL/RAILS/1/sign\0" ‖ record)`.

A list is refused if it is empty, holds more than 16 rails, names a rail twice, has a currency that is not three uppercase letters, or has a proof value other than 1, 2 or 3.

## Proofs

- **Operator statement:** the mobile-money operator's statement of the provider's payouts, with each transfer's transaction code, amount, receiving number and time.
- **Bank statement:** the bank's statement, with each transfer's reference, amount, receiving account and time.
- **Biller receipt:** the biller's receipt for a service paid on the recipient's behalf, such as an electricity token or airtime: receipt or token number, amount, account or meter, and time.

## What the service does

- It keeps the newest list per provider. A list must come from an admitted provider and may be dated at most two minutes ahead. A list with a sequence no higher than the one held is refused, so an old list cannot be replayed to bring a dropped rail back.
- When a provider delivers an order package, the offer's rail must be on its current list in the offer's currency. The order then keeps that rail, its proof, and the list's sequence. A later list does not change an accepted order.

## Limits

The list says what proof a provider will show. It does not prove the provider can pay on the rail, and it says nothing about whether the proof it shows is genuine; that is for the judges, under the evidence rules.
