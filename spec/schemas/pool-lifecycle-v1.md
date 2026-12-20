# Pool order lifecycle records, version 1

**Status:** prototype wire format, implemented in the Rust protocol crate. Not audited and not for real funds.

## Purpose

These records publish the time and authority of an order's paid/appeal/release status. The provider's `FIAT_PAID` signature means only “the provider reports fiat paid.” It does not prove fiat delivery or Lightning settlement.

### Block boundary

This lifecycle format implements Block 4's paid-order timer and appeal handoff. A no-appeal order can be released after the full 30-minute window. A timely appeal moves the order into disputed exposure and permanently disables automatic timer release. **Silent provider (2026-12-14).** If the provider reports nothing, the payer may appeal once 55 minutes (the longest invoice lifetime, 10 minutes, plus the longest 45-minute delivery class) have passed since the accepting pool block. That path has no closing time, and after it is used the provider can no longer report `FIAT_PAID` for that order. The sequencer uses one public bound for every order because it cannot see the private fiat offer; a fast-class order therefore waits longer than its own deadline. The appeal uses the same `Appeal` action bytes and the same payer key check. The sequencer does not know whether the payer paid; an appeal on an unpaid order is a matter for the case. Block 4 does not decide the dispute or pay a claimant; Block 5 must define and implement that final outcome. An appealed order remains encumbered until a valid Block 5 terminal event is appended. Invoice issuance, the payment window (up to 10 minutes, set in the Terms), unpaid-invoice expiry, and late-payment correction are Block 2 responsibilities.

## Actor action

`PoolOrderActionV1` is 265 bytes, big-endian integers, fixed-width fields:

| Field | Bytes |
|---|---:|
| Tag `ABSL-OACTION/1\0\0` | 16 |
| Chain genesis hash | 32 |
| Pool ID | 32 |
| Accepted pool-block sequence | 8 |
| Queue sequence | 8 |
| Order ID | 32 |
| Exact order sats | 8 |
| Private request commitment | 32 |
| Action kind (`1=FIAT_PAID`, `2=APPEAL`) | 1 |
| Actor x-only BIP340 key | 32 |
| Actor BIP340 signature | 64 |

The signature digest is SHA256 of `ABSL/OACTION/1/sign\0 || encoded action fields through actor key`. The provider key registered for the pool must sign `FIAT_PAID`; the wallet key bound to the accepted order intent must sign `APPEAL`. `RELEASE` is not a caller-submittable action.

## Sequencer lifecycle event

`SignedPoolLifecycleEventV1` is 377 bytes. It contains the same order/action identity, an event sequence, prior event hash, sequencer append time, actor signature, and sequencer BIP340 signature. The sequence starts at 1 for each pool; the first prior hash is zero. Later events must reference the hash of the immediately preceding encoded signed event. The 30-minute deadline is computed from the sequencer append time of `FIAT_PAID`, never a provider-supplied timestamp.

The sequencer accepts one provider `FIAT_PAID` action, then at most one timely payer appeal; an appeal at the exact deadline is timely. If no appeal exists, the sequencer may append a `RELEASE` at or after the deadline. A release has zero actor key/signature and is authorized by the sequencer signature. Appeal prevents automatic release. Disputed exposure remains active until a separately specified final dispute resolution event exists.

## Current HTTP surface

- `POST /v1/pools/{pool_id}/orders/{order_id}/actions` with JSON `{ "record_hex": "..." }` accepts a signed actor action and returns the sequencer-signed event.
- `GET /v1/pools/{pool_id}/events` returns the signed event history in sequence order.

The daemon's one-minute worker appends due no-appeal releases before calculating that minute's next pool block. Admission replay validates event signatures, chain continuity, accepted-order binding, actor identity, and lifecycle ordering. Pool-block successors may show lower active exposure as a result of that replay. Independent clients must verify the complete lifecycle history before trusting that decrease.

## Known boundaries

This does not prove fiat delivery, prove Lightning payment settlement, define a dispute panel/decision/payout, handle Block 2 unpaid-invoice expiry or the 14-day late-payment correction, authenticate public HTTP clients, or prove Bitcoin collateral. These are explicit boundaries for later blocks, not conditions that cause Block 4's no-appeal timer to release an appealed order. The sequencer is a trusted single service. The record format is a prototype and has no published independent implementation or frozen conformance vectors yet.
