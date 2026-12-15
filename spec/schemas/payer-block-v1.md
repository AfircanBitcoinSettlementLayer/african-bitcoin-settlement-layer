# Payer Block v1, the per-payer limit and pool status (working draft)

**Status:** working-draft record and rules implemented in Rust on 2026-12-14. Not ratified, not independently cross-implemented, not for real funds.

**Why it exists.** ABSL has no appeal bond: payers are registered businesses, and a bond would mean someone holds money. Abuse is limited in three other ways, all enforced by the sequencer when an order intent is submitted. A payer cannot hold more than a fixed share of one pool. A provider can refuse a payer in its own pool. And every pool's cover and track record are public.

## 1. Per-payer limit

```text
NetBase          = max(C - F_res, 0)
payer limit      = floor(NetBase / 4)        # 25% of NetBase, per payer, per pool
payer exposure   = sum of that payer's orders in the pool that are queued,
                   accepted and open, reported paid, or under appeal
```

A new intent is refused when `payer exposure + sats_amount > payer limit`. An order stops counting when a block rejects it or when it is released after the appeal window with no appeal. An appealed order keeps counting until its case is final. An exact retry of an order already queued is not a new order.

With the aggregate cap at 50% of NetBase, no payer can hold more than half of a pool's usable capacity, and at least two payers always fit. The limit is checked at admission, not inside the pool block, so a pool block's public bytes do not change and do not reveal payer keys.

## 2. Payer block record: canonical bytes

The record is 153 bytes. Integers are unsigned big-endian.

| # | Field | Bytes | Notes |
|---|---|---|---|
| 1 | tag | 16 | `ABSL-PBLOCK/1` padded with three zero bytes |
| 2 | chain_genesis_hash | 32 | |
| 3 | pool_id | 32 | the provider's own pool |
| 4 | provider_key | 32 | x-only; must equal the pool registration's provider key |
| 5 | payer_key | 32 | x-only; must differ from the provider key |
| 6 | blocked | 1 | `1` refuses new orders, `0` lifts the block |
| 7 | issued_at | 8 | Unix seconds |

Signed record: the 153 bytes, then the provider's 64-byte BIP340 signature (217 bytes). The provider signs `SHA256("ABSL/PBLOCK/1/sign\0" || record_bytes)`.

Reject: zero chain hash, pool ID or `issued_at`; provider key equal to payer key; invalid x-only key; a flag other than 0 or 1; wrong length; wrong tag; bad signature.

### Block rules

- Only the pool's registered provider can issue an instruction for that pool.
- The block applies to new intents in that pool only. The payer stays registered and can use every other pool. Network-wide suspension is a separate registry action.
- Orders already queued or open are not affected: the payer can still accept the fiat offer, appeal, and be refunded.
- An instruction is applied only if its `issued_at` is newer than the stored one for the same payer, so an old "unblock" cannot be replayed. An `issued_at` more than 60 seconds in the future is refused. An exact retry succeeds.
- A block is the provider's business decision. It is not a finding against the payer and carries no reason.

## 3. Pool status

`GET /v1/pools/{pool_id}/status` returns, from the registration, the collateral verification state and the signed ledger:

| Field | Meaning |
|---|---|
| `covered` | `true` only when collateral is currently verified, the pool is not halted, queued plus open exposure fits inside NetBase, and the fee gauge is not `short` or `stale` |
| `collateral_verified`, `halted` | the two inputs to `covered` |
| `collateral_sats`, `fee_reserve_sats`, `net_base_sats`, `aggregate_cap_sats`, `payer_cap_sats` | the pool's registered amounts and derived limits |
| `queued_sats`, `open_exposure_sats` | intents waiting for a block; accepted orders not yet released |
| `orders_accepted`, `orders_open`, `orders_closed_without_appeal`, `orders_appealed` | counts |
| `committee` | `stage`, `key_holders`, `signatures_needed` and the stage's collateral limits, or `null` if no verifier has recorded a stage; see [`committee-stages-v1.md`](committee-stages-v1.md) |
| `fee_gauge` | `state`, `feerate_sat_per_vb`, `observed_at`, `required_reserve_sats`; see [`fee-gauge-v1.md`](fee-gauge-v1.md) |
| `no_appeal_rate_bps` | `orders_closed_without_appeal / (orders_closed_without_appeal + orders_appealed)` in basis points; `null` until one order has finished |

## Routes (prototype sequencer)

| Route | Purpose | Authenticated by |
|---|---|---|
| `GET /v1/pools/{pool_id}/status` | public cover and track record | none |
| `POST /v1/pools/{pool_id}/payer-blocks` | provider blocks or unblocks a payer, body `{"record_hex":"..."}` | provider signature on the record |
| `GET /v1/pools/{pool_id}/payer-blocks/{payer_key}` | current instruction for a payer | none |

## What it proves and what it does not

`covered` restates what this sequencer has recorded and what its collateral verifier last confirmed. It is not an independent audit, and a reader who wants certainty must check the collateral outputs on Bitcoin and replay the pool's signed blocks and events. The track record counts appeals; it cannot show a delivery that never happened and was never appealed. The per-payer limit is per payer key: one business holding several registered keys is limited only by its registration.

## Open items

- The 25% share is a working number.
- Whether a set number of lost appeals leads to network-wide suspension. Not adopted.
- Releasing a payer's exposure when an appealed case becomes final depends on the dispute-to-payout path (work order G5).
- The status route has no rate limit (work order G7).
