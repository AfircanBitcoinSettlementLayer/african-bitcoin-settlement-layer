# ABSL Pool Block v1 (working draft)

**Status:** Prototype encoding. The record layout is implemented in Rust but is not ratified, independently implemented, or production audited.

## Purpose and trust model

A pool block is the shared sequencer's public decision record for one provider's collateral pool. The first prototype uses one shared sequencer. Its Schnorr signature proves that the configured sequencer key signed the block; it does not prove that the sequencer was honest, that the collateral is real, or that it did not sign a competing block in another database.

`pool_id` is the immutable collateral-pool identifier defined by [Pool Registration v1](pool-registration-v1.md). One pool belongs to one provider and one separately assigned collateral set. A second pool requires distinct collateral. Orders from one pool cannot use another pool's capacity. The Terms v2 `collateral_set_hash` field carries the pool ID for this proposal.

## Canonical record layout

Integers are unsigned big-endian. Fixed byte arrays are used as-is. The unsigned record has a 220-byte header followed by `entry_count` entries of 82 bytes each. The signed record appends a 64-byte BIP340 Schnorr signature over `SHA256("ABSL/POOLBLOCK/1/sign\\0" || unsigned_record)`.

| Field | Size | Meaning |
|---|---:|---|
| Tag `ABSL-POOLBLOCK/1` | 16 | Version/domain tag |
| Chain genesis hash | 32 | Bitcoin network identifier |
| Pool ID | 32 | Immutable collateral pool identifier |
| Sequencer x-only key | 32 | Key that signs this public history |
| Block sequence | 8 | Starts at 1 for the pool |
| Previous block hash | 32 | Zero for sequence 1; otherwise domain-separated hash of previous unsigned block |
| Window start | 8 | Start of the request collection interval |
| Commit time | 8 | Sequencer's stated block commit time |
| Net base | 8 | Collateral amount less the fee reserve used by this block |
| Aggregate cap | 8 | Maximum active order exposure for this pool |
| Active exposure before | 8 | Previous pool exposure |
| Active exposure after | 8 | Exposure after all accepted entries |
| Available after | 8 | `max(aggregate_cap - active_after, 0)` |
| Unencumbered after | 8 | `max(net_base - active_after, 0)` |
| Entry count | 4 | Maximum 10,000 |

Each entry contains:

| Field | Size | Meaning |
|---|---:|---|
| Queue sequence | 8 | Unique, strictly increasing sequencer-assigned order |
| Order ID | 32 | Opaque order identifier |
| Sats amount | 8 | Full requested principal; never reduced for partial acceptance |
| Request commitment | 32 | Nonzero commitment to private request fields; its preimage format remains to be specified |
| Decision | 1 | `0` accepted, `1` rejected for capacity, `2` rejected by per-order cap, `3` invalid request |
| Reserved | 1 | Must be zero |

## Structural validation

- Chain hash, pool ID, order ID, and request commitment must be nonzero.
- A pool's first block has sequence 1, zero parent hash, and zero starting active exposure.
- Later blocks must increment sequence and link to the prior block hash, same chain, same pool, same sequencer key, and prior active exposure.
- Entries are in strictly increasing queue-sequence order, with unique order IDs in that block.
- The aggregate cap cannot exceed 50% of NetBase; every accepted entry cannot exceed 25% of NetBase or make running exposure exceed the aggregate cap.
- `active_after = active_before + sum(amount for accepted entries)`, with checked arithmetic.
- `available_after` and `unencumbered_after` must equal their formulas above.
- Any unused reserved byte must be zero; unknown decision tags are invalid.

## Limits still to close

The request-commitment preimage and invoice binding are defined in [Order Intent v1](order-intent-v1.md) and [Invoice Binding v1](invoice-binding-v1.md). The reference daemon now implements a UTC minute-boundary queue, per-pool queue positions, signed block construction, durable atomic publication, and block-chain replay checks. These choices remain draft behavior until ratified and independently implemented. Bitcoin collateral verification, secure pool registration, API authentication, retry/idempotency policy, independent conformance vectors, and sequencer outage/equivocation recovery remain open. The invoice remains private until an accepted block is committed.

The public block shows the sequencer's view of capacity and accepted order amounts. It is not independent proof that collateral exists on Bitcoin. Provider and wallet software must fail closed if the sequencer block is absent, stale, invalid, or inconsistent.
