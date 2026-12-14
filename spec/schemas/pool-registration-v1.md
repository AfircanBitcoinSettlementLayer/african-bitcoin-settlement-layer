# Pool Registration v1 (working draft)

This registration gives one shared sequencer a stable identity for a provider's one collateral pool. It records the amount and policy the sequencer verified before accepting insured orders. A provider must use a separate verified collateral set for every additional pool.

## Identity

`outpoint_set_commitment` is `SHA256("ABSL/OUTPOINT-SET/1\0" || count_u32_be || sorted_outpoints)`. Each outpoint is `txid[32] || vout_u32_be`; txids use Bitcoin wire/internal byte order. Sort lexicographically by the 32 txid bytes and then numerically by vout. Reject empty sets and duplicates.

`pool_id` is `SHA256("ABSL/POOL-ID/1\0" || chain_genesis_hash || provider_key || collateral_policy_hash || outpoint_set_commitment)`. The Terms v2 `collateral_set_hash` field carries this `pool_id` for this proposal. Registration must reject an outpoint already assigned to another active pool, including one owned by the same provider.

## Record

All integers are unsigned big-endian. The unsigned record is 304 bytes. A signed record appends a 64-byte BIP340 signature by the configured sequencer over `SHA256("ABSL/POOLREG/1/sign\0" || record)`.

| Field | Bytes | Meaning |
|---|---:|---|
| Tag `ABSL-POOLREG/1\0\0` | 16 | Version tag |
| Chain genesis hash | 32 | Bitcoin network |
| Pool ID | 32 | Derived identity above |
| Provider x-only key | 32 | Provider identity |
| Collateral policy hash | 32 | Script/descriptor policy commitment |
| Outpoint-set commitment | 32 | Exclusive collateral membership |
| Verification reference | 32 | Commitment/id for retained verifier evidence |
| Collateral sats | 8 | Verified current sum |
| Fee reserve sats | 8 | Reserved fee amount |
| Aggregate cap sats | 8 | At most 50% of `max(collateral - fee reserve, 0)` |
| Sequencer x-only key | 32 | Registry authority |
| Registry sequence | 8 | Starts at one |
| Previous registration hash | 32 | Zero initially; prior record hash thereafter |

Before signing, the sequencer must independently verify each outpoint is on the selected network, confirmed to the required depth, unspent, controlled by the committed policy, and not assigned to another pool. The signature only attests what the sequencer accepted; wallets still need a defined evidence/checkpoint policy to independently validate those facts. The reference sequencer can import and persist a sequencer-signed registration and rejects a duplicate pool or identical outpoint-set commitment. It has no Bitcoin RPC verifier, canonical descriptor parser, proof validation, or detection of partially overlapping outpoint sets, so it does not prove collateral exclusivity or existence.
