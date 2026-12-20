# ABSL-FAULT/1 and ABSL-HANDOVER/1: a sequencer caught cheating, and a new key

Status: draft, built 20 December 2026. Code: `crates/absl-protocol/src/sequencer_handover.rs`.

## The proof: ABSL-FAULT/1

Two `ABSL-HEAD/1` heads (see [`ledger-head-v1.md`](ledger-head-v1.md)) signed by one sequencer key for one pool on one chain that cannot both be true: the same block number with two block hashes, the same event count with two latest events, the same number of judge lists with two commitments, or counters that crossed. Anyone can check it with the sequencer's public key alone.

| Field | Bytes |
|---|---|
| tag `ABSL-FAULT/1` padded with zeros | 16 |
| first signed head | 308 |
| second signed head | 308 |

Total 632 bytes. Decoding fails unless the heads prove a fault. `fault_hash` is SHA-256 of the 632 bytes.

## What follows

A service shown a proof against its own key freezes it: it accepts no new order intent (HTTP 423), commits no block that accepts orders, and registers no pool. Everything already promised goes on, because none of it depends on the sequencer being honest: a refund the provider signed in advance still needs only the key holders, appeals are still judged and every decision still follows from signed votes, renewals and exits still need only the provider and the key holders. A frozen key signs no more heads, so its record ends where the proof was shown and a handover can name its last head; what happens after is still in the public events. Key holders countersign nothing more for a frozen key. The first proof for a key is kept; another changes nothing.

## The approval: ABSL-HANDOVER/1

One key holder's approval of a new sequencer key for one pool. Signed by the key holder's committee key: BIP340 over `SHA256("ABSL/HANDOVER/1/sign\0" || record)`.

| Field | Bytes |
|---|---|
| tag `ABSL-HANDOVER/1\0` | 16 |
| chain_genesis_hash | 32 |
| pool_id | 32 |
| old_sequencer_key (the frozen key) | 32 |
| new_sequencer_key | 32 |
| fault_hash | 32 |
| last_head_hash: the pool's latest head, or zero if it has none | 32 |
| committee_key (signer) | 32 |
| issued_at, big-endian seconds | 8 |

248 bytes, then the 64-byte signature. The old and new keys must differ.

A set of approvals counts when every approval verifies; all name the same chain, pool, old key, new key, fault and last head; the fault proves the old key cheated on that chain; each signer is one of the pool's committee keys, each counted once; and there are at least as many as the pool's collateral needs to spend: 2 of 3, 4 of 5, 6 of 9.

## Handing a pool over

- The key holders sign only when nothing is open in the pool (no open order, no exposure) and the head they kept is the service's latest.
- The frozen service takes the approvals at `POST /v1/pools/{pool}/handover`. It checks the fault is against its own key, that the pool is the latest of its chain, that nothing is open and that `last_head_hash` is its latest head. Then it does nothing more for the pool and stops watching its collateral.
- The new service takes the pool on through `register-pool` with the approvals. They must name its key. It checks the seats and the collateral on both nodes as for a new pool, except that the notes are as the old service left them (up to twenty, the largest counted as a full note) and the collateral may be short of the stage's size, as after a refund. It keeps the proof, so it knows the old key is not to be trusted.

No coin moves: the sequencer key is not in the collateral's script.

## What this does not do

It does not prove the new sequencer is honest; it is watched the same way. It does not punish the operator beyond its role: the operator holds no collateral. A frozen service that refuses to accept the handover cannot stop the new service from taking the pool on.
