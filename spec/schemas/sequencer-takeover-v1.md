# ABSL-TAKEOVER/1: a standby carries a silent pool on

Status: draft, built 23 December 2026. Code: `crates/absl-protocol/src/sequencer_takeover.rs`, `apps/absl-sequencerd/src/standby.rs`, `apps/abslctl/src/keyholder.rs`.

## Standbys

A pool entry may name standby sequencers, in order: `"standbys": [{"sequencer_key": hex, "service": "host:port"}]`. The active service records and publishes them. A standby is started with `ABSL_STANDBY_FILE`, `{"active": "host:port", "pools": [entry, ...]}`, and copies, for each pool, its latest pool id (following successors), its free notes, its fee reserve and its latest signed head.

## Silence

The active service is silent when it does not answer `GET /v1/sequencer`, or its one-minute block timer last ran more than three minutes ago. The pool's silence is ten minutes by default (`ABSL_TAKEOVER_SILENCE_SECS`; `--silence` for the key holder's watch). Every service and key holder of a pool must use the same silence: each refuses confirmations that waited less than its own.

## The confirmation

One key holder's statement that the active service has been silent and a named standby may carry the pool on. Signed by the key holder's committee key: BIP340 over `SHA256("ABSL/TAKEOVER/1/sign\0" || record)`.

| Field | Bytes |
|---|---|
| tag `ABSL-TAKEOVER/1\0` | 16 |
| chain_genesis_hash | 32 |
| pool_id: the latest pool as the key holder saw it | 32 |
| old_sequencer_key (silent) | 32 |
| new_sequencer_key (standby) | 32 |
| last_head_hash: the latest head it saw, or zero | 32 |
| committee_key (signer) | 32 |
| last_seen_alive_at, big-endian seconds | 8 |
| silence_seconds | 8 |
| issued_at | 8 |

232 bytes, then the 64-byte signature. `issued_at` must be at least `last_seen_alive_at + silence_seconds`.

A set counts when every confirmation verifies; all name the same chain, pool, old key, new key and last head; each waited at least the pool's silence; the new key is one of the pool's standbys; each signer is one of the pool's committee keys, counted once; and there are at least as many as the collateral needs to spend: 2 of 3, 4 of 5, 6 of 9.

## The key holder's watch

`abslctl keyholder-watch` runs with the key holder's committee key, unlocked once. While the active service runs it notes when it last saw it well, the latest pool and the latest head. When the service has been silent for the pool's silence by its own watch, and a standby from the pool's entry asks to take over that pool from the same key and head, it signs and sends a confirmation. It confirms one standby per pool and never changes its mind; its state is kept in a file.

## Carrying the pool on

With enough confirmations the standby registers the pool's free notes, at the same script, under its own key: the seats are checked as for a new pool and the notes on both nodes, short of the stage's size if need be. The pool id is new, because notes held by orders still open at the silent service are left out of it.

## Orders open at the silent service

While the active service runs, each standby copies what it needs to finish the pool's open orders safely, from `GET /v1/pools/{pool}/carry`. Only the pool's standbys may read it. The request carries the standby's key, a Unix time and a BIP340 signature over

    SHA-256("ABSL-CARRYREAD/1" || pool_id (32) || issued_at (u64, big-endian))

and is good for five minutes either side of the service's clock.

The copy holds the pool's public record (registration, seats, blocks, order events, heads and countersignatures), the notes, each open order's notes, its refunds signed in advance and where they pay, the appeal, evidence and judging state, the payer's wallet key, and whether and when the payer accepted the provider's offer. It holds no invoice, Terms, offer, payment proof or wallet nonce, and nothing that identifies the payer.

At the takeover the standby checks that its copy replays: every block and event signed by the old key, and its latest head the one the key holders named, with the same block and event counts. It then adopts the old pool to finish its open orders only. The old pool takes no new orders, blocks, renewals or top-ups there. Order events up to that head stay signed by the old key; every event after is signed by the standby's key, in the same chain. The free notes leave the adopted pool. The standby watches the orders' notes on both nodes, and what is left of the pool after a refund is adopted too.

`GET /v1/pools/{pool}/takeover` on the standby gives `carried_events`, the number of events the old key signed. A checker verifies the confirmations against the pool's committee and switches keys there.

The silent service, answering again, asks each of the pool's standbys for a takeover, checks the confirmations against its own record of the pool's seats and standbys, and from then on does nothing more for the pool.

## What this does not do

- A network split in which the key holders also cannot reach a running service can let a takeover happen while that service still takes orders; it stops when it learns of the takeover.
- It does not stop a running sequencer from delaying orders. Several operators signing each block together would.

No coin moves: the sequencer key is not in the collateral's script.
