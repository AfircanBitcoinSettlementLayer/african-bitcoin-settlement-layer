# Provider Admission v1 and Committee Seat v1 (working draft)

**Status:** working-draft records implemented in Rust on 2026-12-15. Not ratified, not independently cross-implemented, not for real funds.

**Why they exist.** The committee rules in `committee-stages-v1.md` speak about operators: one seat per operator, none for the pool's own provider, a limit on wallet seats, a minimum number of providers in the network. A collateral script only lists keys. These two records connect the keys to operators so the sequencer can check the rules before a pool opens.

## 1. Provider admission: canonical bytes

160 bytes. Integers are unsigned big-endian.

| # | Field | Bytes | Notes |
|---|---|---|---|
| 1 | tag | 16 | `ABSL-PROVIDER/1` padded with one zero byte |
| 2 | chain_genesis_hash | 32 | |
| 3 | provider_key | 32 | x-only identity key; the same key the provider's pool registers |
| 4 | registrar_key | 32 | x-only key of the admitting authority; must differ from the provider key |
| 5 | identity_commitment | 32 | salted commitment to the provider's private dossier; not zero |
| 6 | registered_at | 8 | Unix seconds |
| 7 | valid_until | 8 | later than `registered_at`, at most 90 days later |

Signed record (288 bytes): the 160 bytes, the provider's 64-byte BIP340 signature over `SHA256("ABSL/PROVIDER/1/provider-sign\0" || record)`, then the registrar's over `SHA256("ABSL/PROVIDER/1/registrar-sign\0" || record)`.

The sequencer stores an admission only if the registrar key is its own key and the record is valid now. A renewal must extend `valid_until`. The count of current admissions on a chain is the network size used by the stage rules.

## 2. Committee seat: canonical bytes

153 bytes.

| # | Field | Bytes | Notes |
|---|---|---|---|
| 1 | tag | 16 | `ABSL-SEAT/1` padded with five zero bytes |
| 2 | chain_genesis_hash | 32 | |
| 3 | pool_provider_key | 32 | identity key of the provider whose pool the seat guards |
| 4 | operator_key | 32 | identity key of the seat holder; must differ from the pool provider key |
| 5 | committee_key | 32 | the x-only key in the pool's collateral script; must differ from both identity keys |
| 6 | class | 1 | `1` provider, `2` wallet or company |
| 7 | issued_at | 8 | Unix seconds |

Signed record (281 bytes): the 153 bytes, the operator's signature over `SHA256("ABSL/SEAT/1/operator-sign\0" || record)`, then the committee key's own signature over `SHA256("ABSL/SEAT/1/committee-key-sign\0" || record)`.

Two signatures are needed because each closes a different lie. Without the operator's, anyone could name an operator as the holder of a key. Without the committee key's, an operator could claim a key it does not control.

## 3. What the sequencer checks before a pool opens

`verify_and_register_pool` and `record_committee_seats` run these checks. A pool whose verified collateral has a staged committee cannot be registered by any path until they have passed.

1. The pool's provider holds a current admission.
2. The number of current admissions meets the stage's minimum (4, 6, 10).
3. Every seat verifies, names this chain and this pool's provider, and its committee key is in the collateral script. No committee key has two seats.
4. A class-1 holder has a current admission. A class-2 holder is a current, unsuspended registered payer.
5. The seats number exactly the stage's key holders, no operator holds two, the pool's provider holds none, and wallet seats are within the stage's limit.

Seats are public at `GET /v1/pools/{pool_id}/committee`.

## What they prove and what they do not

An admission proves the registrar key signed for that provider key. A seat proves that one operator key and one committee key each signed the same claim. Neither proves that two operator keys belong to different people, that a holder is independent of the pool's provider, or that the registrar checked anything. Those rest on the registrar's process, which is not specified. In the prototype the registrar is the sequencer key.

The checks run when a pool opens. An admission that later expires does not close a pool or vacate a seat; that belongs to the unbuilt committee rollover work.
