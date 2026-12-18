# ABSL-HEAD/1: signed ledger head and countersignature

Status: draft, implemented in `crates/absl-protocol/src/ledger_head.rs`.

## 1. What it is for

One sequencer key signs a pool's whole record. Replaying the record shows it is sound, but not that it is the only record, or the newest. A head closes that gap as far as evidence can: the sequencer signs a short statement of where the record stands, and the pool's key holders keep it and countersign it. From then on:

- a sequencer that shows two records has signed two heads that cannot both be true. Whoever holds both has a proof that needs nothing else;
- a sequencer that hides its newest entries shows a record that does not contain a head a key holder holds.

A head blocks nothing. An order does not wait for a countersignature. The pool's key holders are the ones who countersign: the three, five or nine providers who already hold that pool's keys.

## 2. The head

Fixed width, 244 bytes, big-endian integers.

| Offset | Length | Field |
|---:|---:|---|
| 0 | 16 | tag `ABSL-HEAD/1`, zero padded |
| 16 | 32 | chain genesis hash |
| 48 | 32 | pool id |
| 80 | 32 | sequencer key |
| 112 | 8 | block sequence of the latest block; 0 before the first |
| 120 | 32 | hash of that block; before the first, the value the first block names as its previous hash |
| 152 | 8 | number of order events |
| 160 | 32 | hash of the latest event; zero when there is none |
| 192 | 8 | number of judge lists published |
| 200 | 32 | commitment to all of those lists |
| 232 | 4 | Bitcoin height the sequencer's nodes agreed on when it signed |
| 236 | 8 | time signed, Unix seconds |

The signed head is the head followed by the sequencer's 64-byte BIP340 signature over `SHA256("ABSL/HEAD/1/sign\0" ‖ head)`: 308 bytes. Its head hash is the SHA-256 of those 308 bytes.

**Judge lists.** A judge list is the set of payers who could be drawn for one appealed order in one round (`spec/schemas/committee-stages-v1.md`). The commitment is `SHA256("ABSL/HEAD/1/judge-lists\0" ‖ number of lists ‖ for each list, ordered by order id then round: order id ‖ round ‖ number of keys ‖ the keys in order)`. A head signed at height `h` that commits to a list shows the list existed before any block above `h`, and so before the block that draws from it.

Blocks, events and judge lists are only ever added, so each of the three counters only grows.

## 3. The countersignature

A key holder signs `SHA256("ABSL/HEAD/1/countersign\0" ‖ head hash ‖ its operator key)` with the operator key of its seat on the pool. The countersignature is that key and the 64-byte signature. It says the key holder saw this exact signed head and that it did not contradict the head it held before. It does not say the record is valid; replaying the record shows that. The sequencer key cannot countersign.

## 4. Two heads that cannot both be true

Two verified heads from the same sequencer key, for the same pool and chain, are a proof of fault when any of these holds:

- the same block sequence with different block hashes;
- the same number of events with different latest events;
- the same number of judge lists with different commitments;
- one head is ahead on one counter and behind on another.

Two heads of which one extends the other, or the same position signed twice at different times, prove nothing. `heads_conflict` decides this from the two heads alone, and `abslctl prove-fault` runs it with no service.

## 5. What a key holder does

`abslctl witness-head --pool <id> --sequencer-key <key> --state <file>`, with the operator key in the locked key file `ABSL_WITNESS_KEY_FILE` (see `abslctl key`):

1. reads the service's latest signed head, then replays the pool's whole public record, as `abslctl check-pool` does;
2. checks that the record contains that head, and the head kept in the state file from last time;
3. only then countersigns the head, writes it to the state file, and sends the countersignature.

If anything is wrong it signs nothing and says what it found. The state file is the key holder's own copy of the head: anyone can check a record against it with `abslctl check-pool --kept-head <file>`.

## 6. What the service does

It signs a new head for every pool whose record has moved, on its timer, after the judging and refund runs of the same turn. A halted, paused or retired pool still gets heads. It keeps every head it signed and accepts a countersignature for any of them, from a key that holds a seat on that pool.

- `GET /v1/pools/{pool_id}/head/signed`: the latest signed head with its countersignatures, and under `last_countersigned` the latest head any key holder has countersigned.
- `POST /v1/pools/{pool_id}/head/countersignatures`: `{"head_hash_hex","witness_key_hex","signature_hex"}`. The signature is the proof.

## 7. Limits

- No rule yet says what follows from a proven fault. The proof exists; a penalty or a replacement of the sequencer is not designed.
- Entries added after the last head a checker holds, and then hidden, do not show. The more recent the head a key holder kept, the less can be hidden.
- A head says when the sequencer signed, not when a key holder saw it. A countersignature carries no time of its own.
- Votes and decisions are not counted in a head. A decision is signed by the sequencer and its votes by the judges, and the order's release is an event, but a draw that is open and not yet decided is not committed to.
- A sequencer can refuse to serve a head, or ignore countersignatures sent to it. Key holders still hold what they signed.
