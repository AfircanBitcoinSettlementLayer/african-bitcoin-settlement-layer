# ABSL-BLOCKSIGN/1: key holders sign each block (draft)

A pool's sequencer proposes a block; the block counts only when as many of the pool's key holders as its collateral needs have signed it: two of three at stage 1, four of five at stage 2, six of nine at stage 3. Until then no order in it is accepted and the next block is not made. A proposal not completed within a minute is made again from the orders waiting then.

## Record

| Field | Bytes |
|---|---|
| tag `ABSL-BLOCKSIGN/1` | 16 |
| chain genesis hash | 32 |
| pool id | 32 |
| block sequence (u64, big-endian) | 8 |
| block hash | 32 |
| committee key (x-only) | 32 |
| signed at (u64, Unix seconds) | 8 |
| order events pinned (u64) | 8 |
| hash of the last pinned event (zero if none) | 32 |

200 bytes, then a BIP340 signature by the committee key over SHA-256(`ABSL/BLOCKSIGN/1/sign\0` || record): 264 bytes in all.

Every key holder's signature on a block pins the same order events: the pool's events up to the moment the block was proposed. When events happen and no order waits, the block is empty and only pins them.

## What a key holder checks before it signs

- The block is the pool's, on the pool's chain, signed by the service's key.
- It follows the block the service stored before it.
- It has not signed a different block at the same sequence in the last minute.
- It answers every order the key holder saw waiting for more than two minutes whose wallet signature is still valid at the block's time. The key holder sees waiting orders in the service's list and from payers' wallets that send it an order no block answered. Those it hands to the service.

- Each new order event it pins is dated no more than 150 seconds before the key holder sees it, and not after.
- No appeal it holds is missing from the record two minutes after it got it, if the service said it recorded it or it came within 30 minutes of the fiat report; and no release frees such an order. A payer sends an appeal the service did not record to a key holder with `POST /v1/appeals`; the key holder hands it to the service.

An order the pool's free notes cannot cover is refused in a block after 90 seconds, so every order is answered in a block within the two minutes: accepted, or refused with a reason.

## What this does and does not do

- One sequencer cannot quietly delay or drop an order: the pool's blocks stop until it answers it.
- If too many key holders are offline, new orders wait. Refunds signed in advance, judging and exits do not depend on blocks.
- A key holder is trusted to sign at most one block per sequence. Two stored blocks at one sequence, each signed by the sequencer, are a proof of fault (`ABSL-FAULT/1`).
