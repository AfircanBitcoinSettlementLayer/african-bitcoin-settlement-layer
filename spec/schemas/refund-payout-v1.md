# Acting on a decision: closing the order and paying the refund (working draft)

**Status:** implemented in Rust on 2026-12-15 against mock nodes. Not ratified, not independently reviewed, never broadcast on any real network, not for real funds.

**Why it exists.** `judge-vote-v1.md` ends with a signed decision. This document says what the sequencer does with it. There are two outcomes and nothing in between: no refund, or a refund of the order's full sats principal.

## 1. No refund

The sequencer appends a signed release event for the order to the pool's ledger. The order is closed and its capacity is free for new orders. It still counts as an appeal in the provider's public record.

A release of an appealed order is accepted only when a signed no-refund decision for that order exists. Replaying the ledger applies the same rule.

## 2. When key holders rule on a refund

A refund has to be signed by the pool's key holders: 2 of 3, 4 of 5 or 6 of 9. A ruling of no refund needs nothing signed, so a majority is enough. For a refund the rule is:

1. If at least as many key holders vote for the refund as must sign it, the refund is decided. Those who voted for it can sign it themselves.
2. If a refund has a majority but can no longer reach that number in the round, the first vote is closed and opened to view, and every key holder votes a second time with a fresh 12 hours.
3. If the second vote again gives a refund a majority but too few supporters, the ruling stands and **binds every key holder to sign**, whichever way it voted.

At stage 1 the majority and the signing number are both two, so there is never a second vote. Outside judges hold no keys; their majority decides, and the key holders are bound to carry it out.

## 3. The refund destination

When the payer placed the order, its signed intent carried a commitment to a refund script. To be refunded the payer reveals the script and its salt with that signed intent (`POST /v1/pools/{pool_id}/orders/{order_id}/refund-destination`). The sequencer accepts it only if the three open the commitment of the accepted order. The destination therefore cannot be changed after the dispute, by anyone.

## 4. Rounds: one transaction for the refunds of 144 blocks

A refund is *ready* when its order has a refund decision and the payer has revealed the destination. When the first ready refund for a collateral output is seen, the chain height is noted and a round of **144 blocks** begins. Every refund that becomes ready during the round joins it. When the round ends, one transaction pays them all. The round is also the quiet period the Rulebook sets before this kind of payout.

Only one refund transaction may be out per collateral output, because a second would spend the same coins and could never confirm. A refund that becomes ready while a transaction is out waits. Once that transaction confirms and the leftover collateral is registered as the successor pool (`pool-succession-v1.md`), a new round begins against the successor.

At most 500 refunds go into one transaction, the limit the fee reserve is sized for. Any beyond that wait for the next round.

## 5. The refund transaction

For the refunds of a round, the sequencer builds one transaction:

| Part | Value |
|---|---|
| Input | the pool's active collateral output, spent by the committee-only leaf (path P1) |
| Outputs 0 to n−1 | one per refund, in order of order ID: that payer's refund script, that order's full principal |
| Last output | the same collateral script, everything that is left |
| Fee | taken from the last output only: the transaction's size at twice the last feerate both nodes agreed on, at most 100 sat/vB; 100 sat/vB if there is no reading |

The collateral script is rebuilt from the pool's key profile and must hash to the registered collateral policy. The transaction and the 32-byte message to sign are public at `GET /v1/pools/{pool_id}/orders/{order_id}/refund`.

Bitcoin Script does not check a decision. Each key holder must run `check_p1_refund_transaction_v1` against the published decision and destination before signing.

## 6. Signing

A key holder signs the message with its committee key and posts the signature (`POST .../refund/signatures`, under any order the transaction refunds). One signature covers every order in the transaction. The sequencer accepts it only if it is a valid BIP340 signature, by a committee key seated on this pool, over this transaction. Each stored signature can go into the Bitcoin witness unchanged.

When the needed number is held, the sequencer attaches the witness and publishes the finished transaction as `signed_transaction_hex`.

Key holders have 12 hours. If the time passes without enough signatures, every key holder that has not signed is held until it signs or the refund is fully signed: a provider's own pools refuse new orders, and a wallet's own new orders are refused. Open orders are never touched. A key holder that signed is not held, even while others are.

## 7. Broadcast and confirmation

Once a refund is fully signed, the sequencer's daemon hands the finished transaction to both of its Bitcoin nodes. It sends it only if neither node already knows a transaction spending the collateral, so it is broadcast once. The first node must accept it; the second may already have it by relay.

On every tick the daemon asks both nodes what spends the collateral. They must agree on the chain tip and on the spender, and a confirmation count must match the block height they report. If they disagree there is no answer and the daemon asks again on the next tick.

When both nodes show the refund transaction **six blocks deep**, the sequencer appends a signed release for each order the transaction refunds. Each is closed as refunded, its capacity is free, and the pool's public status counts it under `orders_refunded` as well as `orders_appealed`. A release of an appealed order is accepted only when a no-refund decision exists or the order's refund is recorded as paid; replaying the ledger applies the same rule.

If the nodes report the collateral spent by a different transaction, the refund can never confirm. Nothing is sent, the daemon logs it, and a person must act.

## What is proven and what is not

Tests run the finished transaction through a Script interpreter for all three committee sizes: it is a valid spend with exactly the needed signatures, invalid with one fewer, and the signatures stop being valid if the payer is paid one sat less or the collateral is sent elsewhere.

Not built or not checked:

- **Reorganisations after six confirmations** are not handled: a closed order is not reopened.
- **Fee bumping.** A refund that is stuck in the mempool is not replaced with a higher fee.
- **The round is enforced by the daemon's tick only.** A direct call to the store's `open_refund_signing` or `open_refund_batch` builds a transaction at once; the one-transaction-per-output rule still applies to it.
- A round is counted from the first ready refund the sequencer sees, not from fixed block heights.
- The source value is the registered collateral amount and the collateral is assumed to be a single output.
- The smallest output allowed is a working 546 sats.
- A decision and its release event are two database writes, not one.
- The refund routes and the daemon's broadcast tick are covered by store and verifier tests with node doubles, not by HTTP tests or a real node.
