# Pool succession: the collateral after a refund or a top-up (working draft)

**Status:** implemented in Rust on 2026-12-16 against node doubles. Not ratified, not independently reviewed, never run against a real node, not for real funds.

**Why it exists.** A pool's ID commits to the Bitcoin output that holds its collateral. When a refund is paid, that output is spent and what is left sits in a new output. The old pool can no longer back new orders, and the collateral needs a registration again. This document says how the leftover becomes the pool, and how a short pool is topped back up.

## 1. One rule: collateral that moves gets a new pool

When a pool's collateral output is spent, the pool is **retired** and a **successor pool** is registered for the output that holds the collateral now. The successor has:

- the same provider and the same committee script (so the same key holders, and the predecessor's seat records are carried over);
- a new pool ID, because the ID commits to the output;
- a registration whose `registry_sequence` is the predecessor's plus one and whose `previous_registration_hash` is the predecessor's record hash, so the chain of registrations can be followed.

The sequencer accepts a successor only when all of these hold:

1. the predecessor has no successor yet and has exactly one collateral output;
2. the supplied spending transaction's first input spends that output, and its ID is the new output's transaction ID;
3. the reason is one of those below;
4. both Bitcoin nodes show the new output confirmed, unspent, at the committee script, with the value the transaction gives it.

| Reason | What the spending transaction must be | Size check |
|---|---|---|
| Refund paid | a refund this sequencer has recorded as paid; the successor is its last output | may be **below** the stage's fixed size, never above its maximum |
| Top-up | its first output holds more than the predecessor did | must meet the stage's size exactly |
| Renewal (code 3) | the renewal of the pool's free notes that the provider and the key holders signed: every input a note of the pool, every output a note at the pool's script, one for each input | none: the fee comes from one note, which the provider may top up |

## 2. Orders that were open when the collateral moved

They stay in the pool they were opened in. Their state, their appeal and their judging are unchanged.

They are backed by the collateral wherever it is now. A refund for such an order is built from the collateral of the last pool in the chain of successors, and the sequencer refuses a collateral description of any earlier pool.

Because of that, the successor's order limit is its usual half of the net base **less the sats of every order still open in the pools before it**.

## 3. A pool that is short

A pool opens at its stage's full size. After a refund the successor holds less. The provider is not asked to top it up: the refund already came out of its own collateral. The short pool is registered, verified and monitored, and **it keeps taking orders**. Its order limit is computed from the collateral it has left, so it is smaller, and every order is still backed in full. Its public status shows `below_stage_size`.

There is a floor at **half the stage's size**: 500,000 sats at stage 1 and 1,000,000 at stages 2 and 3. A pool below its floor takes no new orders until it is topped up, and its status shows `below_floor`. Orders already open stay backed.

The periodic recheck does not apply the stage minimum: the amount in a fixed output cannot change, so the size was decided at registration, and rechecking it would halt a pool that is legitimately short.

## 4. The top-up transaction

A top-up is the provider's choice, at any time, to get its full order limit back. At stages 1 and 2 it always restores the stage's exact size.

Input 0 is the pool's collateral; the provider's inputs follow. Output 0 is the collateral under the **same** committee script at the stage's required size; output 1, if present, is the provider's change. The fee comes from the provider's inputs. `build_top_up_transaction_v1` and `check_top_up_transaction_v1` refuse a top-up that adds nothing, changes the committee, or misses the stage's size.

### Signing

Only the provider's own pool moves, and only the provider adds coins. The key holders take part because the old collateral is locked by their keys.

1. The provider asks for the top-up with a request signed by its provider key, naming its own outputs to add and a change script. The service looks each output up on both nodes (it must be unspent, in a block, and a witness program), sets the miner fee from the fee reading, builds the transaction, and puts it out for signing for 12 hours.
2. Each key holder signs the BIP341 signature hash of input 0 for the committee-only leaf. That hash commits to every input's amount and script and to every output, so a signature cannot be moved to a transaction that adds, drops or changes anything.
3. The provider signs its own inputs with its wallet and sends those witnesses. This is also how it consents: no top-up can be completed without it.
4. With the committee's threshold and every provider witness held, the service assembles the transaction and hands it to both nodes. If a node refuses it, the provider's witnesses are dropped and can be sent again; the key holders' signatures were verified on arrival and are kept.

Nobody is held if the 12 hours run out: the top-up closes and can be asked for again.

**A refund goes first.** From the moment a refund is decided and the payer has named where it goes, its 144-block round is running and nothing else may move the collateral. No top-up can be asked for until that refund is paid (HTTP 409). A top-up that has not reached the Bitcoin nodes by then is dropped, even if it is fully signed, so it cannot be broadcast mid-round and make the refund start its round again; the provider's coins are not spent and it can ask again afterwards. Only a top-up that was already broadcast before the refund was ready is left alone: it cannot be taken back, so the refund waits for it to confirm and is paid in full from the topped-up pool.

Once the top-up is six blocks deep the successor is registered with reason top-up, and it takes new orders.

## 5. What the daemon does

On every tick, for each pool that holds collateral: if both nodes show its output spent by a transaction at least six blocks deep, the daemon tries to register the successor, first as a paid refund (last output), then as a top-up (first output). On success it watches the new output from then on. After a restart it rebuilds the successors from its records.

A retired pool's public status carries `successor_pool_id`.

## What is proven and what is not

A store test follows one pool through a refund, a short successor, a top-up and a full successor, and then refunds an order opened two pools earlier from the collateral's current output.

Not built or not decided:

- **A refund that becomes ready while another is out waits** for the successor, then for a new 144-block round against it (`refund-payout-v1.md`). Nothing shortens that wait.
- **Signing the top-up.** It needs the provider and the committee. The transaction can be built and checked; collecting those signatures is manual.
- **The order limit does not grow back** as the inherited orders close. It is recomputed only at the next succession.
- **Stage-up** is not yet a succession reason.
- Orders that were queued but not yet accepted when a pool retired are never accepted.
- The fee reserve is carried over unchanged.
- The daemon's succession tick has no test of its own; the store method it calls does.
