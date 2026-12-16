# Committee stages v1 (working draft)

**Status:** working-draft rules agreed on 2026-12-15 and partly implemented in Rust the same day. Not ratified, not independently reviewed, not for real funds. Signet only.

**Why it exists.** A full committee is nine outside key holders, which needs ten providers. ABSL will start with far fewer. Instead of waiting, a pool's committee grows in three fixed stages, and a smaller committee is paid for with a smaller pool. The ladder is fixed in the rules: nobody raises a limit by hand, and a pool climbs only when its collateral moves to an output with the larger key set.

## 1. The ladder

| | Stage 1 | Stage 2 | Stage 3 |
|---|---|---|---|
| Providers in the network | at least 4 | at least 6 | at least 10 |
| Key holders per pool | 3 | 5 | 9 |
| Signatures needed | 2 of 3 | 4 of 5 | 6 of 9 |
| Collateral per pool, fee reserve included | exactly 1,000,000 sats | exactly 2,000,000 sats | at least 2,000,000 sats, no maximum |
| Wallet seats allowed | up to 1 | up to 1 | up to 2 |
| Who judges a dispute | the pool's key holders | outside judges first, key holders as fallback | outside judges first, key holders as fallback |
| Outside judges per case | none | 3 (2 decide) | 5 (3 decide) |

Three, five and nine are the only valid committee sizes. Each provider has its own pool; one provider's collateral never covers another's orders. The existing capacity rules apply unchanged inside each pool: all open orders at most 50% of `NetBase`, one order at most 25%, one payer at most 25%.

## 2. Who may hold a key

- Exactly the stage's number of seats.
- One seat per operator. An operator cannot take a second seat by also registering as a wallet.
- The pool's own provider holds no seat.
- Wallets and companies take seats when they are available, up to the stage's limit. The limit is set so that wallet seats can neither sign alone nor block alone. A committee of providers only is valid.
- Nobody is paid for holding a key.

## 3. Collateral script

The C, E and F collateral outputs keep the same leaves at every stage. Only the committee part changes: `multi_a(2, 3 keys)`, `multi_a(4, 5 keys)` or `multi_a(6, 9 keys)`. Different stages therefore have different addresses, and collateral at one stage's address cannot be presented as another stage's pool.

## 4. Moving up a stage

A pool moves up only by spending its collateral to the next stage's output. The top-up to the new size and the change of keys happen in that same transaction. The sequencer's stage for a pool is whatever its collateral verifier last confirmed on Bitcoin.

The stage-up transaction has a fixed shape. Input 0 is the old collateral; the provider's top-up inputs follow in outpoint order. Output 0 is the new committee's collateral at the target stage's size; output 1, if present, is the provider's change. The fee comes out of the top-up. The builder and the checker refuse a target that is not a later stage, a size outside the target stage's limits, and any new size below what is already locked.

## 5. Judging

At stage 1 the three key holders also judge, because with four providers nobody else exists. Every decision is published with its evidence.

From stage 2, judges are drawn from registered payers who hold no key to the pool and are not a party to the dispute. Judging is an unpaid duty that comes with registering. A case never waits on absent judges:

1. Outside judges are drawn and given a time limit. If too few are eligible, the case goes straight to step 3.
2. If none answer, a second group is drawn, once.
3. If none answer again, the pool's key holders judge the case.

Each missed draw is counted against the payer that skipped it. After 3 misses since it last served (working number), that payer's new orders are held until it serves on a case. Orders it already has open are never affected.

Agreed on 2026-12-15: three outside judges at stage 2 and five at stage 3, with a majority deciding; 12 hours for every round, because judges sit in different time zones; three missed draws hold a payer's new orders and voting once clears the count. Nobody is asked twice for the same case, and a payer affiliated with the pool's provider is never drawn. If fewer payers are eligible than the stage needs, the key holders judge.

A round moves on when its 12 hours pass without a majority, not only when nobody answers. Votes and the signed decision are specified in `judge-vote-v1.md`.

**How the draw is made.** When the sequencer first sees an appealed order it only notes the chain height. Once both of its Bitcoin nodes agree on a higher tip, that block's hash orders the eligible payers (`SHA256("ABSL/JUDGE-DRAW/1\0" || block_hash || pool_id || order_id || round || payer_key)`) and the first three or five are drawn. The block did not exist when the payer appealed, so neither party could pick the judges by timing the appeal.

**The draw is public and repeatable.** When the sequencer first sees the appeal it also fixes the list of who can be drawn and publishes it at `GET /v1/pools/{pool_id}/orders/{order_id}/judging/candidates`, with the height at which it saw the appeal. That is before the block that gives the draw value exists, so the list cannot be chosen to suit the block. A payer registered afterwards is not added. The judges are the first three (or five) candidates when the list is ordered by `SHA256("ABSL/JUDGE-DRAW/1\0" ‖ draw value ‖ pool id ‖ order id ‖ round ‖ candidate key)`. A second round uses the same draw value and the first list less everyone already asked. Anyone holding the list and the block hash gets the same judges, and `abslctl check-pool` repeats the draw. Two things the list alone does not prove: that every payer who should be on it is (a payer can look for its own key), and when it was published (only someone who read it before the draw block can vouch for that, until heads are countersigned).

If the key holders themselves do not answer, there is nobody further to ask, and a default ruling would be paper: the refund needs those same key holders to sign. So the rule acts on them instead. A key holder that has not voted when the 12 hours pass has its own pool closed to new orders until it votes or the case is decided. Its round stays open for late votes, and the sequencer reports the case as stalled on every tick.

## 6. What is implemented

| Rule | State |
|---|---|
| The ladder, collateral limits, network size, seat composition, judging chain and duty hold as pure rules | Implemented and tested in `absl-engine` (`committee.rs`) |
| Collateral scripts and descriptors for 3, 5 and 9 key holders | Implemented and tested |
| An active pool is refused unless its verified collateral fits its stage | Implemented in the two-node collateral verifier; mock nodes only |
| The stage is published on `GET /v1/pools/{pool_id}/status` | Implemented |
| Provider admission and network size | Implemented: signed `ABSL-PROVIDER/1` records, `POST /v1/providers`, and a count checked when a pool opens. See `committee-seat-v1.md` |
| Seat composition enforced when a pool opens | Implemented: signed `ABSL-SEAT/1` records, checked before registration by every path; the daemon reads them from the pool file. Checked at opening only |
| Outside-judge draw (3 or 5), 12-hour rounds, redraw, fallback and missed-draw counting | Implemented in the sequencer store with a daemon tick; public at `GET /v1/pools/{pool_id}/orders/{order_id}/judging`. Mock nodes only |
| Hold on new orders after 3 missed draws | Implemented at intent admission |
| Judges' votes and the decision | Implemented: signed `ABSL-JVOTE/1` votes at `POST /v1/pools/{pool_id}/orders/{order_id}/judging/votes`, a majority count, and a sequencer-signed `ABSL-JDECISION/1` published with its votes |
| Hold on a key holder that ignores a case | Implemented: its own pools refuse new orders until it votes or the case is decided; shown as `held_for_judging` on the pool status |
| Acting on a decision | Implemented: no refund closes the order with a signed release; a refund is built as a real transaction from the collateral, signed by the key holders and assembled. A split refund ruling goes to a second vote and then binds. See `refund-payout-v1.md` |
| Broadcasting the refund and seeing it confirm | Implemented: the daemon sends the finished transaction to both nodes once, and closes the order when both show it six blocks deep. Node doubles only; no real node |
| The pool after a refund | Implemented: the leftover collateral is registered as a successor pool with the same committee; orders already open stay backed by it. At stages 1 and 2 it takes no new orders until a top-up restores the fixed size. See `pool-succession-v1.md` |
| Signing the top-up | Not built. The top-up transaction has a builder and checker; the provider's and committee's signatures are collected by hand |
| The stage-up transaction (top-up plus new keys) | Builder and checker implemented and tested. No signer or broadcaster; registering the new output as the pool is a manual step |

## What it proves and what it does not

The verifier check shows that an active pool's collateral sits at the address for its claimed committee size and is within that stage's limits, by two nodes' agreement. The seat check shows that each committee key and a distinct admitted or registered operator key signed for each seat. It does not show that those operators are different people or independent of the provider; that rests on the registrar, which in the prototype is the sequencer key.

The draw shows who was asked and by when, and the decision shows which outcome a majority of them signed for. A no-refund decision closes the order. A refund decision produces a signed Bitcoin transaction that tests show is a valid spend; the daemon broadcasts it and closes the order after six confirmations, tested against node doubles only. It uses the first block after the appeal was seen, with one confirmation. A miner, or a reorganisation, could influence that hash; the older dispute engine waits six confirmations and this draw does not yet.

A stage-1 committee is weaker than a full one: two colluding key holders plus the provider can move the collateral. The 1,000,000-sat pool size is the bound on that loss, and it is the reason the stage exists.

## Open items

- Wallet seats at stages 1 and 2 (1 is a working number; stage 3 is the agreed 2).
- How committee members are chosen from the eligible operators.
- The open items of `judge-vote-v1.md`: the hold on wallet key holders, the gap between a judging majority and the signing threshold, and a tied committee.
- Confirmations required of the block used for the draw.
- A stage-up changes the collateral outpoint, so the pool ID changes. Refunds and top-ups now handle that with a successor pool (`pool-succession-v1.md`); a stage-up is not yet registered that way.
- The fee-gauge size model assumes a nine-key witness. It is an upper bound for the smaller stages, not a measurement.
