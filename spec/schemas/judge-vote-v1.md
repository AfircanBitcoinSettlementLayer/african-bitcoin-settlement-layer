# Judge Vote v1 and Judging Decision v1 (working draft)

**Status:** working-draft records implemented in Rust on 2026-12-15. Not ratified, not independently cross-implemented, not for real funds.

**Why they exist.** The judging draw in `committee-stages-v1.md` names who must judge an appealed order. These two records are what the judges send back and what comes out: one signed vote per judge, and one signed decision when a majority of a round agrees.

## 1. Judge vote: canonical bytes

186 bytes. Integers are unsigned big-endian.

| # | Field | Bytes | Notes |
|---|---|---|---|
| 1 | tag | 16 | `ABSL-JVOTE/1` padded with four zero bytes |
| 2 | chain_genesis_hash | 32 | |
| 3 | pool_id | 32 | |
| 4 | order_id | 32 | |
| 5 | round | 1 | round of the draw: 1, 2 or 3 |
| 6 | judge_key | 32 | x-only identity key: a registered payer's key, or a seat holder's operator key |
| 7 | outcome | 1 | `1` default (refund the payer), `2` dismiss, `3` cure, `4` frivolous; the codes of `dispute-vote-v1.md` |
| 8 | reasons_commitment | 32 | commitment to the judge's written reasons; not zero |
| 9 | issued_at | 8 | Unix seconds |

Signed record (250 bytes): the 186 bytes, then the judge's BIP340 signature over `SHA256("ABSL/JVOTE/1/sign\0" || record)`.

## 2. Decision: canonical bytes

189 bytes.

| # | Field | Bytes | Notes |
|---|---|---|---|
| 1 | tag | 16 | `ABSL-JDECISION/1` |
| 2 | chain_genesis_hash | 32 | |
| 3 | pool_id | 32 | |
| 4 | order_id | 32 | |
| 5 | round | 1 | the round that decided |
| 6 | body | 1 | `1` outside judges, `2` the pool's key holders |
| 7 | outcome | 1 | as in the vote |
| 8 | votes_for | 1 | votes cast for `outcome`; must be more than half of `panel_size` |
| 9 | panel_size | 1 | judges asked in that round |
| 10 | votes_commitment | 32 | `SHA256("ABSL/JDECISION/1/votes\0" || every signed vote of the round, sorted by judge key)`, dissent included |
| 11 | decided_at | 8 | Unix seconds |
| 12 | sequencer_key | 32 | x-only |

Signed record (253 bytes): the 189 bytes, then the sequencer's signature over `SHA256("ABSL/JDECISION/1/sign\0" || record)`.

## 3. Rules

**Panel and majority.**

| Who judges | Asked | Needed for a decision |
|---|---|---|
| Outside judges, stage 2 | 3 | 2 |
| Outside judges, stage 3 | 5 | 3 |
| Key holders, stage 1 | 3 | 2 |
| Key holders as fallback, stage 2 | 5 | 3 |
| Key holders as fallback, stage 3 | 9 | 5 |

Every round has 12 hours.

**Accepting a vote.** The vote must verify, name this chain, pool and order, carry the current round, and come from a judge drawn in that round. A judge votes once per round; an exact retry is accepted, a different vote is refused. Outside judges must vote before the round's time passes. Votes of a round that ended without a majority are not carried into the next round.

**Deciding.** As soon as one outcome has the needed votes, the sequencer signs the decision. No more votes are taken. Votes are not shown while a round is open; the decision is published with all the signed votes of its round at `GET /v1/pools/{pool_id}/orders/{order_id}/judging`.

**No majority in time.** Outside judges who did not vote each get a missed draw counted (three since last serving holds their new orders; voting clears the count). The case moves to the redraw, then to the key holders.

**Silent key holders.** The key holders' round does not expire. When its 12 hours pass with no decision, every key holder who has not voted is held until it votes or the case is decided:

- a provider key holder: all pools it runs refuse new orders, and `held_for_judging` is true on their status;
- a wallet key holder: its own new orders are refused.

Orders already open are never touched. The sequencer reports the case as stalled on every tick.

## What they prove and what they do not

A vote proves that judge key chose that outcome for that order and round. It does not prove the judge saw any evidence; nothing checks `reasons_commitment`. A decision proves the sequencer key signed that count, and anyone holding the round's votes can check the count and the commitment.

**A decision is not yet acted on.** It does not change the order's state: the order stays under appeal and its capacity stays reserved. It does not build, authorize or sign a refund transaction. Connecting a decision to the payout and to closing the order is the next piece.

Vote privacy during a round rests on the sequencer, which is a single trusted host in this prototype.

## Open items

- Holding a **wallet** key holder's new orders was added by analogy with the agreed provider rule and is not confirmed.
- Key holders decide a case by simple majority (3 of 5, 5 of 9), but moving collateral needs 4 of 5 or 6 of 9 signatures. A decision could therefore pass with fewer key holders than a refund needs.
- If every key holder votes and no outcome has a majority, the case stays stalled with nobody on hold. No rule breaks the tie.
- The vote route is covered by store tests, not by an HTTP test.
