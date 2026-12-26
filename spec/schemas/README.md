# Protocol schemas

- [`terms-v2.md`](terms-v2.md): draft order-terms record and digest.
- [`reservation-v1.md`](reservation-v1.md): draft provider-signed reservation receipt.
- [`pool-registration-v1.md`](pool-registration-v1.md): draft provider pool and collateral-outpoint-set registration.
- [`order-intent-v1.md`](order-intent-v1.md): draft wallet intent plus required wallet-signed wrapper for sequencer queue admission.
- [`pool-block-v1.md`](pool-block-v1.md): draft sequencer-signed per-pool admission block.
- [`pool-lifecycle-v1.md`](pool-lifecycle-v1.md): draft actor-authorized and sequencer-appended order lifecycle events.
- [`invoice-binding-v1.md`](invoice-binding-v1.md): draft binding between a private invoice Terms record and an accepted pool-block entry.
- [`fiat-offer-v1.md`](fiat-offer-v1.md): draft provider-signed, payer-accepted delivery promise (amount, currency, rail, window, recipient commitment) bound to one order.
- [`committee-stages-v1.md`](committee-stages-v1.md): draft three-stage committee ladder (2 of 3, 4 of 5, 6 of 9), pool sizes per stage, seat rules and the judging chain.
- [`committee-seat-v1.md`](committee-seat-v1.md): draft provider admission and committee seat records, and the checks a pool must pass before it opens.
- [`judge-vote-v1.md`](judge-vote-v1.md): draft judge vote and judging decision records, panel sizes, the majority rule and the hold on silent key holders.
- [`refund-payout-v1.md`](refund-payout-v1.md): what follows a decision: closing the order on no refund, the second vote and binding rule, the refund transaction and its signing.
- [`pool-succession-v1.md`](pool-succession-v1.md): how the collateral left after a refund is registered as the pool, what happens to open orders, and the top-up.
- [`fee-gauge-v1.md`](fee-gauge-v1.md): draft fee-reserve gauge: payout size model, feerate reading, and the admission rule.
- [`ledger-head-v1.md`](ledger-head-v1.md): draft sequencer-signed ledger head, the key holders' countersignature, and when two heads prove the sequencer showed two records.
- [`block-signature-v1.md`](block-signature-v1.md): draft key holders' signatures on each pool block.
- [`sequencer-takeover-v1.md`](sequencer-takeover-v1.md): draft standby sequencers, the key holders' confirmation that one may carry a silent pool on, and how a standby finishes the orders open there.
- [`sequencer-handover-v1.md`](sequencer-handover-v1.md): draft proof that a sequencer key signed two records, the freeze that follows, and the key holders' approval of a new key.
- [`provider-rails-v1.md`](provider-rails-v1.md): draft provider-signed list of the rails it pays out on, each with the proof it will show in a dispute.
- [`payer-block-v1.md`](payer-block-v1.md): draft provider-signed payer block, the per-payer limit, and the public pool status route.
- [`relay-access-v1.md`](relay-access-v1.md): draft signed access record and the sequencer's private order relay routes (intent, invoice package, fiat offer, acceptance).
- [`payer-registration-v1.md`](payer-registration-v1.md): draft registration for the single payer role; required before any order intent is queued.
- [`refund-commitment-v2.md`](refund-commitment-v2.md): on-chain refund-script commitment.
- [`payer-receipt-v1.md`](payer-receipt-v1.md): payer-signed payment claim, not settlement proof.
- [`exposure-checkpoint-fork-v1.md`](exposure-checkpoint-fork-v1.md): provider log entries, optional checkpoints, fork evidence, and deterministic reconciliation summary.
- [`note-refunds-v1.md`](note-refunds-v1.md): pools held as twenty notes; each order's refund signed in advance by the provider at three fee levels.
- [`evidence-v1.md`](evidence-v1.md): a side's signed evidence record and its statement sealed to the drawn judges; the two clocks.
- [`dispute-vote-v1.md`](dispute-vote-v1.md): draft BIP340-signed dispute ballot commit/reveal records.
- [`dispute-case-event-v1.md`](dispute-case-event-v1.md): initial signed, append-only case-event envelope for Block 6.
- [`../vectors/dispute-v1/`](../vectors/dispute-v1/): self-generated Block 5 signed-ballot, entropy, panel-selection, and frozen-panel-commitment vectors.

Schema proposals and normative schemas live here. Each must state version, canonical bytes, validation rules, signature domain, privacy class, and error behavior. An implementation proposal may be built for review, but it is not normative and must not be used for real funds until ratified and independently cross-implemented.

The pool registration, order intent, pool block, and invoice binding are working-draft records for the proposed shared-sequencer architecture. Their presence in code does not ratify them or mean they are wired into the live order API.

Current conformance fixtures are under [`../vectors/`](../vectors/). A locally
generated fixture demonstrates only consistency with this codebase; it is not
independent conformance evidence.
