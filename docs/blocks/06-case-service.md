# Block 6 — The dispute case service

**Status: A signed case-event format, SQLite journal and fail-closed service facade exist. The trusted inputs, full workflow and final decision service are not complete.**

## What Block 6 is for

Block 5 supplies calculations and voting rules. Block 6 turns those rules into a real, persistent process. It must create a case tied to the exact accepted order, authenticate the people and roles involved, protect private evidence, run the clocks and ballots, enforce appeal limits, and issue an auditable final result.

Without this block, calculation code can say what a result would mean, but there is no complete service ensuring that the correct people submitted the evidence and votes in the correct order.

## What a case needs to preserve

- The exact pool, order, payer/provider roles and original sats amount.
- The claim filing time, stated remedy and relevant deadlines.
- Private evidence references, the provider response, and any cure/refund record.
- The frozen eligible panel and its commitment, ballot commits/reveals, tally, quorum and any review or appeal.
- A final outcome whose history can be replayed and checked.

Case evidence can include personal, payment and fiat information. The public pool ledger should not receive raw evidence, Lightning preimages, payment hashes, refund openings or personal data. The current event envelope commits to a private payload; a commitment does not encrypt or store that payload.

## Event history

The current event envelope is 385 bytes. The actor signs the action and private-payload commitment; the case service signs the append sequence, append time and previous-event hash. The SQLite journal stores a per-case signed chain, checks order and transition rules on replay, rejects forks and invalid sequences, and returns the original receipt for an idempotent retry. It distinguishes provisional, final and appeal-final outcomes and tracks quiet-period, committee-signing, broadcast and confirmation stages separately.

The `CaseService` facade restricts which roles may request which event and requires a `CaseTrust` implementation before it appends. This is a security seam, not a completed trust system: a production `CaseTrust` is not connected, and internal callers could still reach the journal directly unless the application boundary is locked down.

## Expected case progression

The intended progression is: verify the order and filing deadline; accept and protect the private evidence; allow the provider response and any defined cure; freeze the eligible roster and draw the panel; collect signed vote commitments and reveals; calculate and record a provisional outcome; allow the prescribed dissent review or appeal; then issue a final outcome. A final dismissal or cure can release only the share the adopted rules allow. A final default creates an exact-sats obligation tied to the order and committed refund destination. The service records that obligation, while Block 7 builds, checks, signs and broadcasts the Bitcoin transaction. Only the required on-chain confirmation closes it.

## Example

A payer appeals a 10,000-sat order. The service should verify that the payer controls the order, that the appeal arrived before the correct deadline, and that no second case already exists. It stores a privacy-protected evidence package, freezes the roster and panel commitment, schedules evidence and vote windows, verifies the signed ballots, and applies Block 5’s tally rules. A final provider-default finding creates an exact-sats payout obligation. It does not itself release the order or send Bitcoin. The order remains encumbered until Block 7 confirms the payout.

## What remains open

The project still needs production role and order authentication, a trusted membership/ownership registry, encrypted evidence storage and access logs, authoritative clocks and notices, panel/alternate/arbitrator scheduling, ballot-phase control, the complete appeal/finality service, and a signed final Decision Record that Block 7 can verify. Rulebook adoption and recovery when the case service or sequencer is unavailable also remain open.

## Boundary

The SQLite journal is local and single-host, not replicated consensus. A service signature is an append receipt, not proof that a jury reached the right result. No-quorum or a stalled case must not automatically default the provider or pay a claimant. Block 4 keeps the order reserved; Block 7 must validate and execute any eventual Bitcoin transaction.
