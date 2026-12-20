# ABSL Block 5 — Dispute adjudication engine

**Status:** Block 5 calculation and ballot-record implementation is complete to its current boundary. The working Block 6 quorum/tally/routing helpers are now implemented, but policy is not formally adopted or audited and is not safe for real funds. Case persistence and final decision service are Block 6; Bitcoin execution is Block 7.

## Purpose

Block 5 starts after Block 4 hands a timely payer appeal into disputed exposure. It records the claim clock, computes the exact-sats default amount, assigns voting weight to the frozen eligible panel, checks quorum and decision thresholds, applies appeal threshold arithmetic, and constrains the case state transitions.

The decision is an adjudication result. It is not a Bitcoin spend. A final provider-default result can move to a payout-plan state only after the service verifies the vote records, the appeal result, the refund commitment, the collateral Script path, fee availability, and the required committee signatures. Bitcoin confirmation—not a committee vote or HTTP response—closes the collateral obligation.

## Implemented

- Single appeal rule (`AppealClock`, 2026-12-14): after a recorded `FIAT_PAID`, an appeal is accepted from the sequencer's append time until 30 minutes later. If the provider reports nothing, the payer may appeal once 55 minutes (the longest invoice lifetime, 10 minutes, plus the longest 45-minute delivery class) have passed since the accepting pool block. That path has no closing time, and after it is used the provider can no longer report `FIAT_PAID` for that order. The earlier latest-of-three clock with a 72-hour filing period and five-day cap is removed.
- Refund amount: a ruling for the payer refunds the order's full sats principal, less any refund already confirmed on Bitcoin for that order. There is no partial award (removed 2026-12-15: a case ends in a full refund or no refund). No fiat-to-BTC conversion occurs.
- Frozen dispute-panel weight calculation, separate from governance: standard panel 5 providers + up to 2 wallets; appeal panel 8 providers + up to 3 wallets. The 4+1 small-claim panel remains as a legacy calculation fixture but is not routed. Wallet share comes from actual seats, capped at 30%, and wallet seats split that share equally. Providers receive the remainder, weighted by integer square root of collateral sats. Any one provider ownership group is capped at 20% of total panel weight. Collateral and ownership groups are frozen with the roster.
- Trade parties and seats sharing trade-party control are excluded. Provider seats need positive collateral and a nonzero ownership-group ID; wallet seats need no collateral.
- Working 70%-of-original-seats quorum with exact integer ceiling arithmetic; alternates do not change the denominator. A first-instance default needs 67% of revealed weight and more than half of original seats; a provider-only default needs 75% plus the same seat majority. Dismissal, cure, and frivolous findings need strictly more than half of revealed weight. Appeals use the same seat quorum and a 67% overturn threshold.
- Wallet safeguards: 2+ revealed wallet votes require at least one wallet yes for default; if all revealed wallets dissent, the finding remains provisional for a fresh appeal panel. One revealed dissenting wallet also triggers that panel. With no wallet reveal, a qualifying provider-only default opens a 24-hour review window; a timely request prevents payout and routes a fresh panel.
- Wallet voting activates at 12 seasoned members; seat available qualified wallets down to one. Below 12, the full eligible provider bench votes and wallets observe. A zero-wallet panel uses the provider-only rule.
- A deterministic routing helper selects full bench, fixed panel, or independent arbitrators from claim size and eligible-member counts; no small-claim route is active.
- `CANNOT_PROCEED` retains exposure and may resume after a governance-approved arbitration roster change. It only flags the EXF-02 E-output freeze path; it never authorizes payout.
- Case transitions from filing through evidence, cure, voting, appeal, final result, payout plan, 144-block quiet period, committee signing, broadcast, and confirmation.
- Order exposure remains encumbered until a final dismissal/cure or confirmed default payout. Signing or broadcasting is not settlement.
- Draft BIP340-signed ballot commit/reveal records, bound to chain, pool, case, order, frozen-panel commitment, voting round, and voter key.
- Tally assembly verifies each reveal against a signed prior commit, rejects duplicate or out-of-context ballots, and recomputes each revealed weight from the supplied panel roster.
- Six-confirmation entropy-anchor validation and deterministic draw seed derivation, binding chain, pool, case, order, evidence root, filing height, first post-filing block height, and that block's hash.
- Deterministic panel routing and selection for the working standard and appeal panels, partial wallet seats, provider-only panels, full eligible bench, and independent-arbitrator fallback; the small-claim panel remains a legacy fixture and is not routed. Competitor/related-case exclusions apply where the remaining roster can still fill the chosen route; appeal draws exclude the original panel.
- A canonical frozen-panel commitment binding case context, round, panel type, seed, and voter keys/classes/collateral/ownership groups. Ballots must use this digest; changing the roster or a provider's committed collateral changes the digest.
- Checked-in, executable self-generated draft vectors for the signed ballots, entropy seed, panel draw, and panel commitment.
- Reject a confirmed refund larger than the order's principal. Appeal finalization now supports each defined final classification.

## Decision record trust boundary

**Rulebook alignment:** the working Rulebook v3e source has been amended for Block 5. Governance's proposed 70/30 provider-wallet class split remains governance-only. Dispute weight is seat-derived: wallets vote without collateral, provider weight uses square-root collateral capped at 20% per ownership group of total jury weight, and default decisions have the wallet safeguards listed above. This is a working draft amendment; it does not change Bitcoin consensus or make panel identity/selection trustless.

The protocol crate encodes and verifies signed ballot commits/reveals; the engine deterministically routes from and selects from a supplied candidate snapshot and commits that roster. The engine cannot prove the registry supplied true identity, admission, ownership, collateral, conflict, or activity data. The six-block entropy anchor must be fetched and checked by a Bitcoin chain-verification adapter. A coordinator can still bias panel inputs or censor a case unless Block 6 authenticates and persists the authoritative registry/case workflow. The dissent-review, 24-hour provider-only review, and `CANNOT_PROCEED` outputs must be enforced by that case service before a payout plan is authorized; this pure engine does not itself prevent a caller from bypassing it.

## Block 5 boundary and remaining gates

1. The working quorum/routing policy is specified in Rulebook §9.6 and represented by engine helpers, but requires formal Rulebook adoption. The case service must bind the adopted policy hash and enforce alternates, review windows, arbitration deadlines, and terminal unresolved handling.
2. The registry must enforce wallet/provider admission, unique identities, beneficial ownership/affiliation, collateral snapshots, suspension, recusals, and any arbitrator qualifications. The current selector consumes these facts but cannot authenticate them.
3. The service-level claim, evidence-reference, appeal, and final Decision Record encodings, durable case ledger, API, deadlines, replay/idempotency, and integration with Block 4 belong to Block 6.
4. Independent TypeScript reproduction and differential fuzzing belong to Block 8; current vectors are generated by Rust and are only a same-implementation regression baseline.
5. Exact Bitcoin penalty/payout transaction construction, Script-path validation, fee-rate policy, signing rounds, broadcast/replacement, and confirmation tracking belong to Block 7.
6. Claims-round integration for exceptional collateral shortfalls remains a separate recovery path; it is not used by normal Block 5 adjudication.

**Completion statement:** The reusable Block 5 calculations, working quorum/router, deterministic draw, frozen-panel digest, signed ballot records, and regression vectors are implemented. Formal Rulebook adoption, authenticated roster/case service, and all Bitcoin actions remain outside this block. No Block 5 output is authorization to move Bitcoin.

## Verification

Run the focused code checks from the repository root:

```sh
cargo test --offline -p absl-protocol --test dispute_vote
cargo test --offline -p absl-engine --test block5_dispute
cargo test --offline --workspace
```

The focused tests exercise signed ballot round-trips and tamper rejection against the draft vector, exact-sats rounding, seat shares, capped square-root weights, wallet concurrence, dissent appeal, missing-wallet fallback, deterministic panel selection and commitment against the draft vector, six-confirmation anchor checks, appeal-panel exclusions, Block 1–4 dispute handoff, and continued exposure until payout confirmation. Passing these tests does not verify a live registry, identity uniqueness, Bitcoin Script, or real collateral UTXOs.
