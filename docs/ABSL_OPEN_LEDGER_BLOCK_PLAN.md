# ABSL Full Build Plan: Blocks 1–10

**Status:** Working engineering roadmap, updated 2026-12-14. This is a plan, not a ratified protocol specification, security audit, or claim of production readiness. “Implemented” means code exists within the stated boundary; it does not mean the block is complete end to end.

## Project direction and shared rules

ABSL is a settlement layer intended to let wallets and providers coordinate Bitcoin-backed payment orders. The first implementation uses Rust for canonical protocol records, signatures, state transitions, capacity decisions, and the sequencer database. A single shared sequencer is the selected prototype authority. Public per-provider-pool history makes its decisions inspectable, but does not prevent censorship or equivocation and is not decentralized consensus.

One provider collateral set backs one pool. A second pool requires a separate collateral set. Every accepted order consumes its full BTC principal from available capacity; if there is not enough verified capacity, reject the whole order. The working payment principle is sats in, sats protected: a default refund is based on the exact sats principal, with no fiat repricing or penalty. The provider must have enough eligible collateral before accepting an order.

The paid-order lifecycle uses the adopted 30-minute appeal window, measured from the sequencer’s appended `FIAT_PAID` event. No appeal permits a sequencer-recorded release after the window; a timely appeal keeps the order encumbered until a valid final outcome. This is an explicit prototype risk choice, not proof that fiat was delivered. Refunds use an on-chain destination supplied by the payer. The current architecture does not require witnesses to delay orders.

## Agreed direction (2026-12-13)

The full structure stays: the 6-of-9 committee, the C/E/F collateral outputs, juries and every protection rule. A 5,000-sat order is protected the same way as a 50,000,000-sat order. ABSL connects businesses: the provider is the hub, and ordinary users reach ABSL through a provider, a wallet or a company. There is one payer role and one order path for every payer, including a provider that buys from another provider.

Eight fixes were agreed. Their status:

| # | Fix | Status |
|---|---|---|
| 1 | Make the rulebook match the sequencer design | Open (rule-writing) |
| 2 | Define the payer role | Record, sequencer enforcement and schema implemented 2026-12-14; per-payer limit and provider block list implemented the same day (`spec/schemas/payer-block-v1.md`); admission criteria and registrar governance open. No payer bond: see the 2026-12-14 decisions below |
| 3 | Sign the fiat promise | Record, wallet check, provider gate and schema implemented 2026-12-14. Same day: private HTTP relay in the sequencer (`ABSL-RELAY/1`), payer acceptance recorded, and `FIAT_PAID` refused by the sequencer without it; legacy `/v1/orders` off by default. Rail registry, window-start rule, BOLT11 decoding at the relay, and the provider service driving the relay itself are open |
| 4 | Fix the appeal rule (one window; silent provider) | Implemented 2026-12-14: one 30-minute window after `FIAT_PAID` (was 15); a silent-provider appeal path that opens 55 minutes after the accepting block; the 72-hour / 5-day filing clock removed from the dispute engine. Still open: the same change in the rulebook text, and payment evidence at case intake so an unpaid order cannot be appealed for free |
| 5 | Connect a decision to a payout | Open |
| 6 | Set the missing numbers (minimum order, `F_res`, deposit, combined refunds) | Deposit decided: none. `F_res` gauge implemented 2026-12-14 (`spec/schemas/fee-gauge-v1.md`) with the agreed 100 sat/vB ceiling, refunds combined per 144-block round (up to 500), and a two-transaction floor. Minimum order and combined refunds open |
| 7 | Solve the start-up problem (genesis committee, committee pay) | Pay decided: none, seats are a duty. Start-up decided 2026-12-15: three committee stages from four providers (`spec/schemas/committee-stages-v1.md`). Selection of members open |
| 8 | Decide later: reverse direction; per-payer capacity limits | Per-payer limit implemented 2026-12-14 (25% of NetBase per payer per pool). Reverse direction deferred |

## Decisions of 2026-12-14

These were agreed after comparing ABSL with custody federations (Fedimint, Liquid, Rootstock, tBTC) and escrow and jury systems (Bisq, RoboSats, Kleros, UMA).

| # | Decision | Status in code |
|---|---|---|
| 1 | Committee seats are an unpaid duty. Every provider sits on other providers' committees. A member who signs wrongly is removed and its own pool is frozen. | Rule not written. No fee logic exists. `spec/IMPLEMENTATION_BASELINE_v0.1.md` still describes a funded Dispute Pool that pays juror and reviewer fees: reconcile or remove. |
| 2 | How committee members are chosen stays open. A random draw from a checked list is the leading option. | Not built. |
| 3 | Wallets and companies hold a few committee seats; providers carry the decision. Working number: 2 of 9, so wallet seats can neither sign alone nor block alone. | Not built. The collateral script takes nine keys with no class. |
| 4 | A provider's lost key and exit use the existing design (backup key, C to E, exit timers, E to F freeze). Exit only with no dispute open. | Script leaves exist; transaction builders open. |
| 5 | When the committee set changes, collateral moves to a successor output with the new keys. An exiting provider hands over its committee seats first. | Not built. |
| 6 | Judging and signing are separate jobs. A pool's committee members do not sit on that pool's panels. Key holders sign only against a signed final decision and give no opinion. | Not built (work order G5). |
| 7 | No appeal bond. A provider can block a payer from its own pool only. Open orders stay protected. | Implemented: `ABSL-PBLOCK/1`, enforced at intent admission. |
| 8 | The fee reserve is a slice of the provider's collateral, watched by a gauge: if it cannot refund every open order at current feerates, the pool takes fewer new orders. | Implemented: measured size model, 100 sat/vB ceiling, two-transaction floor, two-node feerate reading, check at intent admission, state on the status route. Mock nodes only. Combining refunds per round is a rule for the payout path, which is not built. |
| 9 | Publish each pool's cover and track record. | Implemented: `GET /v1/pools/{pool_id}/status`. |
| 10 | One payer cannot hold a whole pool. | Implemented: per-payer limit at intent admission. |

Not adopted: paid committee seats; an appeal bond. Raised and not decided: network-wide suspension after a set number of lost appeals.

## Decisions of 2026-12-15: staged committees

Full detail in `spec/schemas/committee-stages-v1.md`.

| # | Decision | Status in code |
|---|---|---|
| 1 | ABSL starts with four providers. Committees grow in three fixed stages: 3 key holders (2 sign), 5 (4 sign), 9 (6 sign). | Implemented: rules in `absl-engine`, scripts and descriptors for all three sizes. |
| 2 | Pool size follows the stage: exactly 1,000,000 sats, exactly 2,000,000 sats, then at least 2,000,000 with no maximum. No limit is raised by hand. | Implemented in the collateral verifier for active pools; mock nodes only. |
| 3 | A pool climbs only when its collateral moves to the larger key set, with the top-up in the same transaction. | Stage is read from verified collateral. Stage-up transaction builder and checker implemented; no signer or broadcaster, and re-registering the new output is manual. |
| 4 | One seat per operator, none for the pool's own provider, wallets take seats when available (up to 1, 1, 2). | Enforced before any pool with a staged committee is registered, using signed `ABSL-PROVIDER/1` and `ABSL-SEAT/1` records (`spec/schemas/committee-seat-v1.md`). The minimum network size (4, 6, 10) is checked at the same point. Checked at opening only. |
| 5 | Stage 1: key holders judge. Stage 2 on: outside judges (registered payers) first, one redraw, then the key holders. | Draw, 12-hour rounds, redraw and fallback run in the sequencer with a daemon tick; judges are drawn from the first block after the appeal is seen. Judges cast signed votes and the sequencer signs a decision when a majority agrees (`spec/schemas/judge-vote-v1.md`). A no-refund decision closes the order; a refund decision builds and collects signatures for the refund transaction. The daemon broadcasts it and closes the order after six confirmations; the leftover collateral is then registered as a successor pool. |
| 6 | Judging is an unpaid duty of registered payers. Missed draws are counted; after too many, new orders are held until the payer serves. | Implemented: missed draws are counted, and after 3 the payer's new intents are refused until it answers a draw. |

| 7 | Three outside judges at stage 2 (two decide), five at stage 3 (three decide). Twelve hours for every round. | Implemented. |
| 8 | A key holder that ignores a case past its time has its own pool closed to new orders until it votes. | Implemented; the case is still reported as stalled until a majority votes. A wallet key holder has its new orders held the same way (confirmed). |
| 9 | A case has two outcomes only: full refund or no refund. No partial refund anywhere. | Implemented: judge votes accept only those two, and the engine's refund amount is the full principal. The older panel ballot still carries `cure` and `frivolous` labels, which are not partial refunds; whether to remove them is open. The Rulebook PDF's Appendix B partial-award examples are superseded and still need editing. |
| 10 | When key holders rule for a refund with fewer supporters than the signatures needed, they vote a second time with the votes and reasons open; if still short, the ruling binds the others to sign. | Implemented. A key holder that has not signed a decided refund after 12 hours is held until it signs. |
| 11 | Acting on a decision: no refund closes the order; a refund is paid from the collateral. | No refund: implemented, with a signed release event. Refund: the transaction is built, signed by committee keys and assembled, and tests show it is a valid spend (`spec/schemas/refund-payout-v1.md`). The daemon broadcasts it once and closes the order when both nodes show it six blocks deep. The leftover collateral is then registered as a successor pool, and a top-up reopens a short pool (`spec/schemas/pool-succession-v1.md`). Refunds that become ready within 144 blocks are paid by one transaction, and only one refund transaction is out per collateral output. Signing the top-up, fee bumping and a live Signet run are not built. |

This supersedes decision 3 of 2026-12-14 on wallet seats for stages 1 and 2, and settles the start-up part of fix 7. How members are chosen from eligible operators is still open.

## Decisions of 2026-12-16

12. **Collateral checks: pause or halt.** A check that could not be completed (a block arrived mid-check, a node did not answer, the two nodes briefly disagreed) pauses the pool's new orders, and the next clean check lifts the pause. Only a finding (collateral spent, wrong script, wrong amount, too few confirmations) halts the pool for good. Built and run against two real nodes (`docs/ABSL_SIGNET_LIVE_RUN.md`).
14. **A short pool keeps running; the top-up is the provider's choice.** A provider locked the stage's full size and paid a refund out of it, so it is not asked to top up. The pool that is left keeps taking orders with a smaller order limit. Below half the stage's size (500,000 sats at stage 1) it takes no new orders until it is topped up. A top-up moves only that provider's pool: its collateral and its own coins go into one new output, signed by the key holders' threshold and by the provider (`spec/schemas/pool-succession-v1.md`).
13. **The sequencer must stop being a single trusted service.** Today one program with one key orders the intents, admits payers and providers, draws the judges, counts the votes and signs the decisions. It cannot take collateral, because Bitcoin still needs the key holders' signatures, but it can refuse orders, stall a case or present a false record. This is to be removed, and early, since every later piece is built on the sequencer's record. The order below is proposed; the details of each step are not agreed yet.
    1. *Anyone can check it.* Built 2026-12-16 as `abslctl check-pool`: it replays a pool's public record against the sequencer's public key (registration, seats, every block, every order event, every vote and decision) using only the formats and the rules, and shares no code with the sequencer's storage. It is tested against a real record and against copies a lying sequencer could sign. Still open inside this step: it does not talk to a Bitcoin node, so it does not confirm a draw value is a real block or that a refund is confirmed, and it cannot recompute an outside-judge draw because the list of who could be drawn is not published.
    2. *It cannot show two records.* Built 2026-12-16 as `ABSL-HEAD/1` (`spec/schemas/ledger-head-v1.md`). The sequencer signs a head for each pool whenever its record moves: the latest block, the latest event and a commitment to the judge lists. The pool's key holders replay the record, check it contains the head they kept, countersign the new head and keep it (`abslctl witness-head`). Two signed heads that cannot both be true are a proof of fault that needs no service (`abslctl prove-fault`), and a record that does not contain a head a key holder kept is hiding entries (`abslctl check-pool --kept-head`). Decided with it: the pool's key holders countersign, and a head is proof only, so no order waits for a countersignature. Still open: what follows from a proven fault; votes and open draws are not in the head.
    3. *It is run by several operators.* Blocks need a threshold of the pool's key holders' signatures (built 2026-12-26, `ABSL-BLOCKSIGN/1`). Admissions and decisions by a threshold, and a registrar key separate from the ordering key, are not designed.

## Block map and status

The short, current list of what is done and what is left is [`STATUS.md`](../STATUS.md). The table below is the original block plan; the rows for blocks 6, 7 and 10 were brought up to date on 2026-12-16.

| Block | Scope and output | Current status |
|---|---|---|
| **1. Protocol records and pool identity** | Canonical terms, signed intents/reservations, invoice binding, receipts, pool identity, block/checkpoint/fork and refund commitment formats; shared validation rules and vectors. | Core Rust records and tests exist. Formats remain draft; independent TypeScript verification, complete vectors, and verified collateral evidence are missing. **2026-12-14:** added draft `ABSL-OFFER/1` (signed fiat offer) and `ABSL-PAYER/1` (payer registration) with schemas, self-generated vectors and tests. |
| **2. Order and invoice flow** | Wallet requests an order; ABSL checks the intent, obtains and validates a provider invoice, returns a bound private package, and handles payment status, timeout, expiry, and late-payment correction. | Some records and helper flows exist. The actual authenticated invoice relay, independent BOLT11 validation, private package storage, production Lightning adapter, unpaid expiry, and correction/top-up path are unfinished. **2026-12-14:** the provider flow now requires a payer-accepted fiat offer before it will sign `FIAT_PAID`, and the wallet SDK verifies the offer with the package. The offer is not yet relayed or stored over HTTP. |
| **3. Per-pool open ledger and reservation blocks** | One pool per collateral set; serialize queued orders, check full-principal capacity, append a signed block, and expose verifiable pool history. | Deterministic batch calculator and single-host SQLite sequencer exist. Registration, order admission, and block commit require a matching Bitcoin verification record in the shared SQLite database and reject persisted collateral halts. Live Signet validation of the running revalidation monitor, production auth/TLS, replicated consensus, and end-to-end provider/wallet integration remain open. **2026-12-14:** queue admission requires a current, unsuspended payer registration; the sequencer daemon imports registrations at `POST /v1/payers` and reports standing at `GET /v1/payers/{payer_key}`. |
| **4. Paid-order lifecycle** | Record provider `FIAT_PAID`, start the sequencer-timed 30-minute appeal window, keep appealed exposure encumbered, and release only after a valid no-appeal terminal event. | Implemented within this boundary, including signed events, persistence/replay, timer and tests. It depends on a trusted single sequencer and provider status assertion. |
| **5. Dispute policy and ballots** | Define filing and award arithmetic, deterministic panel draws, frozen-panel commitments, voting weights, commit/reveal, concurrence, appeals, and guarded case transitions. | Policy engine, deterministic selection, panel commitments, signed ballot records, and self-generated regression vectors are implemented. Working quorum/tally and routing helpers now exist; service authentication and Rulebook adoption remain. Not spend authorization. |
| **6. Dispute case service and final outcomes** | Persist cases and evidence references; enforce panel draw, deadlines, votes, appeal/finality; issue a final decision record; connect it to order-state and capacity history. | **2026-12-16:** the working path is built in the sequencer and run on Signet: judges are drawn, cast signed votes, the sequencer signs the decision, and a refund ruling leads to a paid refund that closes the order. The older separate case service with evidence references and commit/reveal ballots is not connected to it. |
| **7. Bitcoin collateral, Script and settlement transactions** | Verify collateral on-chain; build and validate allowed refund/default/exit transactions; sign, broadcast, replace if needed, and track confirmations. | **2026-12-16:** run against two live Bitcoin Core nodes on a private Signet at stages 1 and 2: collateral verified on both nodes, the periodic monitor (pause when a check cannot finish, halt when it sees something wrong), refunds signed by the committee threshold, broadcast and confirmed, successor pools, and provider top-ups. The verifier and sequencer must use the same database file. RPC is loopback-only. Open: stage 3 on live nodes, fee bumping, reorg handling beyond pause and halt, stage-up and committee change as full flows, an independent second implementation and independent review. C-to-E is not covenant-enforced. Not ready for real funds. |
| **8. Independent verifier, SDK and Node integration** | Provide stable developer interfaces for wallets/providers; independent TypeScript verification; an ABSL SDK; Node.js transport/orchestration around Rust services. | Not implemented. Rust remains authoritative. TypeScript verifier must be independently written against specs/vectors; Node must not edit/sign canonical records or hold protocol keys. |
| **9. Production security and operations** | Authentication, TLS, rate limits, key management, backups/recovery, privacy, monitoring, incident procedures and abuse controls. | Prototype gaps remain. Must be completed before exposing public production endpoints. |
| **10. End-to-end testnet and pilot gates** | Exercise realistic flows and failures, verify independent implementations, rehearse recovery, measure economics, and decide whether a narrowly capped pilot is safe. | **2026-12-16:** a first end-to-end run exists on a private Signet with the real daemon and two Bitcoin Core nodes (`docs/ABSL_SIGNET_LIVE_RUN.md`), with a mock Lightning backend and one program holding every key. A programme with independent parties, real Lightning and failure rehearsals has not started. No real funds until independent review, security gates, and explicit pilot ratification are complete. |

## Block details, dependencies and completion gates

### Block 1 — Protocol records and pool identity

**Purpose:** Make all participants agree on the exact meaning and bytes of protocol records. Rust owns the production encoding/decoding/signature path. The written schema and shared vectors are the contract; no service may invent a competing record format.

**Existing foundation:** Terms v2, signed reservations/intents, payer receipts, exposure/checkpoint/fork records, refund commitments, pool registration/block and lifecycle records, and ballot commit/reveal records have Rust implementations or draft schemas. Existing conformance tests cover several formats.

**Remaining work:** Freeze versioned schemas and invalid/valid vectors for every public record; decide exact privacy boundaries and signing authority; implement an independent TypeScript verifier without calling Rust or sharing Rust code; add differential fuzzing and reject/accept parity checks. A Rust WASM wrapper is useful for distribution, but is not an independent implementation.

**Gate:** A second implementation reproduces the canonical bytes and validation results from vectors before a record family is declared interoperable.

### Block 2 — Order, invoice and payment flow

**Intended flow:**

1. Wallet sends a signed order intent naming the pool, exact sats, nonce/expiry and committed on-chain refund destination.
2. The order is not insured while queued. Block 3 decides it against current pool capacity.
3. Only after reservation acceptance does the provider create a fresh Lightning invoice.
4. Provider sends invoice plus signed offer/terms to ABSL through authenticated private transport.
5. ABSL independently parses BOLT11 and checks amount, payee/provider, expiry and linkage to the accepted order; it stores and delivers the private package to the wallet.
6. Wallet verifies the signed package and pays before the invoice expires (at most 10 minutes, set in the Terms). Payment status is checked separately; unknown or conflicting status keeps capacity encumbered.
7. Provider reports fiat delivery. The 30-minute Block 4 appeal timer starts only when the sequencer appends the signed status event.

**Required failure handling:** Invoice creation, validation or delivery failure must produce a linked, public terminal release event under a defined deadline. An invoice timeout alone cannot free capacity if payment may have occurred. Unpaid-invoice expiry and the previously agreed 14-day correction / 24-hour top-up-or-suspend remedy need explicit implementation and tests. Keep invoice, payment hash, refund script/salt, identity and fiat evidence private; publish only necessary commitments and state changes.

**Gate:** Wallet and provider can complete or safely abort the full flow through the real API, with replay-safe records and no silent capacity release.

### Block 3 — Per-pool open ledger and reservation blocks

**Purpose:** Prevent two accepted orders from spending the same available capacity in the normal ledger path. This is one provider, one collateral set, one pool; a second pool needs separate collateral.

**Working mechanism:** A one-minute batch is an ABSL reservation block, not a Bitcoin block. The selected single shared sequencer orders requests, evaluates each against a running exposure total, accepts only whole orders that fit, and signs the resulting block. For example, if 7,500 sats remain and requests are 5,000 then 4,000 sats, the first may pass and the second is rejected in full. An order’s principal must be covered 1:1 by eligible collateral; per-order and aggregate caps can only reduce that limit, never permit oversubscription.

**Remaining work:** Independently verify collateral UTXOs, confirmations, scripts/control, spent state and overlap across pools; secure provider pool registration; authenticate ingress; define stale-head and sequencer-recovery rules; connect wallet/provider clients. Public visibility helps detect errors but does not itself stop a malicious sequencer from signing conflicting histories.

**Gate:** The verifier-backed collateral amount and every active reservation reconcile deterministically; stale, missing, forked or unverified state fails closed.

### Block 4 — Paid-order lifecycle and capacity release

**Silent provider:** if no `FIAT_PAID` is recorded, the payer may appeal once 55 minutes have passed since the accepting pool block (longest 10-minute invoice lifetime plus the longest 45-minute delivery class). The sequencer applies one public bound because it cannot see the private offer. After such an appeal the provider can no longer report `FIAT_PAID` for that order.

**Rule:** A provider-signed `FIAT_PAID` event begins the 30-minute window at sequencer append time, not at a provider-selected timestamp. If the payer appeal is appended on time, the order remains disputed and fully encumbered. Without an appeal, the sequencer must append the terminal release after the window. No database edit or elapsed local timer alone releases capacity.

**Existing implementation:** Canonical signed actions/events, sequencer event-chain append/replay, authorization checks, deadline handling and capacity reuse after no-appeal release are implemented. The release sequence still relies on the first shared sequencer. `FIAT_PAID` is provider testimony; it does not prove fiat delivery.

**Gate:** Preserve the boundary when integrating: only Block 6 final dispute outcomes may end an appealed order’s obligation; Block 4 must never time-release it.

### Block 5 — Dispute policy and ballot records

**Implemented policy engine:** Exact-sats award arithmetic; six-confirmation entropy-anchor check; deterministic panel selection; frozen-panel commitment; standard panels 5 providers + 2 wallets, small claims 4 + 1, appeal panels 8 + 3; provider-only panels before wallet activation; full eligible bench; wallet weight derived from seats and split equally; provider weight based on square-root collateral with a 20% per ownership-group cap; 67% outcome threshold; default concurrence and dissent/fallback rules; and commit/reveal ballots bound to case, order, pool and frozen panel context. Governance weights remain separate from dispute weights. Rust-generated fixtures now check ballot bytes, selection, and panel digest. These still need independent TypeScript reproduction in Block 8.

**Current boundary:** Block 5's reusable calculation, selection, and record components are implemented. They do not establish that the registry's identities, eligibility, beneficial ownership, collateral or evidence are truthful, and a pure function cannot enforce its result against a bypassing service. The signed registry/case workflow remains Block 6.

**Working Block 6 policy resolution:** 70% of original seated jurors must reveal; defaults additionally need 67% of revealed weight and yes votes from more than half of original seats. Provider-only defaults use 75% weight and a 24-hour review window. Routing, one redraw/arbitrator fallback, and a 14-day-compatible timeline are drafted in Rulebook §9.6. The engine enforces the quorum and tally arithmetic, but the service does not yet schedule panels, alternates, arbitration, or finality. These remain non-production working rules until the Rulebook version is ratified and the independent-arbitrator and Script paths are operational.

**Gate:** Block 6 must persist the authoritative roster/panel/case, enforce eligibility, deadlines and one-appeal rules, verify ballot records, and prevent a result from changing exposure until finality requirements are met. Block 8 must reproduce the vectors independently before calling these formats interoperable.

### Block 6 — Dispute case service and final outcomes

**Current status:** Partially implemented. The draft signed envelope distinguishes provisional, final, and appeal-final outcomes; `SqliteCaseJournal` persists and replays the signed chain and enforces procedural transitions. The new `CaseService` facade adds role-to-event restrictions and requires a trusted `CaseTrust` implementation to authenticate the actor and validate event-specific facts before signing an append receipt. No production `CaseTrust` implementation is connected yet. Order/evidence validation, decision-proof integration, route/alternate/arbitrator scheduling, encrypted private evidence handling, authoritative appeal clocks, and the final Decision Record service remain missing. See [`ABSL_BLOCK6_CASE_SERVICE.md`](ABSL_BLOCK6_CASE_SERVICE.md) for remaining gates.

**Build:** Case creation and order linkage; private evidence submission/access log; provider response and cure windows; frozen roster and panel draw; ballot commit/reveal scheduling; redraw and missing-wallet handling; appeal filing/finality; signed final decision record; idempotent replay and audit history. The case service must enforce the Block 5 rules, not reinterpret them.

**Outcome handling:** Dismissal or cure can close a dispute only under the rulebook’s defined acknowledgement/finality rules. A provider-default finding creates an exact-sats payout obligation tied to the original order/refund destination and verified decision. It does not itself spend Bitcoin. Keep the order encumbered until a valid payout is confirmed on-chain; broadcast, committee approval, or an API response is not confirmation. Preserve sats-in/sats-out; no fiat repricing or punitive surcharge.

**Still requiring implementation or ratification:** evidence sufficiency and privacy; case/jury anti-Sybil and affiliation checks; the independent arbitrator registry and challenge process; exit-freeze timing against compiled Script; durable case service; how multiple simultaneous claims are handled; and exact terminal records consumed by Blocks 3, 4 and 7. No-quorum is never itself a case outcome.

**Gate:** A deterministic, persisted case can be replayed from signed records and cannot release capacity or authorize a payout before finality and the required transaction checks.

### Block 7 — Bitcoin collateral, Script and transaction execution

The detailed Block 7 path inventory, agreed v1 decisions, implementation status, unresolved parameters, and implementation sequence are tracked in [`ABSL_BLOCK7_BITCOIN.md`](ABSL_BLOCK7_BITCOIN.md). The Rust slice validates the Signet-only policy-v1 profile, compiles deterministic C/E/F descriptors, maintains a durable cross-pool outpoint and verification registry, builds/checks the F1 exact-sats payout shape, and queries two Bitcoin Core nodes for collateral verification. The sequencer uses that shared registry as a fail-closed admission and block-commit gate. Live Signet validation of the running monitor, remaining transaction paths, and signing/broadcast remain.

**Build order:** First freeze script branches, timelocks, signer roles, transaction templates, fee-reserve policy, sequence/confirmation rules and recovery behavior. Then implement collateral verification and transaction construction/validation. Keep signing keys behind a Rust signer boundary or hardware-backed key-management interface; do not pass them into Node or a browser.

**BDK timing:** Evaluate current BDK components after ABSL’s Script and transaction requirements are written. BDK can help with wallet descriptors, transaction construction and chain monitoring; it does not define ABSL’s committee rules, prove fiat delivery, or decide disputes. Use it only where its current APIs and supported Script features match the frozen design. Test the exact transactions and scripts independently before using them for a pilot.

**Gate:** Script-path and transaction vectors, fee stress cases, replacement/confirmation handling, and independent review pass on local fixtures and Bitcoin test networks. No mainnet collateral before this gate.

### Block 8 — Independent verifier, ABSL SDK and Node.js integration

**8A — Independent TypeScript verifier:** Implement directly from the schemas and vectors, separately from Rust. Check canonical parsing, signatures, commitments, pool ancestry, order package binding and state proofs. Add differential fuzzing. This is assurance code, not a Rust wrapper.

**8B — ABSL SDK:** Once records and API contracts are stable, provide a versioned TypeScript package for wallet/provider developers. It should request orders, verify accepted packages/statuses, submit payment evidence/refund destination/appeals, handle retries/errors, and expose clear `queued`, `insured`, `paid`, `appealed`, `resolved` states. The SDK must not invent protocol rules or claim stronger evidence than the underlying record proves. A Rust WASM verifier may be distributed as a convenience alongside the independent TypeScript implementation, not instead of it.

**8C — Node.js:** Add Node only for app-facing orchestration, transport adaptation, and developer APIs. Production state transitions, canonical record construction/signing, capacity decisions, and database commits stay in Rust. Node talks to Rust over a protected Unix socket or restricted loopback interface, never a public unauthenticated sidecar. Node must not hold private protocol keys or alter Rust-produced records. Consider a native Node addon only if measurements show the chosen interface is too slow.

**Gate:** Shared API and record versions, parity tests, least-privilege credentials, authenticated local IPC, and end-to-end wallet/provider test flows pass before inviting external integrators.

### Block 9 — Security and operational hardening

Implement public API authentication/authorization, TLS, rate and abuse limits, protected secrets, signing-key custody and rotation, backup/restore, database integrity checks, audit logs, privacy/access controls, monitoring/alerts, sequencer outage/fork recovery, incident response and upgrades. Model threats from malicious provider, wallet, committee member, sequencer operator, relay, Lightning backend and network attacker. Keep the prototype’s trust assumptions visible in UX and documentation.

**Gate:** Independent security review closes critical findings; operators demonstrate recovery and key-compromise procedures; fail-closed behavior is tested under dependency outages and corrupted/stale state.

### Block 10 — End-to-end tests and controlled pilot decision

Test the complete lifecycle on local deterministic fixtures, then regtest/Signet and Lightning test environments: registration, capacity admission, private invoice relay, payment evidence, fiat status, 30-minute appeal timer, dispute, payout/refund transaction, confirmations, expiry, sequencer restart/fork, and recovery. Exercise concurrent requests, replay, crashes at each persistence boundary, fee spikes, chain reorgs and malicious conflicting records. Measure capacity economics, fee reserve and operational latency from data, not guesses.

Only after Blocks 1–9 gates pass should the project consider a narrowly capped, explicitly approved pilot. A successful test suite is not an audit and does not alone justify mainnet funds.

## Dependency and implementation sequence

```text
Freeze record/API contracts (1, 2)
          ↓
Collateral-backed pool admission (3) ──→ Paid lifecycle (4)
                                             ↓
                                  Dispute policy (5) → Case service/finality (6)
                                                               ↓
                                              Bitcoin paths and transactions (7)
                                                               ↓
                                   Independent TS verifier + SDK + Node (8)
                                                               ↓
                                      Security/operations (9) → Testnet/pilot gate (10)
```

Work can proceed in parallel only where contracts are stable: conformance vectors and threat models can be written while service work continues. Do not let SDK convenience or Node APIs become a second source of protocol truth. Do not use BDK to choose protocol behavior; specify ABSL’s Bitcoin rules first, then select the appropriate Bitcoin tooling.

## Explicit non-goals for the current prototype

- The one-minute ABSL reservation block is not a Bitcoin block and does not create decentralized consensus.
- Public ledger visibility does not stop a dishonest sequencer or prove the collateral is unspent.
- A wallet-signed receipt or preimage is not by itself independent proof of Lightning settlement when the provider generated the invoice secret.
- A provider’s `FIAT_PAID` event does not independently prove fiat delivery.
- The Block 5 policy engine is not a dispute service, a final Bitcoin decision, or permission to spend collateral.
- No current implementation should be described as audited, production-ready, or safe for real funds.
