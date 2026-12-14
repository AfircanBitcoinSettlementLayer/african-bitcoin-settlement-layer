# ABSL Rust and Node.js Architecture and Security Work Order

**Status:** Agreed implementation direction and proposed security work order. This document records project decisions; it does not claim the open security gaps are already fixed.

## Current closure status

| Gap | Status |
|---|---|
| G1 — authenticated order intents | Prototype implemented: wallet-signed short-lived intent, nonce replay protection, idempotent exact retry, and bounded per-wallet/per-pool queue admission. Since 2026-12-14 an intent is also refused unless its signing key holds a current, unsuspended `ABSL-PAYER/1` registration admitted by the sequencer. This makes abuse attributable and lets the operator suspend a payer; it does not make abuse costly. Since the same date one payer is limited to 25% of a pool's NetBase in queued and open orders, and a provider can block a payer from its own pool with a signed `ABSL-PBLOCK/1` record. No appeal bond is planned. Public network anti-abuse controls, admission criteria and a registrar other than the sequencer remain open. |
| G2 — reservation release | Normal no-appeal release slice implemented with signed durable events and replay; dispute finality, unpaid expiry, and payment-evidence integration remain open |
| G3 — bound fiat promise | Record and checks implemented 2026-12-14: `ABSL-OFFER/1` is provider-signed and payer-countersigned, binds amount, currency, rail, window and a salted recipient commitment to the intent, Terms and invoice binding; the wallet SDK verifies it and the provider flow refuses to sign `FIAT_PAID` without it. Since the same date the sequencer relays the offer privately over HTTP, records the payer's acceptance, and refuses `FIAT_PAID` without it. Still open: the rail registry, the rule for when the delivery window starts, and evidence rules for service deliveries. Not ratified. |
| G4 — refund destination binding | Intent-to-Terms equality and refund-opening digest checks implemented; Rust workspace verification passes. Full refund transaction flow remains open |
| G5 — dispute-to-Bitcoin path | Open |
| G6 — collateral verification | Two-node Bitcoin Core verifier is connected to sequencer registration/admission through a shared SQLite verification and halt registry; mock-tested only. The recurring revalidation monitor is implemented in the sequencer daemon; running it against live Signet nodes remains open. |
| G7 — service authentication and operations | Open |
| G8 — Lightning invoice and settlement evidence | Open; interfaces exist, no production parser/backend is connected |

**Verification on 2026-10-16:** `cargo fmt --all -- --check` and `cargo test --offline --workspace` passed. The suite uses Rust code only; independent TypeScript verification does not exist yet.

## 1. Agreed Rust and Node.js split

### Production path

- Rust is the authoritative production implementation for canonical protocol records, cryptographic signing and verification used by state-changing services, capacity decisions, order transitions, and sequencer commits.
- Rust owns the sequencer database and all atomic ledger changes. Private signing keys remain in the Rust service or its configured key-management boundary; Node.js does not receive private keys.
- Provider and sequencer daemons may expose a narrow local interface to Node.js. Prefer a Unix-domain socket when processes share a host. Use loopback HTTP only where deployment requires it, and protect it with authenticated local access. Do not expose this interface to the public network as part of the prototype.
- Node.js may handle application orchestration, API adaptation, and transport. It must not construct, edit, or sign canonical protocol records. It forwards validated inputs and relays the completed records returned by Rust.

### Independent verification path

- Write a separate TypeScript verifier from the written wire specifications. It must not call Rust, consume Rust-generated logic, or share implementation code with the Rust encoder/verifier.
- Rust and TypeScript must consume the same checked-in valid and invalid vectors. Differential fuzzing should compare accept/reject outcomes and decoded fields; a mismatch fails CI.
- A Rust-to-WASM build may provide a convenient browser/npm verifier, but it is the Rust implementation running in another environment. It does **not** count as the independent TypeScript implementation required for cross-implementation assurance.
- Consider a native Node addon only if measured WASM performance is insufficient. Mobile bindings can reuse Rust after the protocol and interfaces stabilize.

## 2. Security gaps to close before Node integration

The following are protocol and implementation gates. The Node integration must not be used to paper over them.

### G1. Authenticate and bind order intents

The sequencer now requires `SignedOrderIntentV1`: a BIP340 wallet signature binds the chain, pool, order ID, exact sats amount, refund commitment, wallet nonce, issuance time, and expiry. Admission verifies the signature and time window before queueing; a unique `(wallet_key, wallet_nonce)` constraint blocks replay, exact retries are idempotent, and prototype limits bound pending requests per wallet and pool. Accepted/rejected queue outcomes are only final in a signed pool block; queue acknowledgement is not insurance. These controls do not stop Sybil identities, network floods, or IP-level abuse. Those require authenticated public ingress and network-level rate limits before deployment.

### G2. Define safe reservation release

Implemented for the normal paid-order/no-appeal path. `PoolOrderActionV1` binds a provider-signed `FIAT_PAID` report or payer-signed appeal to an accepted block entry. The sequencer appends a sequencer-signed event with a monotonic per-pool sequence, prior-event hash, and sequencer append time. `FIAT_PAID` starts the adopted 30-minute appeal window at append time. A timely payer appeal remains encumbered and cannot be auto-released. Without an appeal, the sequencer worker appends a terminal release at or after the deadline. SQLite uses an immediate transaction for append; future admission blocks reconstruct states from the signed block and lifecycle histories. The provider's `FIAT_PAID` report remains an assertion, not proof of fiat delivery; this short window is an explicit trust/risk choice.

Added 2026-12-14: the appeal window is 30 minutes, and a payer can appeal an order whose provider never reported `FIAT_PAID` once 46 minutes have passed since the accepting block. Still open: appealed-order final resolution, unpaid-invoice terminal expiry, independent payment evidence, and the 14-day late-payment correction plus 24-hour top-up-or-suspend remedy. The 60-second invoice timeout alone must never release capacity. Keep exposure if payment is pending, unknown, or possibly in flight. All releases must remain pool-scoped, append-only, linked to the accepted block entry, and verifiable from public history. A provider-local database edit must never release a public reservation.

### G3. Bind the provider's fiat promise before payment

Current Terms and invoice binding do not commit to a complete fiat-delivery promise. Define a versioned private offer/terms record that identifies the fiat amount and currency, quoted rate or fixed amount, delivery method, recipient/destination commitment, delivery deadline, and applicable claim window. The provider signs it; the wallet explicitly accepts it before invoice payment; its digest is bound into the accepted order package. Keep private personal and payment details out of the public ledger, while publishing only the commitment required to prove which promise applied.

### G4. Bind refund destination end to end

The accepted intent commits to a refund destination, and the invoice Terms carry a refund commitment. The verifier must require exact equality between these commitments and bind the value through the accepted block entry, private Terms, invoice binding, and wallet-verified package. The direct comparison between `intent.refund_commitment` and `terms.refund_onchain_commit` is implemented in `InvoiceBindingV1::verify_accepted_intent` and covered by a test that simulates a provider re-signing a package with a substituted refund commitment; the test confirms rejection. End-to-end refund opening still needs to validate the committed Bitcoin network and script against the revealed salt/script and must not permit destination substitution.

### G5. Specify and implement the dispute-to-Bitcoin path

The state machine includes dispute labels and a claims allocator, but the end-to-end case workflow and Bitcoin spend authorization are absent. Specify filing eligibility and deadlines, evidence access, response windows, reviewer selection and conflict handling, decision record format, appeal/finality rules, payout amount (exact sats owed), fee-reserve use, and the Bitcoin transaction/script branch that executes each outcome. Do not release collateral because a provider reports fiat paid. A decision record must be linked to the order, accepted terms, and the exact payout/refund transaction; ambiguous or missing evidence must fail closed under an explicit rule.

### G6. Verify collateral before counting it

The two-node Bitcoin Core verifier checks Signet/genesis/tip, unspent outputs, exact descriptor scripts, confirmations and cross-pool outpoint exclusivity. It writes a verification record into the same SQLite database used by the sequencer. Pool registration, intent admission and block commit require matching evidence; the verifier's persistent halt is checked by the sequencer, including for queued orders. The current code is mock-tested only. Still needed: run it against live Signet nodes, deploy a monitor that regularly calls revalidation and halts on reorg/spend/RPC failure/node disagreement, define controlled outpoint release and recovery, and independently review the implementation. Until the monitor runs, the database reflects the last verification event, not a continuously guaranteed live chain state.

### G7. Authenticate and protect service operations

The sequencer prototype lacks production authentication, TLS, rate limits, secure key custody, recovery, and operational controls. Before a controlled integration, define identities and authorization for wallet submissions, provider invoice packages, registrations, releases, status reports, and administrative actions. Keep the local Rust interface private; protect public ingress separately. Add durable audit records, backup/restore procedures, key rotation, and fail-closed behavior for stale or unavailable dependencies.

### G8. Verify Lightning invoice and settlement evidence

The provider flow still depends on an injected backend. The sequencer's private relay now exists but stores the BOLT11 string without decoding it, and has no settlement integration. ABSL must decode and validate the invoice itself against the accepted intent and signed provider offer before delivery. Define how a wallet-provided preimage and the provider node's settlement result are checked and what each proves; a matching preimage alone is not proof of settlement when the provider created the invoice. `Unknown`, `Pending`, mismatched amount/hash/payee, and unavailable backend states must retain exposure and never be treated as paid or unpaid automatically.

## 3. Work order

1. Ratify the record authority and actor/key model for signed intents, offers, lifecycle events, disputes, and collateral registration.
2. Version the affected records and amend the schemas and vectors. Do not silently change existing canonical bytes.
3. Complete the Rust end-to-end verifier for the accepted private package and the Bitcoin refund-opening path; the refund-intent/Terms equality check is implemented and workspace-tested.
4. Implement collateral verification, lifecycle/release records, fiat-offer binding, dispute decisions, and Lightning invoice validation as explicit Rust core/service boundaries.
5. Write the independent TypeScript verifier and run shared-vector plus differential-fuzz checks in CI.
6. Only then add the Node.js integration service/client. Node relays Rust-created canonical records and owns no signing keys or ledger database.
7. Validate the integrated flow on local deterministic fixtures and Bitcoin/Lightning test networks before any real-funds use.

## 4. Scope and limitations

This plan preserves the selected single shared sequencer for the first prototype. It remains a trusted coordinator that can censor or equivocate; a signed public history makes decisions inspectable but does not create consensus. The plan also does not claim that a signed receipt or provider status proves collateral, Lightning settlement, or fiat delivery. Those claims require the checks and evidence rules above.

