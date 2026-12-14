# ABSL Implementation Baseline v0.1

> **Historical baseline — superseded for the open-ledger Blocks 1–2 direction (2026-10-12).** This document records the earlier provider-only reservation authority and provider-to-wallet invoice flow. The current target is documented in [ABSL_OPEN_LEDGER_BLOCK_PLAN.md](../docs/ABSL_OPEN_LEDGER_BLOCK_PLAN.md): one shared sequencer, separate public history per collateral pool, wallet intent admission before invoice creation, and provider invoice delivery through ABSL. Keep this file only as a record of the earlier implementation baseline; do not use its provider-only authority or invoice ordering as the current target. The code still implements the legacy flow until sequencer and relay integration are built.

**Purpose:** Freeze a small, testable protocol baseline so implementation can begin without reopening settled design questions in every discussion.

**Status:** Working implementation specification. It records adopted project decisions and proposes conservative defaults for the remaining implementation gaps. It is for local development and Bitcoin Signet testing. It is not audited, does not authorize mainnet funds, and does not claim Lightning settlement is trustless.

**Scope:** Provider node, reservation ledger, capacity verification, Lightning invoice lifecycle, payer receipts, provider status, on-chain refund destination, optional Nostr discovery, Terms Record encoding, and the minimum tests needed to progress to a Signet pilot.

## 1. How to use this document

This document is the implementation baseline for the first reference implementation. It supersedes older working notes only where it explicitly says so. It does not silently amend the full Rulebook or the provider-node architecture; those documents are to be reconciled after this baseline is accepted.

The implementation uses three labels:

- **Adopted:** a decision already made in project discussion. Implement it as written.
- **Baseline default:** a concrete, conservative choice proposed here to unblock the test implementation. Keep it in a versioned parameter or interface so it can be changed before a real-funds pilot.
- **Pilot gate:** a condition that must pass before a Signet pilot or any real-funds deployment. It does not prevent writing code or running local tests.

Changes to an adopted rule require an explicit versioned change. New implementation details should not be returned to open discussion unless a test exposes a real conflict or failure.

## 2. System boundary and trust statement

ABSL is a Bitcoin collateral and order-accounting protocol with a Lightning payment leg. A provider runs an ABSL node connected to the provider's Lightning node or service. Wallets use the provider's HTTPS order API. Nostr is optional discovery and messaging; it is not part of payment verification or capacity consensus.

Bitcoin can enforce the collateral spending paths described by the Rulebook. It cannot inspect a private Lightning payment or independently confirm delivery of local fiat. ABSL must therefore state who attests to those facts and preserve evidence for disputes.

**Trust statement for v0.1:**

1. The provider Lightning backend is the operational source of invoice state. A provider-signed backend status is an attestation, not public proof.
2. The payer wallet keeps its own successful-payment record and can submit a signed receipt. A matching preimage alone is not independent settlement proof: the invoice issuer knows its preimage before payment.
3. The provider-only signed log is the selected reservation authority. Optional provider-signed checkpoints aid record distribution but are neither independent witnesses nor a payment gate. A provider can equivocate or hide a branch; the wallet cannot prove global completeness from provider signatures alone.
4. Provider fiat-delivery status is a provider statement. A payer confirmation, dispute path, and locked collateral provide the remedy; the status itself is not proof that fiat arrived.

## 3. Adopted economic and customer-protection rules

### 3.1 Exact-sats protection

- ABSL protects BTC-denominated principal, not fiat purchasing power.
- The protected principal `s` is the exact fixed invoice amount paid to the provider. A payer's Lightning routing fee, if any, is outside `s` and is not added to or subtracted from the collateral claim.
- A full default payout returns exactly `s` sats to the payer's committed on-chain refund script. No fiat recalculation, penalty, or surcharge changes `s`.
- Local fiat delivery is a separate obligation recorded in the order terms. BTC price movement does not change either the sats principal or the promised local amount.
- Refunds are on-chain only in this baseline. No Lightning refund address is accepted as the insured refund destination.

### 3.2 Collateral capacity, per-order limit, aggregate limit

Let:

- `C` = confirmed, unspent collateral sats across the provider's active collateral set;
- `F_res` = collateral-funded Bitcoin miner-fee reserve for the approved collateral payout and successor transaction templates;
- `NetBase = max(C - F_res, 0)`;
- `R_active = R_pending + R_open + R_disputed`, counting each order in exactly one state.

The following rules are **adopted**:

```text
S_order_max = floor(25% * NetBase)
A_protocol  = floor(50% * NetBase)
Available   = max(min(A_provider, A_protocol) - R_active, 0)
```

- A provider may set `A_provider` lower than `A_protocol`; it may not set it higher.
- Tier 1 accepts an order only if `s <= S_order_max`, `s <= Available`, and the collateral state is current and valid.
- Tier 0 is uninsured and must be labelled uninsured from quote through payment.
- If `F_res`, collateral confirmation, the provider cap, or the active exposure total is unknown or stale, fail closed: issue no insured reservation.
- `J_open` is removed from this baseline. Dispute-process operating costs are paid from a separately funded Dispute Pool, not counted a second time against collateral. Miner fees for collateral spends remain in `F_res`.

Example: with `C = 100,000 sats` and `F_res = 5,000 sats`, `NetBase = 95,000`. The per-order maximum is 23,750 sats. The protocol aggregate cap is 47,500 sats. If 20,000 sats are already pending, open, or disputed, no new insured order may exceed 27,500 sats, subject also to the per-order maximum.

### 3.3 Reservation and release principle

- A reservation is counted before the invoice is exposed to the wallet.
- The 60-second payment window begins only when the wallet receives the invoice and signed reservation package.
- The provider cannot count one order in multiple exposure buckets or release it before the specified terminal event.
- A routine dispute does not create a new whole-collateral freeze transaction. It moves the order's principal from `R_open` to `R_disputed`; total exposure is unchanged.
- A collateral payout or exit must preserve enough confirmed collateral for every remaining eligible obligation under the existing Rulebook state machine.

## 4. Provider-only reservation log and fork handling

### 4.1 Authority and limits

The provider signs each reservation and release record using its log key. This is the selected Block 1 authority. No committee or external witness signs ordinary reservations, and no checkpoint delay is imposed before an invoice can be returned.

The provider log is an authenticated accounting statement, not independent proof that collateral exists or that no other branch exists. A wallet can verify the provider signature, Terms binding, sequence, predecessor, and arithmetic in the history it has received. It cannot detect a branch the provider has never shown it. The provider may deliberately sign conflicting successors from separate databases; the protocol treats that as equivocation and preserves evidence, but provider-only signatures cannot prevent it or guarantee timely discovery.

The risk is bounded only by other controls actually implemented and verified: collateral Script rights, conservative per-order and aggregate caps, accurate exposure accounting, single database compare-and-append for local concurrency, and eventual branch evidence when both records surface. These do not turn a provider-only log into a globally complete log. No document or API may claim otherwise.

### 4.2 Canonical records and admission

The exposure schema defines a signed entry binding chain, provider key, collateral set, sequence, previous entry hash, action, order identifier, Terms digest, canonical signed reservation-record hash, order amount, and resulting active exposure. `Reserve`, `Release`, and `Restore` transitions are checked against the prior head and exact arithmetic. These are private per-order records, not public discovery payloads. The provider storage layer commits the reservation receipt and exposure entry atomically; the HTTP order response returns both. The payment-status route verifies Terms against the signed reservation and queries the provider Lightning backend. Only an exact hash-and-amount `Settled` result advances the order to `Paid`; `Pending` and `Unknown` keep the order counted. This reports the provider node's operational view and is not independent settlement proof. Release/restore append logic exists in storage, but fiat/dispute/refund/timeout routes and their verified evidence remain outside this block.

The provider performs an atomic compare-and-append against its current local ledger head. If the expected head changed, the request retries from the new head or fails closed. A successful database commit returns the invoice, Terms, signed reservation, exposure entry, and preceding exposure head when present; failure must not disclose the invoice as insured. The 60-second payment window begins when the wallet receives that package.

No `T_board`, quorum, public rounding quantum, or committee reservation signature exists in this profile. The provider must not imply that a signed checkpoint is independent corroboration.

### 4.3 Optional checkpoints

The provider may periodically sign a checkpoint containing its checkpoint sequence, previous checkpoint hash, exposure-log sequence/head, and active exposure total. Checkpoints are optional transport aids for wallets, relays, and monitoring systems. They do not block invoice issuance or payment, do not independently verify collateral, and do not prove that the provider disclosed every branch. Their freshness is an informational status; stale or missing checkpoints do not make a reservation independently verified.

### 4.4 Fork evidence and recovery

- Two valid provider-signed successors with the same predecessor and sequence but different contents are cryptographic evidence of provider equivocation.
- Preserve both records and their histories. Do not choose a winner by relay arrival order, timestamp, or which branch appears in the provider database.
- Stop new insured reservations for the affected collateral set once the fork is detected.
- Reconstruct eligible obligations on both branches, deduplicate only exact same-order/same-Terms obligations, and account for their union. Conflicting amounts for the same order are an invalid fork requiring adjudication; they must not be silently merged.
- If combined eligible obligations exceed collateral, use the adopted claims-round allocation rules. Never imply full recovery where collateral is insufficient.
- A fork-resolution record is a deterministic evidence summary only. It does not select a Bitcoin spend path, authorize a payout, or replace the Rulebook's committee and Script requirements.

These rules detect and respond to surfaced forks. They do not prevent a hidden branch or guarantee that every wallet learns of a fork. That limitation remains a named trust assumption for any pilot using provider-only authority.

## 5. Lightning invoice lifecycle and evidence

### 5.1 Order state machine

```text
QUOTE
  -> RESERVED
  -> INVOICE_ISSUED (60-second payer window)
       -> PAYMENT_PENDING
            -> PAID
            -> CANCEL_REQUESTED -> CANCELED_FINAL
            -> PENDING_UNKNOWN
```

After `PAID`, fiat-delivery states are tracked separately:

```text
PAID -> FIAT_PENDING -> FIAT_PAID -> PAYER_CONFIRMED / CLAIM_WINDOW
                                -> DISPUTED -> RESOLVED
```

### 5.2 Payment evidence and trust boundary

- The provider Lightning backend is the operational authority for invoice state. Its adapter must return the invoice ID, payment hash reference, amount, state, event sequence, and timestamps through an authenticated local API. Store a digest of the raw response for audit; the digest is not proof that the provider told the truth.
- The wallet independently records its successful payment and can submit a signed payer receipt bound to order ID, Terms digest, payment hash, amount, and a unique report ID. It may include the preimage as private dispute evidence.
- A matching preimage checks the invoice hash but is not, by itself, independent settlement proof because the invoice issuer already knows it. A wallet receipt is evidence attributable to the wallet, not a public Lightning settlement proof.
- `PAID` requires a matching settled state from the provider backend. The payer receipt is retained as corroborating evidence and can challenge a false unpaid state. Mismatch or outage means `PENDING_UNKNOWN`; do not infer paid or unpaid.
- LUD-21 may be an adapter fallback only if it returns a real preimage matching the invoice hash. A bare `settled: true` is insufficient. Its result remains an endpoint attestation.

### 5.3 Expiry, cancellation, and late payment

- Invoice expiry is 60 seconds from invoice creation. The wallet payment timer starts when the invoice and reservation certificate are returned.
- At expiry, the provider requests invoice cancellation and queries the backend. It may append `EXPIRED_UNPAID` only when the backend has a terminal canceled/expired state and confirms no accepted or in-flight payment attempt remains.
- A timeout, expired wall clock, HTTP error, missing webhook, or provider assertion without backend evidence is not a terminal unpaid state. Keep `PENDING_UNKNOWN`, keep the reservation counted, and stop new quotes if the pending limit is reached.
- **Signet/default correction period:** for 14 days after the public `EXPIRED_UNPAID` record, the payer may submit a wallet-signed correction bound to the payer key, order ID, Terms digest, amount, and invoice hash. A matching preimage checks the invoice hash but is not sufficient alone to prove settlement. The correction enters the dispute evidence process; it does not silently make the backend's earlier status disappear. If accepted, it restores the order's original exposure position. If capacity has been reused, the provider must top up within 24 hours or stop new insured orders. The provider remains responsible for eligible loss if it cannot top up.
- Backend outage, late settlement, duplicate webhooks, partial or overpayment, and in-flight HTLC behavior must be covered by the adapter state tests. No automatic release is allowed for an ambiguous state.

The provider backend can lie or be compromised; the correction period is recovery and deterrence, not cryptographic prevention. This limitation is explicit and must appear in provider and wallet trust disclosures.

## 6. Fiat status, payer confirmation, claims, and refunds

### 6.1 Delivery and reserve release

- Provider reports `FIAT_PAID` with a signed status record bound to the order and local amount. The record starts a payer prompt; it does not itself release collateral capacity.
- **Baseline default:** if payer confirms receipt using the bound wallet key, the order is closed and its principal reservation is released. The acknowledgement is final unless forged or mismatched.
- If payer reports a problem, open a dispute and move the principal to `R_disputed`.
- If payer does not respond, hold the principal for a 30-minute appeal window beginning when the signed provider `FIAT_PAID` record is appended to the public order history and made visible to the payer. The provider cannot backdate the start. A timely appeal keeps the order exposure reserved through final dispute resolution. If no appeal arrives within 30 minutes, a sequencer-committed terminal release event may release the order exposure. `FIAT_PAID` remains a provider assertion, not proof that fiat arrived; the 30-minute interval is an explicit risk choice.
- The 14-day correction period and 24-hour top-up-or-suspend remedy apply specifically to accepted corrections of an `EXPIRED_UNPAID` record. They do not extend the paid-order appeal window. Unknown, pending, or possibly in-flight Lightning payment status never permits release.

### 6.2 Disputes and exact-sats payout

- Claim principal is the order's exact `s` sats. No fiat conversion, penalty, or surcharge applies.
- A routine claim changes accounting state only; it does not freeze the whole collateral output.
- Dispute workflow, notices, decision records, appeals, claim rounds, pro-rata shortfall treatment, and P1/P2/E-to-F Script spends must match the Rulebook. A provider node cannot create Script authority by changing its ledger.
- The protocol may not accept new receipts if the aggregate limit would be exceeded, if the collateral is stale/unconfirmed/spent, or if a fork is unresolved.
- Any claim payout must include the claimant principal in full when funds suffice. Miner fees come from `F_res`; claimant principal is not reduced by the miner fee. If the collateral cannot satisfy all eligible claims, use the adopted claims-round rules and state explicitly that full recovery is not guaranteed.

### 6.2.1 Two-pass shortfall allocation

- Freeze one claims-round snapshot at its cutoff. Only eligible claims in that snapshot participate; later claims enter a later round under the applicable filing rules.
- In pass one, an allowed claim is paid its floor-pro-rata share of the available claim pool, using the sum of allowed principal plus the full principal of every still-pending claim as the denominator. A pending claim receives no early payout. Keep the remaining amount needed for pending claims and all rounding remainder protected.
- After every claim in the snapshot is finally allowed or denied, compute each allowed claim's final target. If total allowed principal fits the pool, each allowed claim receives its full principal. Otherwise distribute the pool pro rata by allowed principal using largest-remainder rounding; ties go to lexicographically lower claim IDs.
- Pass two pays each claim only the difference between its final target and its pass-one payment. Denied claims receive zero. Any amount left after all targets are met remains unallocated. The allocator does not decide eligibility or authorize the Bitcoin spend.

### 6.3 Refund destination and refund funding

- Wallet collects an on-chain Bitcoin refund destination before payment and validates it for the selected network.
- Terms commit to the canonical `scriptPubKey`, not a display address string. Proposed commitment:

```text
refund_commit = SHA256(
  "ABSL/refund/v2" || chain_genesis_hash || random_salt_32 ||
  CompactSize(scriptPubKey_length) || scriptPubKey
)
```

- The refund script and salt are revealed only to the provider/authorized dispute process when needed. Public discovery/status records never receive them.
- A voluntary cure refund is paid by the provider from operational funds; the provider pays its miner fee. It does not use collateral or `F_res`.
- A collateral default payout uses the designated collateral spend path; `F_res` covers only approved collateral spend fees and fee bumps.
- On-chain refunds must be batched or have a minimum order-size policy if a small principal cannot be refunded economically. The minimum is measured and set before a real-funds pilot.

## 7. Terms Record v2 and canonical encoding

ABSL-TERMS/2 is the first versioned fixed-order binary record. It uses the version tag, fixed field ordering, big-endian integers, raw hashes/keys, and length-prefixed ASCII text. Each implementation rejects malformed lengths, wrong key encodings, unsupported versions, invalid network identifiers, and ambiguous values before payment.

The attached 392-byte sample vector is **not a valid final vector**: while its serialization and digest match, its `log_key_ref` and `ln_payee_node_id` values do not encode valid secp256k1 public keys. Regenerate the vector with valid keys and add an explicit Bitcoin chain identifier before freezing the schema. Keep the existing sample as a serialization fixture only, clearly marked invalid for semantic validation.

Required v2 rules:

1. `sats_amount` is exact invoice principal, u64 big-endian.
2. `window_seconds` is a duration; the delivery deadline is derived from settlement, not prefilled before payment.
3. `invoice_expiry` must match the invoice and be no later than invoice creation plus 60 seconds.
4. `refund_onchain_commit` uses the domain-separated construction above.
5. `log_key_ref` must be a valid x-only secp256k1 point; `ln_payee_node_id` must be a valid compressed secp256k1 point.
6. Terms digest binds protocol version, chain, order, invoice, amount, refund commitment, collateral lineage, policy, provider-key epoch, provider log key, and parameter set. The parameter-record encoding itself remains a ratification gate.
7. One independent encoder and a second independently written encoder must produce identical full bytes and digest. Same-author ports do not meet the independence requirement.

The frozen schema must include exact field order, lengths, text normalization, byte-order examples, signature domains, valid vector, invalid vectors, and a published digest before wallet-provider interoperability work begins.

## 8. Fee reserve and bounded fee behavior

`F_res` is calculated from the maximum simultaneous set of collateral-funded transactions the protocol permits:

```text
F_res = max_over_valid_concurrent_sets(
          sum(template_vsize * approved_fee_rate)
        ) + approved_RBF_CPFP_headroom
```

The registry must publish the compiled templates, maximum transaction count/concurrency, fee-rate ceiling, bump steps, and shortfall procedure. Do not double-count voluntary refunds or fees funded by the provider's Dispute Pool. p95/p99 fee history may inform the ceiling but is not itself a guarantee.

**Fail-closed rule:** if the approved reserve or fee ceiling cannot cover the required next collateral action, stop new insured orders. Existing obligations remain live. Provider must replenish the reserve or use the ratified delay/fee-shortfall path. No fixed reserve promises confirmation at every possible fee market condition.

## 9. Optional Nostr

- Nostr carries provider discovery and optional signed status or private messages only.
- Provider identity key, HTTPS endpoint, protocol version, and status key must be bound in a signed provider announcement.
- Nostr relay order, event count, and availability never determine capacity, payment settlement, order state, or the winning fork branch.
- Payment hashes, preimages, invoices, refund scripts, order IDs, and private dispute evidence are never published in public Nostr events.
- The first reference implementation and conformance tests work without Nostr. Add Nostr only after HTTPS order/API behavior passes the core suite.

## 10. Implementation sequence

### Stage A: protocol core and test vectors

- Implement canonical Terms parsing/serialization, key validation, signatures, refund commitments, exposure entry encoding, state transition rules, and deterministic capacity calculations.
- Generate valid and invalid fixtures. Two independently written encoders must agree before interoperability is claimed.

### Stage B: provider reservation reference service

- Implement the provider-only atomic compare-and-append ledger with durable sequence/head storage, idempotency, signed release/restore entries, provider key rotation, and audit export.
- Test concurrent quotes, provider fork across separate databases, crash before/after commit, stale collateral, and duplicate order IDs. Checkpoints remain optional and nonblocking.

### Stage C: provider node and simulated Lightning adapter

- Implement quote/order APIs and invoice lifecycle state machine behind an adapter interface.
- First run against a deterministic fake backend that can simulate settled, expired, canceled, in-flight, late, duplicate, partial, overpaid, delayed, and unavailable outcomes.
- Enforce the rule that an invoice is not exposed as insured until the provider-signed reservation is atomically committed.

### Stage D: wallet client and receipt verification

- Verify provider, invoice, Terms, amount, caps, expiry, reservation signature, and available collateral evidence before payment.
- Submit payer-signed payment result; keep preimages private; reject replay or cross-order use.
- Test every failure path as a clear “uninsured,” “pending,” “unavailable,” or “mismatch” state; never silently upgrade to insured.

### Stage E: Signet integration

- Connect provider node to a real Lightning test backend and Signet collateral descriptors/transactions.
- Test exact fee accounting, payout construction, exit confirmation timer, successor ceremony, refund script reveal, block delays, fee bumps, fork evidence and claim evidence.
- Obtain independent review of Script descriptors, cryptographic formats, provider-only fork limits, Lightning adapter, and state machine before any real-funds pilot.

## 11. Minimum acceptance tests

### Capacity and provider-only log

1. With `C=100,000`, `F_res=5,000`, an order of 23,751 sats is rejected; 23,750 is accepted only if aggregate capacity remains.
2. Once total active exposure reaches 47,500 sats in that example, the next insured reservation is rejected.
3. Two simultaneous requests against one head produce one next sequence; no oversell or duplicate sequence is accepted.
4. A provider-signed fork is preserved; no “first relay wins” resolution occurs; new insured reservations stop.
5. A provider-signed fork is detected when both conflicting successors are available; new insured reservations stop and both branches are preserved. A hidden branch cannot be ruled out by provider-only signatures.
6. Exposure entries contain only the fields specified in the schema and never publish invoice strings, preimages, refund scripts, or payer identity.

### Invoice and status lifecycle

7. Invoice is never returned as insured before the provider-signed reservation is atomically committed.
8. The 60-second payer window begins at invoice delivery; expiry mismatch is rejected.
9. `EXPIRED_UNPAID` cannot be emitted while the backend is ambiguous, unavailable, or has an in-flight payment attempt.
10. A late correction within 14 days restores the original exposure; missing top-up suspends new receipts.
11. Duplicate backend events and wallet reports are idempotent; delayed events cannot move a terminal order backward.
12. Preimage mismatch, payment-hash mismatch, wrong amount, wrong order, invalid signature, and stale report all fail closed.

### Delivery, claims, refunds, and fees

13. Provider `FIAT_PAID` alone does not release capacity. Payer confirmation releases; payer problem opens a claim; no response holds through the filing-window maximum.
14. Full payout returns exact `s` sats; fee comes from `F_res`, never deducted from claimant principal.
15. Voluntary cure refund spends provider operational funds, not collateral or `F_res`.
16. Refund commitment opens only for the committed network/script; wrong script or salt fails.
17. Fee reserve is sufficient for every valid concurrent transaction set under the approved ceiling; exceeding it stops new receipts and invokes the explicit shortfall path.

### Terms and Nostr

18. Two independent encoders produce the same frozen Terms bytes and digest for valid vectors.
19. Invalid secp256k1 keys, wrong network, malformed lengths, unknown version, duplicate fields, and noncanonical text are rejected.
20. Core wallet-provider operation and tests pass with Nostr entirely disabled.

## 12. Parameters to freeze before Signet pilot

The following are implementation variables, not recurring design debates. Their values are measured, recorded, and changed only through a versioned parameter update:

| Parameter | Signet baseline | Freeze rule |
|---|---:|---|
| Per-order cap | 25% of `NetBase` | Adopted formula; provider can lower only |
| Aggregate exposure cap | 50% of `NetBase` | Adopted formula; provider can lower only |
| Reservation authority | Provider-signed log | Adopted direction; provider-only does not prevent hidden forks |
| Checkpoints | Optional provider-signed | Nonblocking; not independent witnesses or a payment gate |
| Payer invoice window | 60 seconds | Adopted from current design |
| Late unpaid correction | 14 days | Baseline from patch; exact record and deadline rule required |
| Late-correction top-up | 24 hours | Baseline from patch; failure suspends new receipts |
| Fiat no-response hold | 30 minutes after public visible `FIAT_PAID` | Adopted; timely appeal keeps exposure through final dispute resolution |
| Payout velocity cap, juror fees, minimum insured size | measured before Signet pilot | Must be in parameter registry; no silent placeholders |
| `F_res` | measured from compiled transaction set | No pilot until templates, concurrency, ceiling and bump policy are frozen |

## 13. Remaining pilot gates (not blockers to local implementation)

2. **Terms v2 freeze:** add chain identifier, regenerate a valid-key vector, and obtain a genuinely independent encoder result.
3. **Lightning backend contract:** define authenticated status evidence and terminal no-payment semantics for each supported backend. If a backend cannot distinguish terminal cancellation from in-flight/unknown, it is unsupported for insured orders.
4. **Bitcoin Script and fee registry:** compile the C/E/P1/P2 and successor spend templates; measure vsize, fee bump options, confirmation dependencies, and `F_res`.
5. **Dispute economics:** fund and define the Dispute Pool, juror/reviewer fees, pool custody, claim batching, and shortfall behavior.
6. **Privacy review:** confirm exposure records and discovery status do not expose invoice, preimage, refund script, or payer identity.
7. **Independent review:** protocol, cryptographic encoding, Lightning adapter, wallet, provider-only fork limits, and Bitcoin Script reviews before mainnet.

## 14. Reference decisions carried forward

- BTC-only principal and exact-sats refund/payout.
- On-chain refund destination; no Lightning refund path in v0.1.
- Provider node is the core service; Nostr is optional discovery.
- Reservation occurs before invoice exposure; invoice is single-use and fixed amount.
- Provider ledger does not decide a fork by relay ordering; conflicting branches are preserved and insured issuance stops.
- Provider-only signatures authorize ordinary reservations; no committee signature or independent witness is required for each reservation.
- No ordinary whole-collateral freeze for every claim; disputed principal remains accounted against total exposure.
- Exit timer begins on confirmation of the exit-pending output whose CSV rule is being used. Exact timer values and compiled spend paths remain a Rulebook/Script gate.
- No real funds until the Signet gates and independent reviews pass.

## 15. Source documents and external protocol references

This baseline consolidates the current provider-node architecture, the v3e Rulebook review, the v3f eight-problem patch proposal, the Terms v2 sample, and decisions made in project discussion. This baseline supersedes earlier unratified board-quorum text: provider-only reservation logging is selected, while checkpoints are optional and nonblocking. Unresolved Lightning settlement and collateral verification limits remain explicit.

Primary protocol references:

- [BOLT 11 invoice specification](https://github.com/lightning/bolts/blob/master/11-payment-encoding.md)
- [BOLT 12 offers and payer proofs](https://github.com/lightning/bolts/blob/master/12-offer-encoding.md)
- [LUD-21 verify specification](https://github.com/lnurl/luds/blob/luds/21.md)
- [Nostr NIP-01](https://github.com/nostr-protocol/nips/blob/master/01.md)
