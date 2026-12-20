# ABSL Implemented Rules

**Scope:** rules enforced by the current Rust code, not every rule proposed in the wider ABSL rulebook.  
**Status:** implementation map for the v0.1 prototype; not a ratified protocol specification.

**Open-ledger update (2026-10-12):** The selected target authority is one shared sequencer with separate pool histories, not provider-only reservation logs. A single-host reference sequencer now has durable SQLite queues, atomic signed-block commits, a 60-second worker, and read APIs. The pool-registration/intent/block/invoice-binding formats, wallet verifier, and ABSL invoice-package gate remain draft formats. The sequencer is not wired into the existing provider HTTP order flow and does not independently verify collateral. Legacy implementation statements below describe code that still runs, not the new target flow.

## Reading labels

- **Enforced now** means the current implementation rejects invalid inputs or transitions for that rule.
- **Partial** means some underlying data or checks exist, but the complete rule/workflow is not implemented.
- **Not implemented** means it must not be assumed to protect a real order today.

## A. Terms and cryptographic record rules — enforced now

### A1. Terms record has one canonical shape

`TermsV2` uses the `ABSL-TERMS/2` tag and a fixed 337-byte encoding. Integer fields are unsigned big-endian. Hashes and public keys are fixed-width binary fields. Decoding rejects wrong lengths, a wrong version tag, and invalid field values; there is no free-form text in the signed terms bytes.

### A2. Terms bind one order to one Lightning invoice and refund commitment

The record includes order ID, payment hash, exact sats amount, invoice creation/expiry, and an on-chain refund commitment, along with chain, collateral-policy, provider-log-key epoch, and parameter-set identifiers. Its domain-separated SHA-256 digest is what the reservation record commits to.

The code checks a nonzero amount and identifiers, valid secp256k1 key encodings, a positive order window, and an invoice lifetime no longer than 10 minutes. It does not independently decode a BOLT11 invoice or prove the invoice is payable; that is the responsibility of a real Lightning adapter, which is not yet connected.

### A3. Provider reservation receipt must be signed and linked

An `ABSL-RESERVE/1` record commits to chain, provider key, order ID, exact Terms digest, sats amount, sequence, and previous record hash. The Schnorr signature is verified over a domain-separated digest. A successor must use the same chain and provider, increment sequence by one, and reference the prior record hash.

Wallet code can verify the selected provider key, Terms digest, signature, and link. This proves the provider signed the record. It does not prove collateral exists, Lightning settled, or that no hidden conflicting branch exists.

### A4. Exposure entry must match its reservation

`ABSL-EXPOSURE/1` binds a reserve/release/restore action to the original signed reservation, order, Terms digest, amount, provider, chain, and collateral set. Wallet code can check the provider signature, arithmetic, and predecessor link. Checkpoints are provider-signed snapshots, optional and nonblocking; they do not prove there is no hidden branch.

### A5. The fiat promise is a signed, payer-accepted record — enforced in the library flow

`ABSL-OFFER/1` is a fixed 345-byte record. The provider signs the exact local amount in minor units, a three-letter currency code, a rail identifier, the delivery kind (money or service), the delivery class and window, and a salted commitment to the recipient. The payer countersigns; the payer's signature covers the provider's signature, so the provider cannot re-sign different terms and reuse the acceptance.

The code rejects a window above the class limit (900 seconds fast, 2,700 seconds standard), an offer whose provider and payer keys are equal, and an offer that lapsed before acceptance. `verify_for_order` requires the offer to match the signed intent, the Terms digest and window, and the provider's invoice binding. The wallet SDK exposes the pre-acceptance check and a full package check that includes the accepted offer. The provider-side flow refuses to sign a `FIAT_PAID` action without an accepted offer for that exact order. The dispute engine can compute the exact-sats award and the delivery deadline from the signed offer.

**Not enforced:** the sequencer does not see the offer, and the HTTP order package does not carry it. The start of the delivery window, the rail registry, and service-delivery evidence are unadopted rules. The offer proves a promise and its acceptance, not payment or delivery.

### A6. One payer role, registered before any order — enforced by the sequencer store

`ABSL-PAYER/1` is a fixed 192-byte record signed by the payer and by a registrar. It carries no "kind" field: a wallet, an NGO, a betting company and a provider acting as a buyer are all the same role on the same path. `affiliated_provider_key` names the provider a payer belongs to, for later conflict exclusion.

The sequencer store admits a registration only when the registrar is its own key and the record is valid at receipt. `submit_intent` refuses any intent whose signing key has no current registration for that chain (`PayerNotRegistered`) or is suspended (`PayerSuspended`). A renewal must extend validity and does not lift a suspension. Suspension blocks new orders only; existing orders and appeals are untouched.

**Not enforced:** admission criteria and identity checks happen outside the code. The registrar is the sequencer key, which adds to the trust placed in the sequencer. Panel exclusion based on affiliation is Block 6 work. No bond, fee, or per-payer capacity limit exists.

## B. Capacity rules — enforced by the pure engine

### B1. Missing or unverified capacity inputs fail closed

Capacity requires collateral amount `C`, fee reserve `F_res`, provider aggregate cap, and positive verification flags for collateral, ledger, and fork resolution. A missing value or false flag rejects the calculation.

**Important:** the booleans are supplied by the caller. The present code does not itself query Bitcoin or a committee to establish collateral truth.

### B2. Net base and per-order ceiling

The implementation uses:

```text
NetBase = max(C - F_res, 0)
S_order_max = floor(NetBase / 4)   # 25% of NetBase
```

Integer division floors to whole sats. An order must be positive and cannot exceed this per-order ceiling.

### B3. Aggregate ceiling

The protocol ceiling in code is:

```text
S_aggregate_protocol_max = floor(NetBase / 2)   # 50% of NetBase
```

The provider supplies an aggregate cap at or below this ceiling. The provider may choose a lower cap; a higher cap is rejected.

### B4. All live exposure shares one aggregate limit

The pure engine adds the disjoint `pending`, `open`, and `disputed` exposure buckets. Available capacity is:

```text
UnencumberedCollateral = max(NetBase - active_exposure, 0)
Available = max(provider_aggregate_cap - active_exposure, 0)
```

Every pending, open, or disputed order consumes its exact full principal from `active_exposure`; the engine never reserves only half of an order. An order is accepted only when its full principal fits within the unencumbered collateral, the per-order ceiling, and current aggregate `Available` capacity. When `Available` reaches zero, all new orders are rejected, even if collateral remains unused as the protocol safety buffer. Checked addition rejects exposure overflow. The claims allocator's partial payouts apply only to a later exceptional shortfall round where eligible claims exceed available recovery funds; they do not change the full-principal reservation rule.

This works against the ledger snapshot passed to the engine. The connected order API still uses a provider-local ledger, so it cannot enforce the target shared pool history. The sequencer-signed pool-block type is not connected to this API and does not stop the sequencer from equivocating.

### B4a. Per-payer limit, provider block and pool status — implemented 2026-12-14

At intent admission the reference sequencer refuses a new intent when the payer's queued plus open orders in that pool, plus the new amount, would exceed:

```text
payer limit = floor(NetBase / 4)   # 25% of NetBase, per payer, per pool
```

An order stops counting when a block rejects it or when it is released after the appeal window. An appealed order keeps counting. The sequencer also refuses a new intent from a payer the pool's provider has blocked with a signed `ABSL-PBLOCK/1` record; the block covers that pool only and never touches queued or open orders. `GET /v1/pools/{pool_id}/status` publishes whether the pool is covered and its no-appeal rate. See `spec/schemas/payer-block-v1.md`.

The same admission step runs the fee gauge: once the collateral monitor has stored a feerate reading, a new intent is refused if `F_res` could not refund every queued and open order plus the new one at that feerate, or if the reading is more than an hour old. See `spec/schemas/fee-gauge-v1.md`.

**Not enforced:** the limit is per payer key, so one business with several registered keys is limited only by registration. The limit is checked at admission and is not visible in pool blocks, so an outside verifier cannot confirm the sequencer applied it. There is no appeal bond by design.

### B4b. Committee stages — partial, 2026-12-15

A pool's committee is 3, 5 or 9 outside key holders with 2, 4 or 6 signatures needed. An active pool must hold exactly 1,000,000 sats at 3 key holders, exactly 2,000,000 at 5, and at least 2,000,000 at 9; the two-node collateral verifier refuses anything else. Before such a pool is registered the sequencer checks signed seat records: the pool's provider is admitted, the network has at least 4, 6 or 10 admitted providers, every committee key has one seat signed by its holder, no operator holds two, the pool's provider holds none, and wallet seats are within the limit. For an appealed order the sequencer draws outside judges from registered payers using the first block after it saw the appeal: three at stage 2, five at stage 3 (stage 1: the key holders judge). Each round has 12 hours. Judges cast signed votes; when a majority of a round agrees (2 of 3, 3 of 5, and for key holders 2 of 3, 3 of 5, 5 of 9) the sequencer signs a decision and publishes it with the votes. Without a majority the case is redrawn once, then goes to the key holders. A payer that misses 3 draws has new intents refused until it votes once. A key holder that has not voted when its 12 hours pass has its own pools closed to new orders until it votes or the case is decided. A vote is refund or no refund, and a refund is always the full sats principal; there is no partial refund. When key holders judge, a refund needs as many supporters as must sign it (2, 4 or 6); with only a majority they vote a second time with the first vote open, and if still short the ruling binds all of them to sign. A no-refund decision closes the order with a signed release. A refund decision produces one transaction from the active collateral that pays the payer's committed refund script in full, fee taken from the collateral; committee keys sign it, the sequencer verifies each signature and assembles the witness, and a key holder that has not signed after 12 hours is held. The daemon hands the finished transaction to both nodes once, and when both show it six blocks deep the order is closed as refunded with a signed release and its capacity is freed. Collateral that moves gets a new pool: the leftover output is registered as a successor with the same provider, committee and seats, linked to its predecessor's registration, and the predecessor is retired. Orders already open stay in their pool and are refunded from the collateral's current output; the successor's order limit is reduced by their sats. A successor below a stage-1 or stage-2 fixed size takes no new orders until a top-up transaction restores it. Refunds that become ready within 144 blocks of the first are paid by one transaction of up to 500 refunds, which is also the quiet period before a payout; only one refund transaction is out per collateral output, and later refunds wait for the successor. The top-up's signatures are collected by hand, and the order limit does not grow back as inherited orders close. Mock nodes only. See `spec/schemas/pool-succession-v1.md`. A stage-up transaction can be built and checked but not signed or broadcast. Working numbers, mock nodes only. See `spec/schemas/committee-stages-v1.md`, `spec/schemas/committee-seat-v1.md`, `spec/schemas/judge-vote-v1.md` and `spec/schemas/refund-payout-v1.md`.

### B5. Per-pool batch admission calculator and reference sequencer — partial

`batch.rs` accepts a queue of order requests for one pool and processes them by unique, ascending ledger-assigned queue sequence. It adds the full amount of each accepted order before evaluating the next request. A request for a different pool is rejected; an order that does not fit is rejected in full, while a later smaller request may still fit. Duplicate or zero queue positions and stale pool revisions fail the batch operation.

The reference sequencer assigns per-pool queue positions in a durable SQLite transaction, runs batches at UTC minute boundaries, signs the resulting `ABSL-POOLBLOCK/1`, and commits the block, head, and queue status atomically. It replays prior signed blocks and checks block ancestry and the stored head before committing. A request is only marked insured by the API after a signed block contains an accepted decision. The existing provider order HTTP flow is not connected to this service. It is a single-host trusted service, not replicated consensus; the currently implemented claims allocator is separate contingency logic and is not part of normal admission.

The protocol crate also contains prototype `ABSL-POOLREG/1`, `ABSL-INTENT/1`, `ABSL-POOLBLOCK/1`, and `ABSL-INVOICE/1` records. The wallet SDK can verify the combined registration/block/intent/Terms/binding package, and `open_ledger.rs` defines an ABSL-side invoice validation gate. The sequencer persists/imports pool registration but trusts its signed verifier reference; real collateral verification, partial outpoint-overlap detection, BOLT11 parsing, private invoice delivery, and wallet/provider HTTP integration remain open. Schemas are in `spec/schemas/`.

### B6. Pool identity and exclusive collateral registration — partial

The proposed pool ID commits to chain, provider key, collateral policy, and a canonical commitment to sorted unique Bitcoin outpoints. A pool registration includes collateral amount, fee reserve, cap, and a verifier-report reference. The sequencer persists signed registrations and rejects the same pool ID or identical outpoint-set commitment twice. A new SQLite outpoint registry can atomically prevent partial overlap by assigning individual outpoints to one pool per chain. This is only an exclusivity database: no code yet queries Bitcoin, proves script control, or checks confirmations/unspent status, and the registry is not connected to the sequencer's registration admission path.

## C. Reservation and order accounting rules — enforced locally / partial end-to-end

### C1. Reservation before invoice delivery

**Target rule:** the wallet submits an invoice-independent intent to ABSL. The shared ledger commits a full-sats reservation in the pool block; only then may the provider create an invoice and send it to ABSL. ABSL independently decodes and checks the invoice, stores the private package, and delivers it to the wallet. The payment timer (up to 10 minutes, set in the Terms) starts when the wallet receives that package.

**Current code:** `/v1/orders` still creates an invoice before attempting the provider-local reservation. It returns the invoice only after the local reservation commits and attempts best-effort cancellation on failure. Thus the existing route follows reserve-before-disclosure, but it does not implement the target reserve-before-invoice or invoice-through-ABSL flow. Since 2026-12-14 this route is refused unless the operator enables it, and the sequencer's relay routes carry the target order: the invoice is created and delivered only after a signed block accepted the intent.

### C2. One order ID cannot be reserved twice

The engine rejects a zero ID and duplicate ID. The durable store enforces a unique order ID. Reservations require the caller's expected ledger revision to equal the current revision; two local writers cannot both successfully append to that same revision.

### C3. Order principal moves between one of four exposure outcomes

Each order's amount remains constant while its state maps to one accounting bucket:

- Pending: reserved, invoice issued, payment pending/unknown, or cancellation requested.
- Open: paid, fiat pending/paid, or claim-window state.
- Disputed: disputed or resolved pending terminal payout/refund closure.
- Released: confirmed unpaid expiry or closed.

The engine allows only the transitions declared in `order.rs`. It expects the calling service to verify evidence, elapsed time, and external facts before applying events.

### C4. Durable local append is atomic

The insured reservation operation uses one SQLite transaction to update the reservation, event log, revision, signed receipt, and signed exposure entry. A failed database write rolls back the set. Release and late-payment restore also append signed exposure entries in the same transaction as the state event. An exposure-changing event for a signed order cannot use the unsigned storage method. The database checks snapshot/history consistency on reload and fails closed for corrupt or halted state.

Reload verifies signed exposure signatures, links, reservation references, active-order set, and aggregate total against SQLite state. This is local database consistency, not a globally shared or fork-proof ledger.

### C5. Claims shortfall calculation is deterministic, but adjudication is separate

The pure engine implements the two-pass allocation formula in `claims.rs`. Pass one counts allowed claim principal and unresolved claim principal in the denominator, pays only decided allowed claims their floor-pro-rata share, and holds the remainder needed for unresolved claims. After all claims are decided, pass two calculates final pro-rata targets with largest-remainder rounding; equal remainders are resolved by ascending claim ID. It rejects duplicate/zero IDs, zero principals, changed snapshots, and a second pass while any claim remains pending.

This code does not decide whether a claim is valid, establish the claims-round cutoff or snapshot, receive a committee decision, or spend Bitcoin. Those parts remain outside the implementation.

## D. Rules not implemented as protection today

These are not currently safe to assume, even if they appear in proposal documents or module names:

1. **Real Lightning settlement:** a status-query interface and HTTP path exist, and the path requires the provider backend to report the exact invoice hash and amount as settled before moving an order to `Paid`. No real LND/BTCPay connector is wired in. This provider backend report is not independent public proof; a payer preimage does not change that trust boundary.
2. **Collateral proof and pool registry:** the Bitcoin adapter includes a Bitcoin Core two-node verifier and a SQLite registry that atomically prevents individual outpoints from being assigned to different pools on the same chain. It rebuilds the expected descriptor and checks Signet/genesis/tip, exact script, unspent status, value and minimum confirmations, then atomically stores the verified outpoint set and report after both nodes agree. The sequencer must use the same database file and requires matching evidence at registration, intent admission, and block commit; a persisted collateral halt blocks new and queued orders. This is tested with mocked nodes only and has not been exercised against live Signet nodes. A running reorg/mempool monitor is still absent, so the record is the last checked state rather than a continuous guarantee.
3. **Independent ledger witnesses:** none are required or connected. Optional provider-signed checkpoints are nonblocking and are not independent evidence.
4. **Conflicting-branch handling:** provider-signed fork evidence and deterministic obligation-union records exist as protocol formats, but the HTTP endpoint does not detect cross-database forks or automatically stop receipts. Hidden branches remain possible.
5. **Refund, claim adjudication, penalty, exit, and collateral payout:** the pure claims allocator exists. A prototype F1 transaction builder/checker enforces version 2, one input, the 288-block relative sequence, exact claimant principal outputs ordered by order ID, a successor output last, and fee subtraction from that successor only. It accepts a caller-supplied output floor and source value; it does not verify the prevout on-chain, validate a final Block 6 Decision Record, select fees, authorize signatures, or broadcast. Other path templates, signing and confirmation remain unimplemented.
6. **Appeal and case deadlines beyond the sequencer:** the sequencer enforces the 30-minute appeal window and the silent-provider appeal path, but nothing checks real payment or delivery evidence, and no service runs the 14-day case timetable.
7. **Nostr discovery/status:** not part of the current provider endpoint or Rust integration.
8. **Open-ledger order flow:** a single-host shared-sequencer prototype durably queues intents, commits/retrieves signed pool blocks, and since 2026-12-14 relays the private order package between provider and payer and refuses `FIAT_PAID` without a payer-accepted fiat offer (`spec/schemas/relay-access-v1.md`). The provider service does not drive these routes itself yet. The legacy `/v1/orders` route remains invoice-before-local-reservation and is disabled by default. An independent BOLT11 decoder at the relay, live verifier-backed collateral admission, and production authentication are missing.
9. **Independent interoperability:** no second implementation has validated Terms/2, pool registration, intent, pool-block, or invoice-binding bytes.

## E. Example of the capacity math

Suppose `C = 100,000 sats`, `F_res = 5,000 sats`, and provider cap is `47,500 sats`:

```text
NetBase = 100,000 - 5,000 = 95,000 sats
Per-order maximum = floor(95,000 / 4) = 23,750 sats
Protocol aggregate maximum = floor(95,000 / 2) = 47,500 sats
```

An admitted 20,000-sat order consumes 20,000 sats of exposure, not 10,000. Once active exposure reaches the provider's 47,500-sat cap, another order is rejected. The remaining 47,500 sats of NetBase is the safety buffer under the adopted 50% cap.

If active exposure is `20,000 sats`, current available capacity is `27,500 sats`. A new `23,750-sat` order passes both code checks; a `24,000-sat` order fails the per-order ceiling. A further order that exceeds the remaining aggregate availability is rejected even if it is individually small enough.

## Source modules

| Rule area | Code |
|---|---|
| Canonical Terms | `crates/absl-protocol/src/terms.rs` |
| Signed reservations and exposure entries | `crates/absl-protocol/src/reservation_record.rs`, `crates/absl-protocol/src/exposure.rs` |
| Capacity arithmetic | `crates/absl-engine/src/capacity.rs` |
| Order states and transitions | `crates/absl-engine/src/order.rs` |
| Reservation book | `crates/absl-engine/src/reservation.rs` |
| Claims-round allocation | `crates/absl-engine/src/claims.rs` |
| Durable local ledger | `crates/absl-adapters/src/storage.rs` |
| Shared sequencer queue and block commits | `crates/absl-adapters/src/sequencer.rs`, `apps/absl-sequencerd/src/main.rs` |
| Provider admission and HTTP flow | `apps/absl-providerd/src/order_service.rs`, `apps/absl-providerd/src/http_api.rs` |
| ABSL invoice package gate | `apps/absl-providerd/src/open_ledger.rs` |
| Block 7 Script and Signet profile | `crates/absl-adapters/src/bitcoin_script.rs` |
| Block 7 C/E/F descriptors | `crates/absl-adapters/src/bitcoin_descriptor.rs` |
| Block 7 outpoint exclusivity registry | `crates/absl-adapters/src/bitcoin.rs` |
| Block 7 Bitcoin Core verifier | `crates/absl-adapters/src/bitcoin_core.rs` |
| Block 7 F1 payout structure | `crates/absl-adapters/src/bitcoin_tx.rs` |
| Wallet verification | `clients/absl-wallet-sdk/src/lib.rs` |
