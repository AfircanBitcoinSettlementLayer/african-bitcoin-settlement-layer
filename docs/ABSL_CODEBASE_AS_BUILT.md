# ABSL Codebase: What Exists Today

**Document type:** implementation guide  
**Code snapshot:** ABSL Rust workspace v0.1  
**Status:** working prototype; not audited and not ready for real funds

## Purpose

This guide describes what is actually present in this repository. It is not a promise that every planned ABSL feature is already implemented. The matching modules and tests are the source for the implementation status; proposals and design ideas are not code merely because they appear in a document.

## What has been built

### 1. Shared protocol formats

`crates/absl-protocol/` contains draft canonical wire formats and cryptographic helpers:

- **ABSL-TERMS/2**: a fixed-width 337-byte order-terms record. It carries the chain identifier, order ID, Lightning payment hash and amount, invoice times, on-chain refund commitment, collateral and policy identifiers, provider-key epoch, provider log key, Lightning payee node key, and parameter-set hash. Integers are big-endian. Validation checks lengths, nonzero identifiers, key encodings, and a maximum 10-minute invoice lifetime. A domain-separated SHA-256 digest binds a reservation to these exact terms.
- **ABSL-RESERVE/1**: a provider-signed statement reserving an order amount. It includes chain, provider key, order ID, Terms digest, amount, sequence, and previous-record hash. Schnorr signatures use a domain-separated digest. A wallet can verify the selected provider's signature and that a record links to the previous sequence.
- **ABSL-EXPOSURE/1, CHECKPOINT/1, FORK-EVIDENCE/1, FORK-RESOLVE/1**: provider-only exposure entries, optional nonblocking checkpoints, proof that two conflicting signed successors exist, and a deterministic obligation-union summary. The SQLite storage layer atomically appends reserve/release/restore exposure entries and the HTTP order response returns the admission entry and preceding head. Checkpoint publication remains optional and is not connected.
- **ABSL-PAYMENT/1**: payer-signed report that the wallet claims it paid an invoice. It is attribution evidence, not independent Lightning settlement proof.
- **Refund commitment v2**: domain-separated SHA-256 commitment to an on-chain script and secret salt.
- **Open-ledger draft records**: `ABSL-POOLREG/1` commits one provider, policy, and exclusive outpoint set to a pool ID; `ABSL-INTENT/1` is wrapped in `ABSL-SINTENT/1`, a short-lived BIP340 wallet authorization with nonce replay checks at sequencer admission; `ABSL-INVOICE/1` binds private Terms to an accepted signed pool-block entry; `ABSL-OACTION/1` carries a provider-signed `FIAT_PAID` report or payer-signed appeal; `ABSL-OEVENT/1` records a sequencer-signed, hash-linked lifecycle event. The wallet SDK has a bundle verifier for the accepted-order package. Signatures do not provide HTTP transport authentication or Sybil resistance.
- **Block 5 dispute policy and ballots**: `ABSL-DVCMT/1` and `ABSL-DVRVL/1` are BIP340-signed vote commit/reveal records, with `DEFAULT`, `DISMISS`, `CURE`, and `FRIVOLOUS` outcomes. The engine checks signatures, matching commitments, panel context, duplicate voters, and recomputes seat-derived wallet shares plus square-root provider collateral weights with a 20% whole-panel ownership-group cap. It now validates the six-confirmation draw anchor, deterministically selects a panel from a supplied eligible-candidate snapshot, commits the frozen roster, and calculates default concurrence, dissent appeal, and missing-wallet fallback. Draft vectors cover ballot bytes and panel selection. They are not independently cross-implemented, the roster is not authenticated by a service, and no Block 5 result authorizes a Bitcoin spend.

The reservation parser now requires sequence 1 to have an all-zero parent hash
and every later sequence to have a nonzero parent hash. The complete history
still has to be checked to prove a later record extends the correct predecessor.
A deterministic, test-key first-record vector and its generator are under
`spec/vectors/reservation-v1/` and `crates/absl-protocol/examples/`.

These are implemented proposal formats, not yet ratified interoperable standards. Terms/2 is still a draft: its provider-key epoch and parameter-set hash field meanings supersede the earlier unratified committee/board fields, while the parameter registry encoding remains to be specified. There is one in-repository encoder and test vectors; independent implementations have not yet confirmed byte-for-byte compatibility.

### 2. Deterministic capacity and order engine

`crates/absl-engine/` is protocol logic without HTTP, SQLite, or Lightning dependencies. It calculates available exposure using integer satoshis, tracks each live order in one accounting bucket, and reserves the exact full principal of every admitted order. Admission fails if the per-order cap, aggregate available cap, or unencumbered collateral cannot cover that full amount; when aggregate availability reaches zero, new orders are rejected. Its per-pool batch calculator processes ledger-sequenced requests one at a time. `crates/absl-adapters/src/sequencer.rs` persists queued intents and atomically commits signed batch blocks. `apps/absl-sequencerd/` provides the HTTP ingress/read service and 60-second batch worker. This is a single-host reference implementation, not replicated consensus. The engine also rejects stale revisions, applies only declared state transitions, and retains a deterministic two-pass pro-rata allocator as a contingency for an exceptional claims shortfall. That allocator does not decide claim validity, freeze a round snapshot, or authorize Bitcoin transactions.

### 3. Durable local reservation store

`crates/absl-adapters/src/storage.rs` persists orders, event rows, revisions, and signed reservation records in SQLite. The signed admission path commits the order reservation, event, revision, and provider receipt in one transaction. `BEGIN IMMEDIATE`, a revision check, and SQLite locking prevent two local connections from both appending against the same current revision. Recovery checks the snapshot against the event history and halts on corruption or unresolved local fork state.

This gives one database a consistent append history. It does not stop the provider from operating a second database and signing a conflicting history.

The separate `SqliteSequencerStore` persists pool registrations, queue positions, signed blocks, and pool heads. It assigns queue positions and commits each block under immediate SQLite transactions. Before the next commit it replays and verifies block signatures, identity, ancestry, exposure totals, and stored head. This makes one sequencer database durable and internally checked; it does not replicate the ledger or prevent a sequencer operator from creating another history elsewhere.

### 4. Provider admission service and HTTP library

`apps/absl-providerd/` has an admission service plus an Axum router. `POST /v1/orders`:

1. validates order ID, amount, and refund commitment;
2. asks an injected Lightning backend for an invoice that lasts at most 10 minutes;
3. builds and validates Terms/2 from backend-reported invoice metadata;
4. checks current capacity and signs/persists the reservation atomically;
5. returns the invoice, Terms, and signed reservation only after commit.

If admission fails, the API attempts invoice cancellation and does not disclose the invoice. Cancellation is best-effort; the invoice should still expire after its short lifetime if cancellation fails.

`POST /v1/orders/{order_id}/payment-status` accepts the canonical Terms bytes and checks them against the provider-signed reservation before asking the injected Lightning backend about the matching payment hash. A matching settled status and amount advances the ledger to `Paid`; `Pending` and `Unknown` do not change order state or release capacity. This endpoint reports the provider's configured node view, not independent public proof. There is also `/healthz`. The router is a library component. The `absl-providerd` executable does not yet load configuration, instantiate a Lightning connector, or start the server.

`open_ledger.rs` adds the future ABSL invoice-delivery gate: it requires an independent BOLT11 decoder, checks decoded invoice claims against Terms, verifies the accepted pool block and signed invoice binding, and then builds the private wallet package. It is not itself an HTTP route. Since 2026-12-14 the sequencer store and daemon hold the private relay (`deliver_order_package`, `accept_order_offer`, `relayed_order`): they store and relay the invoice package and fiat offer and gate `FIAT_PAID` on the payer's acceptance, without decoding the invoice. `POST /v1/orders` is refused unless `enable_legacy_local_orders` is set.

### 5. Wallet verification library

`clients/absl-wallet-sdk/` can verify the provider identity, reservation signature, Terms digest, and the next linked reservation record. It also has a verifier for the proposed registration + accepted pool block + intent + Terms + invoice-binding package. This checks signatures and cross-record consistency, but it does not query Bitcoin or independently verify the sequencer's collateral report. This is a library, not a finished wallet UI.

### 6. Test coverage present in the repository

The Rust tests cover Terms encoding and validation, reservation signatures and chain links, sequencer-signed pool-block encoding/link validation, capacity arithmetic, pool-batch ordering and admission, legal order transitions, two-pass claims allocation and deterministic rounding, stale revisions, SQLite persistence and rollback, concurrent local appends, signed receipt atomicity, and wallet verification. Block 5 tests cover signed ballot commit/reveal binding, tamper/length rejection, exact-sats claim arithmetic, seat-derived provider/wallet weights and ownership-group caps, wallet concurrence, dissent appeal, no-wallet fallback, final dismissal, and default-payout exposure retention through confirmation. Block 1 conformance coverage includes refund commitments, payer receipts, exposure/checkpoint/fork records, pool blocks, reservation records, and Terms.

## What is not built yet

- A real LND, Core Lightning, BTCPay Server, or other Lightning backend; the interface exists, but invoice decoding and payment-settlement querying are not connected to a real node.
- Provider daemon startup/configuration, secure key custody, authentication, production TLS, operational rate limits, and deployment hardening.
- Live Signet validation of the configured sequencer monitor, independent second-implementation review, remaining C-to-E/E-to-F transaction templates, Block 6 final-decision verification for payouts, transaction signing, fee estimation, payout/refund broadcasting, and confirmation/reorg monitoring. Block 7 now connects the mock-tested two-node Bitcoin Core verifier and atomic SQLite outpoint/verification/halt registry to sequencer admission and block commits. The running sequencer monitor has not yet been exercised against live Signet nodes.
- Independent verification behind pool registration, detection of partial overlap between different committed outpoint sets, secure registration signing, replicated sequencer consensus, and public block replication.
- Block 4 is implemented within its defined boundary: provider-signed `FIAT_PAID`, payer-signed appeal, sequencer-signed 30-minute no-appeal release, durable event-chain storage, and replay before capacity admission. A timely appeal is handed to disputed exposure and remains encumbered. Block 5's reusable policy engine includes filing deadlines, exact-sats award arithmetic, deterministic panel selection and roster commitments, seat-derived weights, signed commit/reveal ballots, the working 70%-of-seats quorum, dual default thresholds, wallet concurrence/dissent review, provider-only review metadata, appeal checks, and `CANNOT_PROCEED` exposure retention. Block 6 now has a private SQLite append journal with signed replay validation, but it does not authenticate roles/orders, validate evidence, schedule panels/arbitrators, or produce final Decision Records. The working case-routing and arbitration policy is in Rulebook §9.6 but is not yet ratified or enforced by a full service. Block 7 owns Bitcoin payout execution. Block 2 still owns unpaid-invoice expiry and its 14-day correction/24-hour top-up-or-suspend remedy.
- Block 7 has a tested Script/descriptor/transaction/collateral-verification slice. (Update, 20 December 2026: the E and F states, their leaves and the F1 payout were removed; the pool descriptor is C only, with the provider-plus-threshold leaves and the six-month door. The description below is the earlier record.) `bitcoin_script.rs` compiles the 6-of-9 committee and provider + committee leaves, F1 (288-block CSV), E3/E4 (5,184/5,040-block provider CSV), and F4/F5 (26,064/25,920-block provider CSV). `bitcoin_descriptor.rs` emits deterministic C/E/F Signet descriptors and spend data. `bitcoin_tx.rs` constructs/checks F1 exact-principal payouts, order-sorted with successor last and fees deducted from successor collateral. `SqliteOutpointRegistry` atomically prevents cross-pool outpoint reuse and persists verifier results/halts. `bitcoin_core.rs` queries two configured Bitcoin Core nodes, checks Signet/genesis/stable tip, exact script/value/unspentness and six confirmations, rebuilds the descriptor from the committed policy, and reserves only after agreement. The sequencer reads the shared database and requires a matching verifier record for registration, new intent admission, pool scheduling, and block commit; persisted halts stop new and queued orders. Its focused tests use mock nodes; the sequencer now runs startup checks and periodic revalidation, but neither has been exercised against live Signet nodes. Node-operator independence remains a deployment responsibility. Remaining gaps: other spend-path builders, verified final-decision gate, PSBT signer, broadcaster, transaction confirmation/reorg monitor, independent second implementation, and independent review. C-to-E still cannot force E as an output; signer output review remains a trust control.
- Wiring of the sequencer and invoice-binding records into provider HTTP and wallet applications, including private invoice package storage/delivery and independent BOLT11 parsing.
- Sequencer HTTP authentication and TLS. The daemon defaults to loopback; its optional remote-bind switch is not an access-control mechanism.
- Board service behavior: board validator/quorum modules and the board daemon are legacy scaffolds only; they are not used by the current provider-local route or the selected single-sequencer target.
- Fiat delivery, payer confirmation, dispute/refund/timeout lifecycle endpoints and automated transition evidence; cross-database equivocation prevention; public checkpoint publication; Nostr discovery/relay integration; or a receipt gossip network. Provider-signed fork evidence can prove equivocation only after conflicting records surface; it cannot prove log completeness.
- End-to-end claims rounds: the pure allocator exists, but claim filing, round cutoff/snapshot, juror economics, collateral payout, provider exit, and dispute service integration are not wired up. See [ABSL_BLOCK5_DISPUTE_ENGINE.md](ABSL_BLOCK5_DISPUTE_ENGINE.md) for the current Block 5 boundary.
- Production payer-preimage verification. Payment status is queried from the provider backend; a payer receipt or matching preimage is not treated as independent settlement proof. The `FIAT_PAID` lifecycle report itself remains provider testimony, not proof of fiat delivery.

## How to read the project docs

- [ABSL_IMPLEMENTED_RULEBOOK.md](../spec/ABSL_IMPLEMENTED_RULEBOOK.md) says which rules this code enforces and which remain design-only.
- [ABSL_CURRENT_ARCHITECTURE.md](ABSL_CURRENT_ARCHITECTURE.md) explains component boundaries and the current order flow.
- [ABSL_SEQUENCER_REFERENCE.md](ABSL_SEQUENCER_REFERENCE.md) documents the shared sequencer prototype and its local HTTP interface.
- `README.md` is the short project status; `STRUCTURE.md` maps ownership by directory.

Do not describe the current prototype as trustless, audited, production-ready, or sufficient to secure mainnet funds.
