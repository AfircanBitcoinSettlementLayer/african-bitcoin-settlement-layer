# ABSL Current Architecture and Design

**Target architecture:** public per-pool reservation ledger with one shared sequencer for the first prototype; Nostr discovery remains outside the settlement core.  
**Implementation state:** early prototype. The current provider-local flow and the intended ABSL-mediated flow are described separately below.

## 1. Design goals reflected in the code

1. Put byte encodings, cryptographic verification, and protocol validation in one shared protocol crate.
2. Keep capacity arithmetic and order transitions deterministic and independent of network/database code.
3. Put SQLite, Lightning, Bitcoin, and HTTP at adapter/service boundaries.
4. Commit full-sats capacity before the provider creates an invoice.
5. Route the provider's invoice through ABSL; validate its binding before private delivery to the wallet.
6. Keep optional discovery (including a future Nostr adapter) separate from the settlement rules.

## 2. Current implemented component map (legacy order path)

```mermaid
flowchart LR
    W[Customer wallet]
    API[Provider HTTP API\nAxum router]
    LN[Lightning invoice backend\ninjected interface]
    SVC[Provider order service]
    ENG[Capacity + order engine]
    DB[(SQLite reservation ledger)]
    PROTO[Protocol formats\nTerms/2 + Reserve/1]
    SDK[Wallet verification SDK]
    DISC[Future discovery adapter\nNostr optional]
    BTC[Future Bitcoin adapter\nUTXO, Script, fees, payouts]
    CP[Optional provider-signed checkpoint]

    W -->|POST /v1/orders| API
    API -->|create invoice, keep private| LN
    API --> SVC
    SVC --> ENG
    SVC -->|atomic signed reserve| DB
    SVC --> PROTO
    API -->|invoice + Terms + signed receipt + exposure entry, after commit| W
    W --> SDK
    PROTO --> SDK
    DISC -. provider listing/status later .-> W
    BTC -. collateral proof and spending later .-> SVC
    CP -. nonblocking log snapshot .-> W
```

Dashed connections are planned, not currently active in the codebase. Nostr is not in the current payment path.

## 3. Open-ledger flow (Rust integration-tested; public HTTP relay still unwired)

```mermaid
sequenceDiagram
    participant W as Wallet
    participant A as ABSL invoice gateway
    participant L as Shared pool ledger/sequencer
    participant P as Provider node
    participant N as Provider Lightning node
    participant F as Provider fiat-payment process

    W->>L: Submit wallet-signed pool-scoped order intent
    L->>L: Queue then check pool collateral, active exposure, caps
    L-->>W: Signed pool block accepts or rejects whole order
    P->>N: After acceptance, create fresh invoice (at most 10 minutes)
    N-->>P: BOLT11 and invoice metadata
    P->>A: Send invoice + private Terms + signed binding
    A->>A: Decode invoice and check against accepted intent
    A-->>W: Privately deliver validated invoice package
    W->>N: Pay Lightning invoice
    N-->>P: Settlement status
    P->>P: Check exact payment hash and sats with its Lightning backend
    P->>F: Deliver fiat after confirmed Lightning settlement
    P->>L: Submit provider-signed FIAT_PAID action after fiat delivery
    L->>L: Append time-stamped event; start 30-minute appeal window
    alt payer appeals in time
        W->>L: Submit payer-signed appeal
        L->>L: Append appeal; keep capacity encumbered for dispute resolution
    else no appeal by deadline
        L->>L: Append terminal release; capacity becomes available
    end
```

Block 4 owns the paid-order lifecycle after `FIAT_PAID`: a sequencer-anchored 30-minute appeal window, automatic capacity release after the window if no appeal was recorded, and a fail-closed handoff when a payer appeals. An appealed order remains fully encumbered; Block 4 never releases it on a timer. Block 5's reusable policy engine now covers claim deadlines, exact-sats awards, deterministic panel selection and frozen-roster commitments, separate dispute-jury weights, signed commit/reveal tallying, a working 70%-of-seats quorum, dual default thresholds, wallet concurrence/dissent review, provider-only 24-hour review metadata, appeals, `CANNOT_PROCEED`, and guarded case transitions. The proposed route tree and independent-arbitrator fallback are in Rulebook §9.6; the service scheduler and policy ratification remain unfinished. Draft vectors cover signed ballot encoding and panel selection. Block 6 must provide persistent authoritative cases and enforce finality; Block 5 itself does not authorize a Bitcoin spend. Block 2 owns invoice delivery, the payment window (up to 10 minutes, set in the Terms), and unpaid-invoice expiry/correction. The provider-side Rust flow helper composes accepted-block validation, invoice decoding, backend settlement lookup, and creation of the provider-signed `FIAT_PAID` action. The public/private HTTP invoice relay and real Lightning/fiat connectors are still not wired. The Lightning check is an observation from the provider's own backend, not an independently verifiable settlement certificate; the fiat step remains provider testimony.

The public pool ledger records pool registration, block ancestry, order ID, sats amount, request commitment, decision, and capacity totals. It does not publish BOLT11, payment hash, refund script/salt, payer identity, or fiat evidence. The invoice package is private between provider, ABSL gateway, and requesting wallet. Dispute evidence is available only to the involved parties and authorized committee reviewers for that case. The one shared sequencer is trusted to serialize the first prototype; its signature does not prevent censorship or equivocation.

## 4. Current order-creation flow (legacy provider-local route)

1. **Wallet asks for an order.** It sends order ID, sats amount, and an on-chain refund commitment to `POST /v1/orders`.
2. **Provider creates an invoice privately.** The injected Lightning backend returns BOLT11 plus parsed metadata: payment hash, amount, timestamps, and payee node key. The HTTP layer requires the amount to match and invoice lifetime to be at most 10 minutes.
3. **Provider creates exact Terms.** Terms bind the invoice and order to chain, refund commitment, collateral-set/policy IDs, provider-key epoch, provider log key, and parameter-set hash.
4. **Provider checks and reserves capacity.** Current SQLite revision is read; then the service verifies terms and chain, checks the provider key, calculates capacity, and signs a reservation record and exposure entry with sequence and previous-entry hash.
5. **One transaction commits.** Reservation row, event, revision, signed receipt, and exposure entry are stored atomically. SQLite's writer transaction makes the revision compare-and-append safe for local processes sharing that database.
6. **Only after commit does the API respond.** The wallet receives the BOLT11 invoice, canonical Terms bytes, signed reservation bytes, and signed exposure entry (plus the previous exposure head when one exists). It can verify provider identity, terms binding, exposure arithmetic, and the linked head before paying.
7. **If admission fails,** the endpoint attempts to cancel the private invoice and returns a sanitized error without exposing the invoice. If cancellation is unavailable, the backend-created invoice should expire; cancellation is not guaranteed by the current interface.

`POST /v1/orders/{order_id}/payment-status` accepts the canonical Terms bytes from the order response, verifies they match the provider-signed reservation, and asks the injected Lightning backend for that invoice's status. `Pending` and `Unknown` do not mutate the ledger or free capacity. A matching backend `Settled` result advances the order to `Paid`; the amount and payment hash must match Terms. This is an operational provider-node report, not independently verifiable public proof. The adapter currently has no real connector, and fiat delivery, payer-confirmation, dispute, refund, and timeout/cancellation routes are not wired. The storage layer can append signed release/restore exposure records when called with verified events and the provider key.

## 5. Crate and application responsibilities

| Component | Responsibility today | Current boundary/limitation |
|---|---|---|
| `absl-protocol` | Terms/2, legacy Reserve/1, pool registration, order intent, pool block, invoice binding, exposure/checkpoint/fork, refund, and payer-receipt formats | Draft formats; one code implementation; no independent vectors for the open-ledger records yet |
| `absl-engine` | Capacity math, exposure buckets, allowed state transitions | Pure state machine; caller must validate outside evidence and timing |
| `absl-adapters` | Legacy provider-local SQLite ledger; new durable sequencer pool queue/block store; Lightning and Bitcoin interfaces | Sequencer store is single-host SQLite; no real collateral verifier, Lightning/Bitcoin connector, or BOLT11 parser |
| `absl-api` | HTTP-independent request/response models | No versioned public API schema package yet |
| `absl-providerd` | Legacy admission route plus draft ABSL invoice-validation/package gate | Legacy route is off by default; the package gate is a library helper. The relay routes live in `absl-sequencerd`. The executable still lacks shared-ledger config, a real backend, and server startup |
| `absl-sequencerd` | Shared-sequencer reference daemon, wallet-signed intent admission, queue/block/lifecycle-event HTTP routes, one-minute release-and-batch worker | Verifies wallet/provider actor authorization for lifecycle actions and replays the signed event chain; still lacks transport authentication/TLS, collateral verifier, dispute finality, and replicated consensus |
| `absl-wallet-sdk` | Verify legacy provider records and proposed registration/block/intent/Terms/invoice-binding package | Not a wallet app; cannot independently prove Bitcoin collateral or sequencer honesty |
| `absl-boards` / `absl-boardd` | Legacy scaffolds only | Not part of the selected single-sequencer prototype |
| `abslctl` | Local developer/operator CLI placeholder | Not a production admin tool |

## 6. Capacity model in current implementation

The engine computes:

```text
NetBase = max(C - F_res, 0)
per_order_limit = floor(NetBase × 25%)
protocol_aggregate_limit = floor(NetBase × 50%)
available = max(provider_selected_cap - (pending + open + disputed), 0)
unencumbered_collateral = max(NetBase - (pending + open + disputed), 0)
```

Each live order consumes its full principal amount from exposure; the system never bonds only half of an admitted order. Admission checks the per-order ceiling, the aggregate `available` amount, and that the complete new principal fits within `unencumbered_collateral`. When the provider cap is exhausted, new orders are rejected, even if the 50% safety buffer remains unused. Partial claims payouts belong only to the exceptional shortfall recovery path. The provider-selected cap may be lower than, but not higher than, the protocol aggregate limit. Capacity is in satoshis. The provider's configured collateral amount and verification flags are inputs to this prototype; there is no independent Bitcoin proof source connected. The live API still uses a provider-local ledger; the target design uses one shared sequencer, which improves shared ordering but remains a trusted coordinator.

## 7. Persistence and trust boundaries

- The current provider signature authenticates local reservation bytes. It does not prove collateral.
- The legacy provider API's SQLite database coordinates local admissions only. The new sequencer uses a separate SQLite database for per-pool queues and signed blocks on one sequencer host.
- The shared sequencer serializes blocks in its database, but one sequencer can censor or sign competing histories; wallets must check its key and block ancestry. Separate sequencer hosts are not coordinated.
- ABSL must parse provider-submitted BOLT11 itself. Provider-supplied metadata alone is insufficient; the decoder interface exists but no parser is connected.
- Bitcoin ownership, Script branches, fees, payout transactions, refund opening, and confirmation observation are still outside the implemented flow.

## 8. Optional Nostr discovery design boundary

The existing design treats a future discovery layer as a directory and status transport, not as the authority that reserves capacity or verifies payment. A provider may publish a signed profile and a capacity/status snapshot. Wallets would use it to find a provider and decide whether to request an order, then obtain order-specific invoice and reservation data from the provider API.

For discovery to be useful, the status format will need a freshness timestamp/sequence, a provider signature, explicit available and active-exposure fields, and clear stale/unknown behavior. A signed status is still a provider assertion unless independently checked against collateral; provider-signed checkpoints do not establish an independent ledger. Nostr relays can transport records but do not themselves make them true or globally consistent.

No Nostr event schema, relay client, freshness enforcement, or status publication has been implemented in this repository.

## 9. Implementation sequence suggested by these boundaries

1. Connect independent Bitcoin collateral verification and an exclusive outpoint registry to pool registration.
2. Add sequencer authentication, TLS, rate limits, secure signing-key custody, backups, and operational recovery.
3. Route intents through the sequencer, then have the provider send its invoice to ABSL for independent validation and private wallet delivery.
4. Add signed public release/status records and private evidence storage with access controls so capacity can be released by valid terminal events.
5. Implement real Lightning settlement lookup and BOLT11 decoding; wire provider configuration and wallet application integration.
6. Build actual collateral, refund, exit, and payout transactions and exercise them with regtest/Signet fixtures.
7. Add Nostr discovery/status as an optional adapter with freshness and signature verification.
8. Produce independent conformance implementations and end-to-end tests, then commission security review before production use.

For current file ownership, see [STRUCTURE.md](../STRUCTURE.md). For coded business rules and explicit gaps, see [ABSL_IMPLEMENTED_RULEBOOK.md](../spec/ABSL_IMPLEMENTED_RULEBOOK.md).
