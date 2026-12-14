# ABSL Codebase Structure v0.1

## Design choices

- **Rust workspace:** one versioned monorepo for shared protocol types and services.
- **One source of protocol truth:** `crates/absl-protocol/` owns wire types, canonical bytes, signatures, and validation. Service crates must not reimplement these rules.
- **Pure state machine:** `crates/absl-engine/` owns deterministic order transitions, reservations, capacity arithmetic, and fork records. It has no network or database code.
- **Persistence adapter:** `crates/absl-adapters/src/storage.rs` provides the legacy provider-local ledger. `sequencer.rs` provides SQLite-backed pool queues and atomic shared-sequencer block commits on one host. Neither establishes replicated consensus across hosts.
- **Other adapters at the edges:** Lightning, Bitcoin chain, and HTTP transport remain interfaces. The first implementation uses fake adapters; real integrations come after conformance behavior is stable.
- **Selected target authority:** one shared sequencer commits public, per-pool reservation blocks for the first open-ledger prototype. Orders run through the sequencer's routes: intent, accepting block, private package relay, payer-accepted fiat offer, then `FIAT_PAID`. The provider-local `/v1/orders` route is legacy and disabled by default. `absl-boards` and `absl-boardd` remain legacy scaffolds and are not part of the selected single-sequencer design.
- **Tests and vectors are part of the protocol:** canonical examples live under `spec/vectors/`; executable integration tests live under `tests/`.

## Directory tree

```text
absl/
├── Cargo.toml                         Rust workspace and shared lint policy
├── README.md                          Project status and first implementation slice
├── STRUCTURE.md                       This file: directory and module ownership
├── .gitignore                         Local secrets, databases, logs, and build output
├── crates/
│   ├── absl-protocol/                 Canonical protocol types and cryptographic formats
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── terms.rs                ABSL-TERMS/2 parse, encode, validate, digest
│   │       ├── keys.rs                 Key and signature types; curve-point validation
│   │       ├── receipts.rs             Provider, payer, and settlement receipt schemas
│   │       ├── exposure.rs             Reservation/checkpoint/fork wire records
│   │       ├── pool_block.rs           Sequencer-signed public per-pool block record
│   │       ├── pool_registration.rs    Sequencer-signed pool and collateral-set commitment
│   │       ├── order_intent.rs          Invoice-independent wallet order request commitment
│   │       ├── invoice_binding.rs      Provider signature binding private Terms to accepted block
│   │       ├── fiat_offer.rs           Provider-signed, payer-accepted delivery promise for one order
│   │       ├── payer_registration.rs   Single payer role: payer- and registrar-signed admission record
│   │       ├── reservation_record.rs   Canonical provider-signed reservation receipt
│   │       ├── refund.rs               On-chain refund commitment and opening
│   │       ├── errors.rs               Stable protocol validation errors
│   │       └── version.rs              Protocol and schema version identifiers
│   ├── absl-engine/                   Pure deterministic business rules
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── capacity.rs             C, F_res, NetBase, full-principal coverage and caps
│   │       ├── batch.rs                Deterministic per-pool queued-order admission
│   │       ├── order.rs                Order states and legal transitions
│   │       ├── reservation.rs          Atomic reserve, void, release, dispute accounting
│   │       ├── claims.rs               Deterministic two-pass pro-rata allocation; no adjudication
│   │       ├── fork.rs                 Conflicting branches and recovery inputs
│   │       └── errors.rs               Stable state-machine errors
│   ├── absl-adapters/                 Interfaces to external systems
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── lightning.rs            Invoice create/query/cancel/status contract
│   │       ├── bitcoin.rs              Chain, UTXO, confirmation, and broadcast contract
│   │       ├── bitcoin_core.rs          Loopback Bitcoin Core RPC, two-node verifier, and C/E/F spend observer
│   │       ├── bitcoin_script.rs        Signet policy profile and compiled tapscript leaves
│   │       ├── bitcoin_descriptor.rs    Deterministic C/E/F Taproot descriptors
│   │       ├── bitcoin_tx.rs             F1 exact-sats payout builder and checker
│   │       ├── sequencer.rs            SQLite pool registry/queue and atomic signed-block commits
│   │       ├── storage.rs              SQLite ledger; signed receipt, reservation, event, and revision commit atomically
│   │       └── clock.rs                Testable time and block-height sources
│   ├── absl-boards/                   Legacy, inactive board/quorum scaffolding
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── validator.rs            Terms, cap, collateral, sequence validation
│   │       ├── log.rs                  Append-only log and durable head locking
│   │       ├── quorum.rs               Legacy quorum prototype; not part of the shared-sequencer prototype
│   │       └── conflict.rs              Equivocation evidence and board fault records
│   └── absl-api/                      Stable transport-independent request/response models and error mapping
│       └── src/
│           ├── lib.rs
│           ├── requests.rs
│           ├── responses.rs
│           └── errors.rs
├── apps/
│   ├── absl-providerd/                Legacy provider API plus draft ABSL invoice-delivery gate
│   │   ├── src/lib.rs                  Tested provider admission service library
│   │   ├── src/order_service.rs        Terms validation, signed atomic reservation, response creation
│   │   ├── src/http_api.rs              Legacy provider-local invoice/reservation endpoint; backend injected
│   │   ├── src/open_ledger.rs           ABSL-side BOLT11 validation and private package gate; not routed yet
│   │   └── src/main.rs                 Executable scaffold; real backend and operator config not wired
│   ├── absl-sequencerd/                Single-host shared per-pool sequencer reference service
│   │   └── src/main.rs                 60-second batch worker and signed-block HTTP API; prototype only
│   ├── absl-boardd/                   Legacy scaffold; not an active independent validator
│   │   └── src/main.rs
│   └── abslctl/                       Local operator and test-fixture CLI
│       └── src/main.rs
├── clients/
│   └── absl-wallet-sdk/               Legacy receipt plus proposed pool-registration/block/intent/binding verifier
│       └── src/lib.rs
├── docs/
│   ├── ABSL_BLOCK7_BITCOIN.md          Block 7 Script, collateral, and spend-monitor status
│   └── ABSL_LOCAL_BITCOIN_CORE.md      Local Signet Bitcoin Core binary/RPC setup and limits
├── spec/
│   ├── schemas/                       Human-readable normative schemas and state diagrams
│   └── vectors/
│       ├── terms-v2/                  Valid/invalid canonical Terms examples
│       ├── exposure-entry/            Reservation, void, release, checkpoint examples
│       └── fork-resolution/            Conflicting-head and recovery fixtures
├── tests/
│   ├── conformance/                   Byte-level and state-machine conformance cases
│   └── integration/                   Provider, wallet, Lightning/Bitcoin adapter and fork fixtures
├── deploy/
│   └── local/                         Local-only service topology; never production secrets
├── scripts/                           Vector generation, formatting, and developer helpers
└── docs/                              Developer guides, threat model, operator runbooks
    ├── ABSL_CODEBASE_AS_BUILT.md       Inventory of implemented and missing functionality
    └── ABSL_CURRENT_ARCHITECTURE.md    Current component and order-flow design

`spec/ABSL_IMPLEMENTED_RULEBOOK.md` maps the rules enforced by this code snapshot and the protections that remain unimplemented.
```

## Naming rules

- Rust modules and files: `snake_case.rs`.
- Rust crates and binaries: `absl-<role>` in Cargo and `absl_<role>` in Rust imports.
- Protocol event names: stable uppercase identifiers such as `RESERVATION`, `EXPIRED_UNPAID`, and `FORK_RESOLUTION`.
- JSON fields: `snake_case`; all signed payloads use canonical serialization defined by `absl-protocol`.
- Test vectors: `<feature>_<case>_<expected-result>.json`, for example `terms_v2_valid_minimal.json` and `reservation_duplicate_sequence_reject.json`.
- Secrets and live database files never go in source control. Example configurations contain placeholders only.

## Dependency direction

```text
absl-protocol  <-  absl-engine  <-  absl-providerd
       ^                 ^                ^
       |                 |                |
   absl-api       absl-adapters     absl-providerd
       ^                 ^                ^
       └──── wallet SDK
```

Protocol types do not depend on HTTP frameworks, databases, Lightning libraries, or Bitcoin RPC clients. Adapters translate external responses into protocol types; they do not decide protocol policy.

## What belongs where

| Change | Put it in |
|---|---|
| Change a signed byte layout or Terms field | `absl-protocol` and matching schema/vector; bump the protocol version |
| Change order transitions or capacity arithmetic | `absl-engine`, with deterministic conformance cases |
| Change provider reservation/log signing | `absl-protocol`, provider service, wallet SDK, and fork conformance cases |
| Add LND/BTCPay/other Lightning backend | `absl-adapters` implementation; preserve the common interface |
| Add Bitcoin Core/Esplora chain source | `absl-adapters` implementation; chain data must be freshness-checked |
| Change HTTP endpoint or payload | `absl-api` schema and API versioning |
| Add provider lifecycle or orchestration | `absl-providerd` service layer, calling the engine and adapters |
| Add wallet verification behavior | wallet SDK; reuse protocol verification, never duplicate encoding logic |
| Add Nostr discovery | later optional adapter/app module; do not put it in core state transitions |

## Test ownership

- `spec/vectors/` is the cross-implementation source of canonical input/output examples.
- `tests/conformance/` checks bytes, signatures, key validation, arithmetic, and every allowed/forbidden transition.
- `tests/integration/` exercises provider/wallet flows and provider-fork fixtures with deterministic fake backends. Legacy board scaffolds are not part of the selected flow.
- Signet tests are a separate profile. They use test funds, test keys, explicit chain IDs, and no production credentials.
- A passing unit or Signet suite is not an audit and does not authorize mainnet funds.
