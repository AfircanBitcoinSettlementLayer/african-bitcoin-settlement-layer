# African Bitcoin Settlement Layer (ABSL)

**Project overview — technical working draft**  
**Project status:** Early-stage design and software prototype. Not audited. Not ready to protect real customer funds.

## 1. Purpose

The African Bitcoin Settlement Layer (ABSL) is a proposed protocol and software system for trades in which a customer pays a provider in Bitcoin over Lightning and the provider delivers local currency or an agreed service.

ABSL is intended to make each order explicit before payment: what the provider promises, how much Bitcoin exposure the order creates, what evidence records the order, and what process applies if the provider fails to meet the agreement. Bitcoin collateral is intended to back eligible customer claims under rules that must ultimately be enforced by Bitcoin transactions.

ABSL does not itself provide a marketplace, a Lightning network, or a Bitcoin custody service. It defines settlement rules and coordinates software components that interact with those systems.

## 2. Why settlement belongs beside discovery

A discovery protocol helps participants locate providers and publish service information. It can improve access and reduce the effort needed to find a trading partner. Discovery data alone, however, does not establish that a particular order fits within a provider’s available collateral, bind the customer and provider to the same order terms, prove that a Lightning payment settled, or enforce a refund or default payout.

ABSL is designed to complement discovery by handling order-level commitments and settlement. Discovery can help a wallet or provider find a counterparty. ABSL should then provide a direct order flow that checks capacity, binds exact terms, records a reservation, and exposes evidence that a wallet can validate.

Nostr may be used as an optional transport for provider listings or discovery messages. A Nostr relay is not the settlement authority: relays transport events but do not verify Bitcoin collateral, determine global capacity, or enforce a payout. A provider’s signed status message is still a provider assertion unless it is backed by independently verifiable evidence.

## 3. System components and boundaries

### Customer wallet

The wallet finds a provider, requests an order, checks the returned terms and provider signature, pays the Lightning invoice, and retains the order record and any evidence needed later. The wallet is a verifier of the records it receives; it cannot independently know that a provider has not shown a conflicting history to another customer.

### Provider node

In the target open-ledger design, the provider node receives an ABSL-committed order reservation, creates a fresh Lightning invoice, and sends that invoice and its private terms to ABSL. ABSL validates the invoice against the accepted order before privately delivering it to the wallet. The provider node still reports its Lightning backend's settlement state; ABSL records that evidence against the order.

The code currently has a legacy provider endpoint that creates an invoice before attempting a local reservation. That endpoint is now off unless an operator enables it. The ABSL-mediated flow runs through the sequencer's HTTP routes in a prototype: intent, accepting block, private relay of the provider's invoice package and fiat offer, payer acceptance, then `FIAT_PAID`. The relay does not decode the invoice itself and has no transport security yet.

### Reservation ledger

The target ledger is public, with a separate ordered history for each provider pool. One shared sequencer handles pool-specific queues and signs reservation blocks. Each accepted order consumes its full sats principal before the provider creates its invoice. Each outpoint may back only one pool; creating another pool requires distinct collateral. The single sequencer is a trusted coordinator in the first prototype: its signed blocks are auditable but do not prevent censorship or conflicting histories.

The implemented SQLite ledger remains local and provider-specific. It coordinates processes sharing that database but is not the selected final reservation authority and does not provide a public pool history. The shared sequencer, durable registry, and outpoint uniqueness enforcement remain unimplemented.

### Lightning backend

The Lightning backend creates invoices and, in a complete system, reports whether each invoice actually settled. Invoice creation and payment verification are separate operations. An invoice’s preimage is mathematically related to its payment hash, but a provider that created the invoice may already know the preimage. Therefore, a matching preimage supplied by a wallet is not, by itself, independent proof that the provider received a settled payment.

The current prototype has an interface boundary for invoice creation and cancellation, but no production Lightning connector and no settlement query wired into the order lifecycle.

### Bitcoin layer

Bitcoin is intended to hold provider collateral and enforce the allowed spend paths for refund, default payout, and provider exit. A record in the provider’s database does not lock Bitcoin. The protection exists only if the collateral output, script conditions, signatures, timeouts, and transaction paths are correctly constructed and available when needed.

The current prototype does not verify collateral UTXOs, create or broadcast the collateral script transactions, monitor confirmations, estimate real transaction fees, or execute refunds and payouts.

### ABSL record visibility

The public pool ledger contains pool registration and capacity data, block ancestry, opaque order IDs, sats amounts, request commitments, decisions, and release/status commitments. This public data can reveal order timing and provider volume.

Invoice BOLT11 strings, payment hashes, refund scripts and salts, wallet session details, and payer identity remain private. The provider sends the invoice package to ABSL over a protected channel; ABSL independently decodes and checks it against the accepted reservation, stores the private package, and delivers it to the requesting wallet. Settlement, fiat-delivery, and dispute evidence is restricted to the order participants and authorized committee reviewers for the specific case, with access logged.

### Discovery layer

Discovery is an optional front door. It can help a customer or provider find a counterparty and retrieve a listing. It should not be treated as the source of truth for a specific order’s capacity or settlement state. The final order data should be obtained from the provider order API and checked by the wallet.

## 4. Target order lifecycle

1. **Discovery:** A customer or provider locates a counterparty through a discovery service or another channel.
2. **Order intent:** The wallet sends ABSL an intent naming the pool, full sats amount, and salted refund commitment. It is pending and uninsured while queued.
3. **Ledger admission:** The shared sequencer checks the latest pool state and commits the intent in a signed pool block only if the full amount fits. A capacity check without a committed reservation is not enough.
4. **Invoice creation:** After the accepted block, the provider node creates a fresh 60-second Lightning invoice and sends it with private Terms to ABSL.
5. **ABSL validation and delivery:** ABSL independently parses the invoice, checks amount, payment hash, payee, and expiry against the accepted intent and Terms, stores the private package, and delivers it to the wallet. The provider-signed invoice binding links the private Terms digest to the public pool-block entry.
6. **Wallet payment:** The wallet verifies the sequencer block, pool registration, intent, Terms, provider binding, and invoice before paying. The 60-second payment timer begins when the wallet receives the invoice package.
7. **Settlement and fiat:** The provider's Lightning node reports settlement; ABSL records the exact hash/amount status and its evidence source. The provider then delivers fiat. The provider-node report remains an operator attestation unless a separate independent evidence source is added.
8. **Close or dispute:** The system records acknowledgement, expiry, refund, or dispute evidence under the private access rules. Capacity is released only by an explicit accepted public ledger release record.

The `/v1/orders` route is legacy and does not implement this lifecycle; it is disabled by default. The sequencer's relay routes implement the order, package and offer steps of this lifecycle in a prototype.

## 5. Exposure and capacity accounting

ABSL treats the customer’s protected principal as a Bitcoin amount. If a customer pays a stated number of satoshis, the intended principal claim is denominated in those same satoshis; it is not recalculated to preserve a fiat exchange value.

The current prototype documentation uses these working calculations:

```text
NetBase = max(collateral amount C - fee reserve F_res, 0)
per-order ceiling = floor(25% × NetBase)
aggregate ceiling = floor(50% × NetBase)
available capacity = selected aggregate cap - outstanding exposure
```

Outstanding exposure includes the order states that the engine treats as consuming capacity, including pending, open, and disputed orders. A provider may configure a lower cap, but not a higher cap than the protocol ceiling. The 25% and 50% values are working parameters in the current design; they should not be described as independently validated collateral protection.

At present, collateral amount and status are inputs to the prototype. The code does not independently establish that the Bitcoin exists, belongs to the provider, is unspent, or can be spent along the promised paths. Capacity arithmetic therefore demonstrates accounting behavior, not proof of secured funds.

## 6. Protocol records and wallet checks

The protocol crate contains draft encodings for Terms, provider reservations, pool registration, order intents, sequencer-signed pool blocks, and provider-signed invoice bindings. In the target flow, the public intent and pool block precede invoice creation; the binding then joins private Terms to the public accepted entry. The wallet SDK now has a proposed bundle verifier for these records.

The wallet library can check the provider signature, the terms digest, and whether a successor record links to the prior record known to the wallet. This provides integrity for the specific records received. It does not prove that the provider has only one ledger history or that the collateral assumptions are true.

The wire formats are draft proposals. The repository currently has one implementation and in-repository vectors; independent encoders and conformance review are still required before the formats can be treated as interoperable standards.

## 7. Trust assumptions and failure cases

ABSL is not trustless merely because records are signed or carried over an open network. A signature shows which key signed data; it does not prove the data is true. A provider can sign an inaccurate collateral status. A single database can coordinate local requests but cannot prevent a separate database from producing a conflicting branch. A discovery relay can deliver a listing without verifying the provider’s financial state.

A production design must define how wallets verify collateral, payment settlement, reservation history freshness, and dispute evidence. It must also specify what happens during network failures, stale records, provider shutdown, chain congestion, fee spikes, and conflicting reservation histories. Until those controls and Bitcoin transaction paths are implemented and audited, the prototype must not be used as assurance for real funds.

## 8. Current implementation

The repository currently includes:

- A Rust workspace with shared protocol, engine, adapter, provider-service, and wallet-verification components.
- Draft terms and reservation record formats with signatures and validation.
- Deterministic capacity arithmetic and declared order-state transitions.
- A SQLite-backed local ledger with atomic reservation commits and revision checks.
- A provider HTTP admission route that returns an invoice, terms, and signed reservation only after local commit.
- A wallet verification library for provider signatures and linked reservation records.
- Draft pool registration, order intent, invoice binding, a wallet verifier for the combined package, and an ABSL-side BOLT11 validation/package gate.
- Automated tests for the implemented encoding, arithmetic, state, persistence, concurrency, and verification behavior.

This is an early software prototype, not an operational service. The provider executable does not yet start a configured production server or load a real backend. Test success applies to the code that exists; it does not establish end-to-end safety or enforceable collateral protection.

## 9. Work still required

Before a real-funds pilot, the project needs at least:

- A production-quality Lightning integration and a precise settlement-verification contract.
- Independent verification of collateral UTXOs and confirmation state.
- Reviewed Bitcoin script and transaction templates for collateral, refund, default payout, and exit paths.
- A complete order-state, expiry, dispute, adjudication, and payout implementation.
- A defined response to provider ledger forks, including detection, evidence preservation, and recovery rules.
- Canonical cross-implementation vectors and independent implementations of the protocol encodings.
- Operational security for keys, API credentials, node deployment, backups, monitoring, and recovery.
- End-to-end testing on a Bitcoin test network and an independent security audit.

## 10. Scope and status

This document is a technical project overview, not a final specification. It distinguishes the target open-ledger flow from the legacy provider-local route. Specific values, record formats, and procedures may change as the protocol is reviewed.

ABSL is being developed to explore settlement support for Bitcoin-denominated trades alongside discovery systems. The software and rules are incomplete, unaudited, and not ready to protect real customer funds.
