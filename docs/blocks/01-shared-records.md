# Block 1 — Shared records and rules

**Status: Core Rust record formats exist and have local tests. The formats are still drafts; independent implementations and complete interoperability checks remain.**

## What Block 1 is for

Before a wallet, provider, and ABSL service can work together, they need to agree on what an order means and how to recognize the same order. Block 1 defines the records they exchange: the order terms, who signed them, how much Bitcoin is involved, which pool the order belongs to, and how one record follows another.

Think of a paper form used by a customer and a shop. If one copy says 10,000 sats and another says 100,000 sats, the parties do not have the same deal. A canonical record is a carefully specified form: every field has a defined place and meaning, and the bytes are encoded the same way by every compatible program.

## The main records

- **Terms:** identify an order, its exact sats amount, chain and provider-related identifiers, the Lightning payment hash and invoice times, and a commitment to the payer’s on-chain refund destination. The current Terms v2 encoding is fixed-width and 337 bytes. It is a draft format, not a ratified standard.
- **Order intent:** a wallet-signed request names the pool, amount, nonce and expiry, and commits to the refund destination. It can be sent before the invoice exists.
- **Payer registration:** one record for every payer, whether a wallet, an NGO, a betting company or another provider. The payer signs it to prove it controls its key, and a registrar signs it to admit the payer for a limited period. It has no field for the kind of business, so no service can treat payers differently. It does not prove the payer’s legal identity or honesty.
- **Pool registration and pool block:** the registration identifies the provider’s pool and its collateral policy. A sequencer-signed block records the ordered decisions for requests in that pool.
- **Invoice binding:** after an order is accepted, a provider-signed binding connects the private invoice terms to the accepted public ledger entry. The invoice itself should be delivered privately.
- **Fiat offer:** the provider signs what it will deliver for one order: the local amount, currency, payment rail, delivery window and a salted commitment to the recipient. The payer countersigns before paying, and the provider cannot change the terms afterwards and reuse that acceptance. The offer is private. It proves a promise and its acceptance, not payment or delivery.
- **Reservation and exposure records:** these describe when capacity is taken for an order, released, or restored, and link each entry to its predecessor.
- **Receipts, checkpoints and fork records:** a payer receipt can attribute a payment claim to a wallet; a checkpoint summarizes a log head; fork evidence can show two inconsistent signed successors. A checkpoint is not an independent witness and cannot prove that no hidden branch exists.
- **Refund commitment:** a salted commitment can bind an order to an on-chain refund script without publishing the script and salt in the public ledger.
- **Dispute ballots and case events:** later blocks use signed records for votes and case steps, each tied to the same pool/order/case context.

Signatures tell a verifier which key signed specific bytes and whether those bytes changed. They do not prove that collateral exists, that a Lightning payment settled, that fiat was delivered, or that the signer told the truth.

## Example

Brian’s wallet wants to trade 10,000 sats with Provider A. It creates a signed intent naming Provider A’s pool, a unique request nonce, a short expiry, and a hidden commitment to Brian’s refund address. The intent is a request; it is not yet an accepted or insured order. If the ledger later accepts it, the signed pool block and invoice binding allow the wallet to check that the private invoice package belongs to that accepted order.

## What exists today

The Rust protocol crate contains encoders, decoders, validation and signatures for Terms, reservations, intents, payer registrations, fiat offers, pool registration, pool blocks, invoice bindings, exposure/checkpoint/fork records, refund commitments, payer receipts, ballots and case-event envelopes. Local tests cover many encoding, signature, tamper and linking cases. A Rust wallet library can verify several bundles.

## What remains open

The formats are not yet a complete interoperable public standard. The schemas and invalid/valid vectors need completion and review; an independently written TypeScript verifier must reproduce the Rust accept/reject decisions and bytes; and differential fuzzing must check for disagreements. Some privacy, signing-authority and pool-successor rules still need to be frozen. A Rust-to-WASM build could help distribute Rust verification, but it would not count as an independent second implementation.

## Boundary

Block 1 makes records readable and tamper-evident. It does not itself reserve collateral, route an invoice, prove payment, decide a dispute, or make Bitcoin enforce a refund. Blocks 2–7 use these records to coordinate those actions.
