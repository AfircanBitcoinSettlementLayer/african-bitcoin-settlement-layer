# Block 2 — Order, invoice and payment flow

**Status: Protocol records, provider-side helper logic and a prototype private relay in the sequencer exist. Invoice decoding at the relay, transport security and production Lightning integration are not connected.**

## What Block 2 is for

Block 2 describes how a payer goes from asking for a trade to paying the provider’s Lightning invoice. A payer is a registered business such as a wallet, an NGO or a betting company; see Block 1. Its key ordering rule is that an invoice should not be shown to a customer as an ABSL-insured offer until the order has been accepted and reserved in the pool ledger. This prevents a wallet from paying an invoice for an order that never received capacity.

## Intended flow

1. A registered payer chooses a provider and pool, then sends ABSL a signed intent for an exact number of sats. An intent from a key with no current payer registration is refused. It includes a short validity window and a commitment to an on-chain refund destination.
2. The request waits in the ledger queue. At this point it is pending and not insured.
3. Block 3 checks the request against the pool’s verified collateral and already-committed orders. The ledger accepts the whole request or rejects it; it must not partially reserve an order.
4. Only after acceptance does the provider create a fresh Lightning invoice, payable for at most 10 minutes, as set in the signed Terms.
5. The provider sends the invoice and private terms to ABSL through a protected service channel. ABSL should independently decode the BOLT11 invoice and compare its amount, payee, payment hash, expiry and order linkage with the accepted intent and terms.
6. ABSL privately delivers the validated package to the payer. The payer verifies the signatures and bindings.
7. The provider signs a fiat offer for this exact order: local amount, currency, rail, delivery window and a hidden commitment to the recipient. The payer checks it against what it asked for and countersigns. A payer that wants ABSL protection does not pay an invoice that has no accepted offer.
8. The payer pays during the invoice window.
9. The provider checks payment status through its Lightning backend and, after delivery, submits the `FIAT_PAID` action used by Block 4. The provider-side code refuses to sign that action without the accepted offer.

The public ledger should expose only the information needed to verify the order and pool state. The BOLT11 invoice, payment hash, refund script and salt, payer identity, and fiat evidence should stay in protected order or case storage.

## Payment evidence and limits

The provider’s Lightning node can report that a specific invoice settled for the expected amount. That is useful operational evidence, but in the current design the provider controls that node and reports what it sees. A payer-provided preimage matching the invoice hash is not independent proof of settlement when the provider created the invoice and already knew the preimage. ABSL must describe its evidence honestly and must not turn `unknown` or conflicting status into success or failure automatically.

The wallet’s refund destination is for an on-chain refund. It is supplied before payment and committed in the order records. Lightning and on-chain payments are different networks: the customer may pay the provider over Lightning while an eventual refund is sent on-chain.

## Example

The wallet requests a 20,000-sat trade. The ledger accepts and records that exact amount first. The provider then creates a 20,000-sat invoice valid for up to 10 minutes and sends it to ABSL. ABSL checks that the invoice is for the same provider and accepted order before delivering it privately. If the invoice is invalid, expired, or cannot be safely delivered, the flow must stop and record a linked terminal outcome. A timeout alone must not release capacity if payment could already have happened.

## What exists today

There are signed intent, Terms, invoice-binding, fiat-offer and pool-block record types; a wallet bundle verifier that also checks the accepted offer; and an ABSL-side invoice-package validation gate. A provider-side Rust helper composes accepted-block checks, invoice metadata checks, backend settlement lookup and a provider-signed `FIAT_PAID` action. Tests exercise some of that logic with test or mock components.

The prototype sequencer relays an accepted order’s private records between its two parties. The provider fetches the signed intent, then delivers the invoice, Terms, invoice binding and signed fiat offer. The payer fetches that package, checks it, and returns the offer with its countersignature. Each private read needs a short-lived signed request from the payer’s or the provider’s key; anyone else is refused. The sequencer will not record a provider’s delivery report until the payer’s accepted offer is on record. A test runs this whole sequence over HTTP.

The older provider-local `/v1/orders` route, which created an invoice before any shared reservation, is now off unless an operator enables it. The relay stores the invoice string without decoding it, so the payer’s software must check the invoice against the Terms. No production BOLT11 decoder or real Lightning connector is connected.

## What remains open

The registry that names each payment rail is not published, and the rule for when the delivery window starts is not adopted. The relay has no transport security or rate limits, and the provider service does not drive it by itself yet. Independent BOLT11 decoding, a real Lightning backend, invoice deadline handling, and safe cancellation/expiry need end-to-end implementation. Unpaid quotes must not reserve capacity forever, but a timeout must not free capacity if a payment may have succeeded. The working correction rule gives a payer with valid preimage evidence 14 days to challenge a mistaken expiry; if that restores an exposure beyond the pool’s capacity, the provider has 24 hours to top up or be suspended. The current code and public/private delivery flow do not yet implement this remedy. Wallet and provider applications must be connected to the shared ledger flow.

## Boundary

Block 2 carries an order and payment evidence. It does not prove fiat delivery, decide a dispute, or spend collateral. The provider’s `FIAT_PAID` report is testimony from the provider; the appeal and dispute process begins in Blocks 4–6.
