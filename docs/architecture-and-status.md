# ABSL architecture and implementation status

**Status:** public technical overview of an early-stage design and prototype. It is not the final rulebook or an audit report. ABSL is not ready to protect real customer funds.

## System at a glance

ABSL is intended to coordinate an order between a payer and a provider after they find each other. A payer is a registered business such as a wallet, an NGO, a betting company or another provider; this page says “wallet” for the payer’s software. Each provider pool has its own collateral set and capacity history. For the first open-ledger design, one shared sequencer processes requests for a pool in order and commits a signed pool block. A provider must create the Lightning invoice only after the order is accepted; ABSL is intended to validate and privately relay that invoice to the wallet. The wallet pays, the provider delivers local value, and the lifecycle records either a release or an appeal. A dispute service applies the adopted rules. If a final default outcome authorizes a Bitcoin payout, Bitcoin transaction checkers and signers must validate and execute the permitted path.

```text
Discovery → wallet/provider choose a pool
                  ↓
Wallet → ABSL order gateway → per-pool queue and shared sequencer
                                  ↓ accepted reservation
Provider → invoice package → ABSL validation and private relay → wallet
                                                              ↓ Lightning payment
Provider delivery → lifecycle / appeal → case service → reviewed Bitcoin path
```

Discovery is separate from settlement authority. Nostr or another directory may carry listings or status, but the transport does not prove collateral, reserve a specific order, or prove payment.

## Pool and capacity boundary

One pool represents one provider collateral pool and its collateral set. A second pool requires a separate collateral set and separate capacity accounting. The working capacity model counts the full principal of every outstanding accepted order. It uses a 25% per-order ceiling and a 50% aggregate pool ceiling against the same net base after the fee reserve, with the provider allowed to choose a lower aggregate cap. An order that does not fit in full is rejected. The fee reserve `F_res` still requires calculation from final transaction templates and fee policy.

The first sequencer is a single shared service using a database to order pool requests. That avoids a committee vote for every ordinary reservation, but it creates a trust and availability dependency. A signed block lets a verifier check what the sequencer signed; the signature does not prevent censorship or conflicting histories.

## Component status

- **Shared records:** Rust formats and verifiers exist for selected terms, order intents, payer registrations, fiat offers, pool records, invoice bindings, lifecycle events, receipts and dispute records. Canonical interoperability and independent TypeScript reproduction remain incomplete.
- **Order and invoice:** record types and validation helpers exist, and the prototype sequencer now carries the order over HTTP: signed intent, accepting block, private relay of the provider’s invoice, Terms and signed fiat offer to the payer, the payer’s countersignature back, and only then the provider’s delivery report. The sequencer refuses a delivery report for an order with no payer-accepted offer. The relay does not decode the Lightning invoice itself and has no transport security; a production Lightning backend and the wallet and provider applications are not connected. A payer-supplied preimage matching an invoice hash is not independent proof of settlement when the provider created the invoice.
- **Limits and transparency:** the prototype sequencer limits one payer to a quarter of a pool’s net collateral in queued and open orders, lets a provider refuse a payer in its own pool without touching orders already open, and publishes whether each pool is covered and what share of its orders closed with no appeal. A fee gauge compares each pool’s miner-fee reserve with what refunding every open order would cost at recent Bitcoin feerates, and stops new orders when the reserve would fall short; it has run against simulated nodes only. There is no appeal bond. These are checks by one sequencer and are not independently audited.
- **Committee stages:** a pool’s collateral is guarded by outside key holders, and their number grows in three fixed stages as providers join: three key holders with two signatures needed, then five with four, then nine with six. Early pools are a fixed small size (1,000,000 then 2,000,000 sats) to bound what a small committee could lose. The collateral scripts and the size check exist in the prototype. Before a pool opens, the prototype also checks signed records of who holds each key, and for a disputed order it draws the judges, moves to a second group and then to the key holders if nobody answers, and holds new orders from a payer that keeps skipping the duty. Judges cast signed votes and a decision follows. A ruling of no refund closes the order. A ruling of refund builds a Bitcoin transaction that pays the payer back in full from the collateral, and the key holders sign it; if they split, they vote a second time, and after that the ruling binds all of them to sign. A key holder who ignores a case or will not sign has their own pool closed to new orders until they do. The prototype then sends that transaction to the Bitcoin network and closes the order once it is six blocks deep. This has been tested only against stand-in nodes, not the real network, Refunds decided within about a day of each other are paid together in one transaction. After a refund, what is left of the collateral is registered as a new pool with the same key holders, and at the early stages the provider tops it back up before it takes new orders.
- **Capacity ledger:** deterministic Rust capacity logic and a SQLite-backed single-host sequencer prototype exist. Queue admission requires a current, unsuspended payer registration. Production authentication, resilient multi-host operation, and live collateral input verification are not complete.
- **Paid-order lifecycle:** signed lifecycle events, durable sequencing and the selected 30-minute no-appeal release logic exist in the prototype. `FIAT_PAID` remains provider testimony; production clock/notification/recovery operations and the full connected flow remain open.
- **Dispute engine:** selected exact-sats calculations, weights, panel selection and signed ballot checks are implemented and locally tested. Rule adoption, authenticated case operations, real panel scheduling, and finality integration remain unfinished.
- **Case service:** signed event records, a local SQLite journal and a fail-closed service facade exist. Production trust inputs, private evidence storage, authenticated roles, panel/appeal orchestration, and final Decision Record are incomplete.
- **Bitcoin collateral:** a Signet-specific Script/descriptor profile, collateral-verification slice and Bitcoin Core spend monitoring exist. Transaction templates, all-path checks, final-decision validation, PSBT signing and broadcasting, reorg recovery, live spend exercises and independent review remain open. The current monitor can halt new orders after a spend; it does not automatically authorize and resume legitimate transitions.

- **Blocks 8 to 10:** the independent TypeScript verifier and SDK, production security and operations, and the end-to-end testnet and pilot programme have not started.

For details and examples, see the [block pages](blocks/README.md).

## What the prototype cannot promise

A database entry does not make collateral spendable. A signature does not prove the signer told the truth. A Lightning invoice status supplied by a provider-controlled backend is not an independent settlement oracle. A `FIAT_PAID` event is a provider assertion. A tally does not by itself create a valid Bitcoin spend. Bitcoin Script cannot read the ABSL case database or determine whether fiat was delivered. Every layer must be integrated and independently checked before the intended protection exists.

The prototype code is in this repository. Its local tests are engineering evidence for selected components, not proof of end-to-end safety. The system remains unaudited and unsuitable for real funds.
