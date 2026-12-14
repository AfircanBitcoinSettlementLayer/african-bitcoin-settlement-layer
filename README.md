# African Bitcoin Settlement Layer (ABSL)

ABSL is an early-stage project exploring how to make Bitcoin-based trades between customers and providers more accountable. It is designed to work alongside discovery services: discovery helps people find each other, while ABSL is being built to record an order, check whether the provider has room to accept it, track what happens after payment, and define how a dispute could be resolved.

**Last updated:** 14 December 2026.

**Project status:** working design and software prototype. ABSL has not been independently audited and is not ready to protect real customer funds. Some components have local code and tests, but the complete customer-to-provider-to-Bitcoin flow is not connected.

## Who ABSL is for

ABSL connects businesses. A **provider** holds Bitcoin collateral and delivers local money or a service. A **payer** is any business that sends sats to a provider: a Bitcoin wallet, an NGO, a betting company, a remittance or payroll platform, or another provider. Ordinary users reach ABSL through one of these businesses, not directly. There is one payer role and one order path for every kind of payer.

## What this repository contains

This repository holds the public documentation. The Rust prototype is developed in a separate repository that is not public yet. Statements such as “exists in code” describe that prototype; they cannot be checked from this repository today.

## Read in order

Start with the plain-language introduction, then follow the blocks. The build plan has ten blocks. Blocks 1 to 7 have prototype code and each has its own page saying what it does, what exists, what remains unfinished, and what it cannot prove. Blocks 8 to 10 have not started and share one page.

1. [What ABSL is](docs/01-what-is-absl.md)
2. [Block 1 — Shared records and rules](docs/blocks/01-shared-records.md)
3. [Block 2 — Order, invoice and payment flow](docs/blocks/02-order-invoice-payment.md)
4. [Block 3 — Collateral capacity and the open ledger](docs/blocks/03-collateral-ledger.md)
5. [Block 4 — Paid orders and the appeal window](docs/blocks/04-paid-order-lifecycle.md)
6. [Block 5 — Dispute rules and voting](docs/blocks/05-dispute-rules.md)
7. [Block 6 — The dispute case service](docs/blocks/06-case-service.md)
8. [Block 7 — Bitcoin collateral and spend paths](docs/blocks/07-bitcoin-collateral.md)
9. [Blocks 8 to 10 — Verifier and SDK, security and operations, testnet and pilot](docs/blocks/08-10-remaining-blocks.md)
10. [Architecture and implementation status](docs/architecture-and-status.md)

The [block-series contents page](docs/blocks/README.md) provides a second navigation point.

## How to interpret the project

“Implemented” means code exists; it does not mean the whole system is integrated. “Tested locally” means automated tests exercise code in the development environment; it does not mean a live network or real Bitcoin spend has been tested. Read each block’s status and limits alongside its implementation description.

ABSL is intended to protect value in sats. Its working principle is that an accepted order must be fully counted against the pool’s available capacity. However, a ledger entry or signature alone does not prove the provider’s collateral is real, prove that a Lightning payment settled, prove fiat was delivered, or cause Bitcoin to pay a customer. Those protections depend on components that are still being built and reviewed.

This repository’s public documents explain the proposal and prototype. They are not a final normative rulebook, a promise of protection, or investment advice.
