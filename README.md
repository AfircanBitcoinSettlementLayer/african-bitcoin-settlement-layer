# African Bitcoin Settlement Layer (ABSL)

ABSL is an early-stage project exploring how to make Bitcoin-based trades between customers and providers more accountable. It is designed to work alongside discovery services: discovery helps people find each other, while ABSL is being built to record an order, check whether the provider has room to accept it, track what happens after payment, and define how a dispute could be resolved.

**Last updated:** 16 December 2026.

**Project status:** working design and software prototype. ABSL has not been independently audited and is not ready to protect real customer funds. An order, an appeal, the judging, the refund and a provider's top-up have been run end to end against two real Bitcoin Core nodes on a private Signet, Bitcoin's test network. The Lightning payment still runs against a mock, and nothing has run on mainnet.

**What is done and what is left:** see [STATUS.md](STATUS.md). It is the newest page; where a block page below says something different, STATUS.md is right.

## Who ABSL is for

ABSL connects businesses. A **provider** holds Bitcoin collateral and delivers local money or a service. A **payer** is any business that sends sats to a provider: a Bitcoin wallet, an NGO, a betting company, a remittance or payroll platform, or another provider. Ordinary users reach ABSL through one of these businesses, not directly. There is one payer role and one order path for every kind of payer.

## What this repository contains

- **Reader guide** in [`docs/`](docs/01-what-is-absl.md): plain-language pages on what ABSL is and how each block works.
- **Rust prototype** in `crates/`, `apps/` and `clients/`: the protocol records, the capacity and dispute engines, the sequencer and provider services, and a wallet-side verifier. See [CODEBASE.md](CODEBASE.md) for its current status and [STRUCTURE.md](STRUCTURE.md) for what each directory holds.
- **Specifications** in [`spec/`](spec/schemas/README.md): the draft byte formats and test vectors, and a map of [which rules the code enforces today](spec/ABSL_IMPLEMENTED_RULEBOOK.md).
- **Status** in [STATUS.md](STATUS.md): what is done, how far each piece is proven, and what is left.
- **Build plan** in [`docs/ABSL_OPEN_LEDGER_BLOCK_PLAN.md`](docs/ABSL_OPEN_LEDGER_BLOCK_PLAN.md): all ten blocks, their status and what gates each one.

The code is a prototype. It is published so that its claims can be checked, not because it is ready to use.

## Build and test

You need Rust 1.85 or newer.

```bash
cargo test --workspace
```

The tests use fixed test keys and mock Lightning and Bitcoin nodes. Nothing in the suite touches a real network or real funds.

The run against real Bitcoin Core nodes on Signet is separate and is described in [`docs/ABSL_SIGNET_LIVE_RUN.md`](docs/ABSL_SIGNET_LIVE_RUN.md).

## Taking part

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to give feedback or propose a change, and [SECURITY.md](SECURITY.md) for how to report a flaw privately. The project is licensed under [Apache-2.0](LICENSE).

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
