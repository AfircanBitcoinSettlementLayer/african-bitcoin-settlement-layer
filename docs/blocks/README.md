# ABSL building blocks — reader guide

The build plan has ten blocks. Blocks 1 to 7 have prototype code and a page each; blocks 8 to 10 have not started and share one page. This series follows one order from its shared records through the Bitcoin collateral paths. Read the pages in sequence; each page identifies dependencies on earlier blocks.

1. [Block 1 — Shared records and rules](01-shared-records.md): the common signed records and canonical formats.
2. [Block 2 — Order, invoice and payment flow](02-order-invoice-payment.md): how the wallet request, capacity acceptance, invoice relay and payment evidence are intended to fit together.
3. [Block 3 — Collateral capacity and the open ledger](03-collateral-ledger.md): how a pool counts available capacity and admits or rejects the full order.
4. [Block 4 — Paid orders and the appeal window](04-paid-order-lifecycle.md): how provider delivery reports, customer appeals and capacity release are recorded.
5. [Block 5 — Dispute rules and voting](05-dispute-rules.md): claim calculation, panel composition, quorum, voting and appeal safeguards.
6. [Block 6 — The dispute case service](06-case-service.md): the persistent process that authenticates participants, records evidence and applies the dispute rules.
7. [Block 7 — Bitcoin collateral and spend paths](07-bitcoin-collateral.md): collateral outputs, exit/freeze/payout paths, Bitcoin verification and monitoring.
8. [Blocks 8 to 10 — Remaining blocks](08-10-remaining-blocks.md): the independent verifier and SDK, security and operations, and the testnet and pilot programme. None has started.

Each page separates the working design from the prototype’s current implementation and its remaining work. “Exists in code” does not mean “complete,” “integrated,” or “safe for real funds.” The working rules are still subject to review and formal adoption.

Start with [What is ABSL?](../01-what-is-absl.md) if you want the plain-language explanation first. For a compact system-wide view, see [Architecture and implementation status](../architecture-and-status.md).
