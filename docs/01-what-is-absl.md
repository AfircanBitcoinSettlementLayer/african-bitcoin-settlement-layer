# What is ABSL?

ABSL means **African Bitcoin Settlement Layer**. It is an early-stage project exploring a shared way for businesses that pay in Bitcoin and local providers to handle a trade with clearer records and capacity checks.

## Who takes part

A **provider** is a local business that holds Bitcoin collateral and pays out local money or a service. A **payer** is any business that sends sats to a provider and names who should receive the payout: a Bitcoin wallet, an NGO, a betting company, a remittance or payroll platform, or another provider that wants to pay out in a country it does not serve. Ordinary users reach ABSL through one of these businesses. Every payer uses the same role and the same order path, and a payer must be registered before it can open an order.

If a provider fails to deliver, ABSL is intended to refund the payer in sats. The payer remains responsible to its own users.

## The idea in everyday terms

Imagine a payer wants to pay a provider with Bitcoin over Lightning so that someone receives local money or an agreed service. Before the customer pays, ABSL is intended to record the order and check that the provider’s pool has enough available capacity to accept it. The provider then creates an invoice for that accepted order. The provider also signs exactly what it will deliver: the local amount, currency, payment rail, delivery deadline and a hidden reference to the recipient. The payer accepts that promise before paying. ABSL is intended to deliver the invoice to the payer, record the order’s progress, and provide a defined process if the payer says the provider did not deliver.

The central capacity idea is simple: an order uses its full sats amount. If the pool cannot cover the whole order under the limits, the order should be rejected. A provider should not be able to accept two orders that both rely on the same available capacity.

## What ABSL is meant to add

A discovery service can help a wallet or provider find another participant and view an offer. ABSL is intended to add order-specific steps after discovery: a signed request, a capacity decision, a provider invoice bound to that accepted order, a record of payment and delivery status, and a dispute process. Discovery and ABSL have different jobs; finding a provider does not itself reserve capacity or guarantee a settlement.

ABSL is designed around Bitcoin-denominated obligations. If an order protects 10,000 sats, the working principle is to calculate an eligible refund or default claim in sats from that agreed amount, rather than changing the claim because a fiat exchange rate moved. The exact rules and transaction paths are still being developed.

## The intended journey

```text
Find a provider
      ↓
Ask ABSL to accept an order
      ↓
Check the pool and reserve the full sats amount
      ↓
Provider creates invoice → ABSL checks and privately relays it
      ↓
Provider signs the delivery promise → payer accepts it
      ↓
Payer pays over Lightning → provider delivers local value
      ↓
Appeal window → close the order or handle a dispute
      ↓
If required, a reviewed Bitcoin spend path pays an eligible claim
```

This diagram describes the intended flow. The end-to-end flow is not yet implemented. In particular, production Lightning verification, authenticated private invoice delivery, the complete dispute service, and the reviewed Bitcoin payout and exit paths remain unfinished.

## What ABSL is not

ABSL is not itself a marketplace, a wallet, the Lightning Network, a bank, or a guarantee that fiat was delivered. Its first sequencer design is a shared service, so that service remains a trust and availability dependency. A provider’s signed statement that fiat was paid is evidence of what the provider asserts; it is not independent proof. Bitcoin Script can enforce only the conditions actually encoded in a transaction and output.

## Project status

The project has Rust protocol and service prototypes, with local tests for selected records, capacity decisions, dispute calculations and Bitcoin-related checks. The code is in this repository; see the [codebase status](../CODEBASE.md). Those components are at different stages and are not joined into a complete safe service. ABSL is unaudited and not ready for real customer funds. See the [block series](blocks/README.md) for component-by-component details and limits. Of the ten planned blocks, seven have prototype code and three have not started.
