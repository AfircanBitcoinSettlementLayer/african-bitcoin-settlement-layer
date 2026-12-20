# Block 4 — Paid orders and the appeal window

**Status: Signed lifecycle records, durable event handling, and the selected 30-minute no-appeal release flow are implemented in the sequencer prototype. The sequencer is still a trusted single service, and `FIAT_PAID` is provider testimony.**

## What Block 4 is for

Once a customer has paid and the provider says the fiat or agreed local value was delivered, the system must record what happens next. In particular, capacity cannot be released just because a provider’s database says an order is finished. The order needs an auditable lifecycle event, and the customer needs a defined time to appeal.

## The working lifecycle

1. The provider signs a `FIAT_PAID` action for the order.
2. The sequencer checks the actor authorization and appends a signed lifecycle event to the order’s history.
3. The **30-minute appeal clock starts at the sequencer’s append time**, not at a timestamp chosen by the provider.
4. If the payer submits a valid appeal within the window, the sequencer appends it and moves the order to disputed exposure. The full principal remains encumbered while Block 6 handles the case.
5. If no appeal is recorded before the deadline, the sequencer appends a terminal no-appeal release. Only then can the capacity be reused.
6. If the provider never reports at all, the payer may appeal once 55 minutes have passed since the order was accepted. That path does not close, and after it is used the provider can no longer report `FIAT_PAID` for that order.

An appeal does not mean the customer automatically wins. It means the amount stays accounted for while the evidence and dispute rules are applied. Likewise, the release timer does not resolve an appealed order.

## Example

A 15,000-sat order is active. At 10:00 the provider signs a report that it delivered the agreed local payment. The event reaches the sequencer and is appended at 10:02. The 30-minute window ends at 10:32, based on the append time. If the wallet’s signed appeal is appended at 10:25, the 15,000 sats remain in disputed exposure. If no appeal is recorded by the deadline, the sequencer can append the release event and make that capacity available again.

## What exists today

The protocol has signed lifecycle action and event formats. The sequencer stores hash-linked events, replays them after restart, checks authorization and deadlines, and enforces the no-appeal release sequence. Tests cover appeal retention, release timing and capacity reuse. A 30-minute interval is part of the working design; it was set in December 2026 and replaced an earlier 15-minute value.

## What remains open

If the provider never reports `FIAT_PAID`, the sequencer does not know the order’s private delivery deadline, so it applies one public limit: the payer cannot appeal until 55 minutes after the order was accepted (the longest invoice lifetime, 10 minutes, plus the longest 45-minute delivery window). The sequencer also cannot tell whether the payer actually paid; that question is left to the dispute case. The first version relies on one sequencer operator to append the authoritative event history. Production authentication, TLS, notification delivery, clock operations, service recovery, and end-to-end connection to the provider and wallet apps remain open. A failed or unreachable sequencer must not silently release capacity.

## Important evidence limit

`FIAT_PAID` means the provider signed a statement that fiat delivery happened. It is not an independent bank, mobile-money, or customer-side proof. Block 4 records the report and provides an appeal window; Block 5 supplies dispute calculation and voting rules; Block 6 must operate the case; and Block 7 handles any Bitcoin payout. A database timer or HTTP response alone is not enough to close a disputed obligation.
