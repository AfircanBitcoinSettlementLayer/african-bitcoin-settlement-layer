# Block 3 — Collateral capacity and the open ledger

**Status: The Rust capacity engine and a single-host shared sequencer prototype exist. Live collateral operation and the complete customer/provider integration remain unfinished.**

## What Block 3 is for

Block 3 is the normal-operation protection against accepting more orders than a provider’s collateral capacity allows. A provider’s Bitcoin collateral is assigned to a pool. Every order in that pool uses the same capacity book. A second pool needs a separate collateral set.

The full sats principal of every accepted order is counted as used capacity. It is not enough to reserve half and hope the other half is available later. If the complete amount does not fit, the order is rejected in full. This is the central capacity rule; it is separate from the exceptional claims-shortfall calculation, which is only for recovery if an extraordinary failure has already occurred.

## Capacity in simple terms

Let `C` be eligible collateral and `F_res` the Bitcoin transaction-cost reserve. The working formula is:

```text
NetBase = max(C - F_res, 0)
per-order maximum = floor(25% × NetBase)
protocol aggregate maximum = floor(50% × NetBase)
available = provider-selected cap - current outstanding exposure
```

The provider may choose a lower aggregate cap, never a higher one. Pending, open and disputed orders all count as exposure. An order is accepted only if its full amount fits the per-order limit, remaining provider cap and unencumbered collateral.

For illustration only, if verified collateral were 100,000 sats and the cost reserve 5,000 sats, `NetBase` would be 95,000 sats. One order could not exceed 23,750 sats, and the protocol aggregate ceiling would be 47,500 sats. If 20,000 sats were already outstanding, the remaining aggregate capacity would be at most 27,500 sats. The 5,000-sat reserve here is only an example; the actual reserve still needs to be calculated from approved transaction templates and fee policy.

## How the shared ledger works

Payer requests enter an ordered queue for one pool. The sequencer first checks that the request was signed by a registered payer that is not suspended; other requests never reach the queue. The operator can suspend a payer, which stops its new orders but leaves its existing orders and its right to appeal them. The prototype sequencer processes requests in sequence, adds each accepted full amount to exposure before evaluating the next request, and produces a signed pool block. For example, if 7,500 sats remain and two queued requests are 5,000 and 4,000 sats, the first can fit and the second is rejected in full. Requests cannot spend capacity already reserved by an earlier accepted request in the same batch.

The one-minute ABSL batch is not a Bitcoin block. It is a scheduling interval for the shared sequencer. The first version uses one sequencer and one SQLite database on one host. This gives one consistent ordering in that database, but it is a trusted coordinator, not a decentralized consensus network. A signed block can be checked and audited; the signature alone cannot stop the sequencer from censoring requests or creating a conflicting history elsewhere.

## What exists today

The pure Rust engine computes caps, exposure buckets and deterministic per-pool batch decisions. The SQLite sequencer stores queues, signed pool blocks, ancestry and pool heads with atomic commits. The wallet verifier can check several signed records. A Bitcoin Core collateral verifier rebuilds the expected C/E/F descriptor, checks Signet chain identity, script, unspent outputs and confirmations through two configured nodes, and records results in the same SQLite database used by sequencer admission. The global outpoint registry prevents the same Bitcoin output from being assigned to two pools in that database.

## What remains open

Payer admission currently relies on the sequencer’s own key, which adds to the trust placed in the sequencer. Admission criteria, a separate registrar, any bond or fee, and limits that stop one large payer from filling a pool are undecided. The shared sequencer is not fully integrated with the provider’s public order API or wallet app. Production authentication, TLS, multi-host consensus/recovery and secure pool registration are unfinished. The collateral verifier has not been exercised on a synced live Signet setup with two independently operated nodes. A public ledger improves visibility but does not prove completeness or prevent a dishonest sequencer from presenting conflicting branches.

## Boundary

Block 3 controls normal capacity admission against the ledger and the collateral verification record available to the prototype. The ledger cannot independently prove fiat delivery or judge disputed claims. If a payment is appealed, Block 4 must keep the amount encumbered until the dispute and any required Bitcoin payout are complete.
