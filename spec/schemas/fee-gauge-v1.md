# Fee gauge v1 (working draft)

**Status:** working-draft rule implemented in Rust on 2026-12-14. Not ratified, not for real funds. The reading has been tested against mock nodes only, never a live Bitcoin Core node.

**Why it exists.** A refund is a Bitcoin transaction, and its miner fee is paid from the fee reserve `F_res`, a slice of the provider's own collateral set aside at pool registration. The payer's refund is never reduced by fees. Fees move, so a reserve that was enough yesterday may not be enough today. The gauge compares the reserve with what refunds would cost right now and stops a pool taking new orders when the reserve would fall short.

## 1. Payout rounds and size model

Refunds are paid in rounds. Every refund that becomes final in the same 144-block quiet period before a committee payout goes into one transaction, up to 500 refunds. The quiet period already exists, so combining adds no delay for a payer. This rule was agreed on 2026-12-14; the payout path that will apply it is not built yet (work order G5).

A committee payout spends one collateral output through a script path signed by six of nine keys, pays each refund, and returns the rest to a successor output.

```text
fixed part          = 330 vbytes   # input with 6-of-9 witness, successor output, envelope
per refund          =  43 vbytes   # the largest standard refund output
refunds per tx      = 500
minimum payout txs  =   2          # disputes do not always become final in the same round
```

The fixed part is an upper bound. A test builds every compiled leaf of the C, E and F collateral outputs and measures a spend with six 65-byte signatures; the largest is 314 vbytes. The test fails if a measured spend exceeds the model. 500 refunds take about 21,800 vbytes, inside the 100,000-vbyte standard transaction limit.

## 2. Requirement

The reserve must always be able to pay for every open order at the agreed ceiling of 100 sat/vB. When fees are high, twice the observed feerate is used instead, which leaves room for one fee bump.

```text
transactions = max(ceil(open_orders / 500), 2)
vbytes       = transactions * 330 + open_orders * 43
required     = vbytes * max(100, 2 * observed_feerate)
```

`open_orders` counts every order in the pool that is queued, accepted and open, reported paid, or under appeal. With nothing open, nothing is required.

| Open orders | Reserve required while fees are at or below 50 sat/vB |
|---|---|
| 1 | 70,300 sats |
| 10 | 109,000 sats |
| 100 | 496,000 sats |

Each further open order adds 4,300 sats, and the two-transaction floor is 66,000 sats. This is collateral the provider locks and reuses as orders close; nobody pays it as a fee.

## 3. Reading

The collateral monitor reads the median feerate of each of the last 6 blocks from both of its Bitcoin Core nodes (`getblockstats`, 50th percentile). The reading is the highest of those medians across both nodes, and never below 1 sat/vB. If either node fails to answer, no reading is stored. The reading is stored per chain with the time it was taken.

## 4. Gauge states

| State | Meaning | New orders |
|---|---|---|
| `not_observed` | no reading has ever been stored for this chain | admitted; the reserve is not being checked |
| `sufficient` | `required <= F_res`, at the ceiling and at the last reading | admitted while that stays true with the new order counted |
| `short` | `required > F_res` | refused |
| `stale` | the last reading is more than 3,600 seconds old | refused |

A new intent is refused when the reserve could not refund every open order plus the new one. Orders already queued or open are never affected by the gauge. `GET /v1/pools/{pool_id}/status` reports the state, the feerate, when it was read, and the required reserve; a pool whose gauge is `short` or `stale` is not reported as covered.

## What it proves and what it does not

It shows that, by this sequencer's count and its nodes' last reading, the registered reserve would pay for refunding every open order in combined payouts at up to 100 sat/vB. It cannot predict a fee spike between the reading and a later payout, and it does not top up the reserve: a pool that is short stays short until orders close, fees fall, or the provider registers more collateral.

## Open items

- **Small orders are costly to back.** At the ceiling each open order ties up 4,300 sats of reserve whatever its size, so a pool that serves only 5,000-sat orders needs a reserve close to the value it has open. That is the price of protecting small orders the same way as large ones.
- **The ceiling applies only once the gauge is running.** A pool is not yet refused at registration for having too small a reserve.
- **`not_observed` admits orders.** A sequencer whose monitor has no configured pools never stores a reading, so the gauge never starts. A production profile should refuse instead.
- The reading is not signed and is taken by the sequencer's own nodes.
- The live `getblockstats` call is untested against a real node.
