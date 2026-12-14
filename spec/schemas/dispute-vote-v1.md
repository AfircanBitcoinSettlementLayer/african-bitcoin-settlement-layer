# Block 5 ballot records (draft v1)

**Status:** Rust encoding/BIP340 signing, deterministic panel-selection helpers, working 70%-of-seats quorum arithmetic, routing helper, and self-generated draft vectors are implemented. The records and draw rules are not frozen or independently reproduced. Rulebook §9.6 contains the working routing/quorum policy; independent reproduction, formal adoption, alternate scheduling, and arbitration service are not implemented.

These records are private case data. Do not publish them on the public capacity ledger. Store and deliver them through the case's authenticated access-controlled channel.

## `ABSL-DVCMT/1`

Fixed length: 305 bytes. Big-endian integers.

| Field | Bytes |
|---|---:|
| tag | 16 |
| chain genesis hash | 32 |
| pool ID | 32 |
| case ID | 32 |
| order ID | 32 |
| frozen panel commitment | 32 |
| vote round | 1 |
| voter x-only public key | 32 |
| ballot commitment | 32 |
| BIP340 signature | 64 |

The signature covers every preceding field with the `ABSL/DVCMT/1/sign` domain. The ballot commitment is SHA-256 over the `ABSL/DVBALLOT/1/hash` domain followed by chain genesis hash, pool ID, case ID, order ID, panel commitment, round, outcome, 32-byte salt, fixed-point weight, and voter key.

## `ABSL-DVRVL/1`

Fixed length: 310 bytes. Big-endian integers.

| Field | Bytes |
|---|---:|
| tag | 16 |
| chain genesis hash | 32 |
| pool ID | 32 |
| case ID | 32 |
| order ID | 32 |
| frozen panel commitment | 32 |
| vote round | 1 |
| outcome (`1=default`, `2=dismiss`, `3=cure`, `4=frivolous`) | 1 |
| salt | 32 |
| fixed-point vote weight in millionths | 4 |
| voter x-only public key | 32 |
| BIP340 signature | 64 |

The reveal signature covers every preceding field with the `ABSL/DVRVL/1/sign` domain. A verifier must match the reveal to the same voter's prior commit and check the ballot commitment. It must independently recompute the voter's weight from the frozen roster; the signed weight is not authority to choose one's own voting power. Duplicate commits/reveals, round deadlines, panel membership, affiliation exclusions, and panel commitments are service-level checks and are not enforced by this record decoder.

The commit/reveal encoding is a draft. It cannot authorize a payout until panel-selection, case storage, idempotency, threshold/quorum policy, signed decision records, and Bitcoin transaction execution are implemented and reviewed.

## Panel selection and frozen snapshot commitment (engine helper)

The Block 5 engine derives a draw seed from the chain, pool, case, order,
evidence root, filing block height, the first block after filing, and that
block's hash. The case service must wait until six additional blocks have
confirmed before using the anchor. Seed derivation is SHA-256 of the exact
`ABSL/JURY-DRAW-SEED/1\0` bytes followed by the fixed-width fields listed in
the Rulebook. Candidate ranking is SHA-256 of the exact
`ABSL/JURY-DRAW/1\0` bytes, draw seed, and voter's x-only public key. Rankings
are sorted lexicographically, with the public key as a deterministic tie
breaker. Provider and wallet seats are drawn separately to meet the selected
panel's seat counts. The original panel's keys are excluded from the appeal
draw. Inactive, suspended, unseasoned, party-controlled, related-case,
unadmitted-wallet, or zero-collateral-provider candidates are rejected. A
corridor competitor is excluded when enough other eligible candidates can
fill the required seats.

The panel commitment is SHA-256 over the exact
`ABSL/PANEL-SNAPSHOT/1\0` domain bytes, chain/pool/case/order IDs, round, panel-kind
code, draw seed, and voter-key-sorted entries containing key, voter class,
collateral sats, and ownership-group ID. Ballots bind this digest. The
commitment detects later snapshot changes; it does not prove the membership
registry or collateral claims are honest. The engine validates anchor-height
arithmetic but relies on the chain adapter to supply a verified block hash and
tip height.

The working quorum and routing tree are specified in Rulebook §9.6. Quorum is
70% of the original frozen voting seats, rounded up by integer arithmetic.
The engine checks this value directly. Routing uses claim value, network tier,
and eligible provider/wallet counts, and may return a full bench, fixed panel,
or independent arbitrators. The small-claim panel is retained as a legacy
calculation fixture and is not routed. These working rules require formal
Rulebook adoption and a Block 6 service before they may govern real cases.

Draft fixtures are in [`../vectors/dispute-v1/`](../vectors/dispute-v1/). They
are generated from test-only keys and must be independently reproduced before
the encoding/draw rules are called interoperable.

## Dispute jury weights (engine policy)

These are case-jury weights, not governance-chamber weights. The standard
panel is 5 providers plus up to 2 admitted wallets; the appeal panel is 8
providers plus up to 3 wallets. Wallets need no collateral. Wallet class share
is calculated from the actual seated count and capped at 30%; wallet seats
divide that share equally. Providers receive the remainder and divide it by
integer square-root collateral weight. A single provider beneficial-ownership
group is capped at 20% of total panel weight. The frozen roster supplies
collateral and ownership group IDs, and the engine recomputes each reveal's
fixed-point weight.

A first-instance default requires at least 67% of revealed weight and yes
votes from more than half of the original seats. A provider-only default
requires 75% of revealed weight plus that seat majority. Two or more revealed
wallets require at least one wallet yes; revealed wallet dissent routes the
otherwise qualifying default to a fresh 11-seat appeal. One revealed wallet
dissent also routes to that appeal. With zero wallet reveals, a 24-hour review
window permits the claimant, provider, or a qualified wallet to request a
fresh panel before payout. Dismissal, cure, and frivolous findings require
strictly more than half of revealed weight. Appeals require the 70%-of-seats
quorum and 67% of revealed weight to overturn. The Block 6 service must enforce
these provisional/finality gates; the engine alone cannot prevent bypass.
