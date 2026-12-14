# Block 5 — Dispute rules and voting

**Status: The Rust calculation, selection and signed-ballot components are implemented and locally tested. The working rules still need formal adoption and an authenticated case service; no Block 5 result can move Bitcoin.**

## What Block 5 is for

Block 5 defines how a valid appeal is evaluated: when a claim may be filed, how an exact-sats award is calculated, who may vote, how voting weight is counted, and what thresholds a result must meet. It is the rule engine for a case, not the case service and not the Bitcoin payout system.

The normal order remains fully reserved while disputed. The special pro-rata claims allocator in the engine is a contingency calculation for a catastrophic aggregate shortfall; it does not replace the ordinary rule that each accepted order must fit in full when it is opened.

## Claim amount and timing

**Open conflict.** Block 4 closes an order 30 minutes after `FIAT_PAID` if no appeal arrives, while the dispute calculation described next still allows a much longer filing period. The agreed direction is a single appeal window; the longer filing rule below is still in the prototype and is to be retired.

The working claim window is calculated from the latest of the delivery deadline, the provider’s delivery-status observation and the payer’s notice, with a 72-hour filing period and an absolute cap of five days after the delivery deadline. For a default, the working exact-sats formula is based on the undelivered local value as a proportion of the agreed local amount, multiplied by the original sats principal, rounded up and capped at the original principal; confirmed sats refunds are deducted. No BTC price or fiat conversion changes the principal after the trade.

For example, if a 10,000-sat order covered 100 units of local value and the panel finds that 25 units were undelivered, the working formula gives 2,500 sats before subtracting any confirmed sats refund. The panel decides the factual inputs; the engine only calculates from them.

## Who votes and how

Provider and wallet voters have separate roles. Wallets may qualify without posting collateral. In the working panel design, standard panels have five provider seats and up to two wallet seats; appeals have eight provider seats and up to three wallet seats. Small claims currently use the standard route; the 4-provider/1-wallet small panel is a legacy calculation fixture, not the active route. Before the wallet voting tier is available, the full eligible provider bench is used and wallets can only observe or use the specified review mechanism.

Wallet voting weight comes from the wallet seat share, split equally between wallets. Provider weight uses the square root of the provider’s eligible collateral, with a 20% cap per beneficial-ownership group. This is dispute weighting; the separate 70/30 class split discussed for governance is not substituted into jury voting.

The working quorum is 70% of the originally seated members revealing a vote, rounded up using integer arithmetic; alternates do not change the original seat count. A default needs at least 67% of revealed weight and yes votes from more than half the original seats. A dismissal, cure or frivolous finding needs strictly more than half the revealed weight. A provider-only default instead needs at least 75% of revealed weight and opens a 24-hour review window. If at least two wallet seats reveal, a default also needs one wallet yes. A dissent from the only revealed wallet, or dissent from all revealed wallet seats, sends the result to a fresh appeal panel before payout. If no wallet reveals, the provider-only rule applies. If quorum fails, the working process allows one redraw and then independent arbitrators; no-quorum is never itself a default. If the arbitrators also cannot reach quorum, the case becomes `CANNOT_PROCEED`, remains unresolved and keeps its exposure encumbered.

The working router sends a claim of 0.25 BTC or more to the full eligible bench. Before the wallet-voting membership tier is active, at least seven eligible providers are needed for the provider full bench; if the required bench cannot be formed, the route goes to independent arbitrators. With the wallet tier active, normal cases use the standard panel when enough eligible providers are available; appeals use a fresh appeal panel. The working panel draw excludes the trade parties and conflicted or otherwise ineligible members, commits the frozen roster, and uses the first Bitcoin block after filing as its entropy anchor after six confirmations. The small-claim panel remains parked. These are working engine rules; the case service does not yet schedule and enforce the full route.

The agreed working timeline allows 48 hours for evidence, up to about one hour to draw a panel, 24 hours for vote commitments and 12 hours for reveals. If quorum fails, there is one redraw with another draw wait and a 36-hour vote window. After that, three independent arbitrators decide; a fourth is an alternate, there is a 12-hour challenge-for-cause period, and the decision period is 72 hours. All three arbitrators must reveal and two yes votes are required for a default. The worst-case path is about 206 hours (8.6 days), within the 14-day active-dispute limit. The service that must enforce these clocks and actually appoint the panels is not complete.

Ballots use signed commit and reveal records bound to the case, order, pool, voting round and frozen panel commitment. The panel-selection helper uses a Bitcoin block anchor with six confirmations and commits the chosen roster so a changed roster changes the digest.

## What exists today

Rust code calculates the award, derives weights, checks quorum and tally thresholds, selects candidate panels deterministically, creates frozen-panel commitments and verifies signed ballot commit/reveal records. Local tests cover exact-sats arithmetic, malformed/tampered ballots, panel selection, wallet safeguards and exposure-retention conditions.

## What remains open

The engine consumes member eligibility, identities, ownership groups, collateral snapshots and evidence supplied by its caller. It cannot prove those inputs are true or stop a service from bypassing it. The full case registry, authenticated roles, panel scheduling, alternates, notices, authoritative clocks, arbitration process, appeal workflow and final decision service belong to Block 6. The working rulebook also needs formal adoption and independent TypeScript reproduction.

## Boundary

A tally is not a Bitcoin instruction. A signed panel record proves what was recorded under specified keys; it does not prove the underlying fiat facts. Only a final, verified Block 6 outcome may create an eligible payout obligation, and the exact spend still has to pass Block 7 checks.
