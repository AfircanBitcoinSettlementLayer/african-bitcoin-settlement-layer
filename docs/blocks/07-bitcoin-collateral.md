# Block 7 — Bitcoin collateral and spend paths

**Status: A Signet-only Script/descriptor and collateral-verification slice exists. Spend monitoring is wired to Bitcoin Core RPC, but legitimate transitions do not yet resume automatically. No real collateral spend has been exercised.**

## What Block 7 is for

Block 7 is the point where ABSL’s off-chain records meet Bitcoin transactions. It is intended to check that collateral outputs exist under the expected Bitcoin policy, then define how those outputs may be rolled over, exited, frozen or paid out. The amount shown in a database is not collateral protection by itself. Protection depends on a correctly built Bitcoin output and spend paths that remain usable when needed.

The working collateral states are:

- **C — active collateral:** backs new orders while the pool is operating.
- **E — exit-pending collateral:** entered through an approved exit transaction; new orders stop and an exit delay begins when E confirms.
- **F — frozen/recovery collateral:** used for the protected recovery process after a qualifying E-to-F freeze.

## What the working paths mean

The selected first profile uses nine committee keys with six required signatures, plus provider key `P` and backup provider key `Pb` in the specified paths. The compiler only accepts the defined Signet profile.

- C-to-E exit requires the relevant provider key plus six of nine committee signatures. This is a signature rule. Ordinary Bitcoin Script cannot force the transaction to create the desired E output, so independent transaction checks and signer review must verify the exact outputs.
- Cooperative changes and rollovers use the specified provider-plus-committee path. Committee-only P1/P2 paths are intended for final-default payouts from C/E after the quiet period, but the current code does not check a case decision or payout amount.
- E provider exit paths use 5,184 blocks for P and 5,040 blocks for Pb, measured from E confirmation. The compiled leaves exist; the exact transaction construction and lifecycle enforcement are not complete.
- E-to-F is the protective-freeze route while eligible disputes remain. The policy trigger depends on off-chain case/timing facts. The chosen transaction shape and signing controls are not fully built, and the freeze has to confirm before the applicable E exit delay matures.
- F1 committee payout/review has a 288-block CSV delay measured from F confirmation. The prototype builds and checks an F1 transaction shape: one input, exact claimant principal outputs sorted by order, a successor collateral output last, and the fee taken from the successor rather than claimant principal.
- F unilateral recovery leaves use 26,064 blocks for P and 25,920 blocks for Pb from F confirmation. The leaves compile, but their spending transaction paths remain incomplete.

The working quiet periods also include 144 blocks before committee-only P1/P2 signing, six blocks for rollover, and 144 blocks for reduction/release. These periods are protocol or signer rules unless they are encoded in a Bitcoin output; the 288-block F1 delay is the path selected for CSV enforcement. The fee reserve `F_res` is intended to cover the measured Bitcoin costs and fee-bump headroom for required transactions. Its value is not fixed yet; it must be derived from finalized transaction templates and fee policy, not guessed. `J_open` was removed as a separate fee.

CSV means Bitcoin’s relative block-delay rule. A compiled delay leaf is not enough on its own: the transaction must use the right version and sequence, contain valid witnesses, preserve required value and outputs, and be checked before signing. Off-chain rules such as a quiet period or a committee review are not Bitcoin-enforced unless encoded in the output.

## Collateral verification and monitoring

The Rust verifier rebuilds the C/E/F descriptors from the committed key profile, then asks two configured Bitcoin Core nodes for the Signet chain identity/tip and each collateral output. It checks the expected script, value, unspent status, minimum six confirmations and agreement between nodes. A shared SQLite registry prevents the same outpoint from being assigned to two pools and records verification results used by sequencer admission.

The sequencer now polls for mempool or confirmed spenders through Bitcoin Core’s `gettxspendingprevout` RPC, compares both nodes, stores the raw observation and halts new orders when it detects a spend or cannot safely verify status. The observer can identify outputs matching known C/E/F scripts as possible successor candidates. This is monitoring, not automatic approval.

## Current implementation and limits

There is code for the 6-of-9 Script profile, deterministic Taproot descriptors, the F1 payout shape, the cross-pool outpoint registry, a two-node verifier, and sequencer admission checks against the shared database. The fixed-spend signing policy permits `SIGHASH_DEFAULT` or `SIGHASH_ALL` and rejects signatures that leave outputs or other inputs uncontrolled; a complete PSBT signer is not built. Local tests use mock nodes. A local Bitcoin Core 31.1 Signet binary and RPC are configured outside the repository, but the node is still syncing; no live C/E/F spend has been tested. A second independently operated node is still required for the two-source check.

The monitor halts the pool after a spend. It does not yet validate every Taproot witness and exact transaction template, check a final Block 6 Decision Record, or create and authorize a signed successor registration. The current pool ID commits to its outpoint set, so changing the collateral output changes the registration identity. Until a safe successor-registration design is adopted and implemented, the system must not silently swap outputs and resume orders.

Other gaps include C-to-E/E-to-F transaction builders, all-path independent checkers, fee policy and reserve values, final-decision validation, PSBT signing, broadcasting, replacement and reorg recovery, independent descriptor implementation, live test-network spend exercises and an independent security review.

## Boundary

Bitcoin enforces only the script conditions actually spent. It cannot read ABSL’s case database, know whether fiat was delivered, decide who won a vote, or ensure a provider listed every claim. The rulebook, order ledger, dispute service, transaction checkers and signers must work together. Block 7 is not complete, audited or safe for real funds.
