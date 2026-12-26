# ABSL status: what is done and what is left

**Last updated:** 26 December 2026.

This page is the short answer. It is updated whenever a piece is finished. Where an older page in this repository says something different, this page is the newer one.

ABSL is a prototype. It has not been audited, it runs only on Signet, Bitcoin's test network, and it must not hold real funds.

## How to read "done"

Each finished piece is marked by how far it has been proven:

- **Signet**: run end to end against two real Bitcoin Core nodes on a private Signet, with the real sequencer daemon. Both nodes checked every script and signature.
- **Tests**: covered by the automated tests (`cargo test --workspace`, 317 tests), which use mock nodes.

Neither means safe for real money.

## Done

| Piece | What it does | Proven |
|---|---|---|
| Orders and the open ledger | A payer's signed order is queued, checked against the pool's collateral and accepted in a signed one-minute block. Every order is backed in full. | Signet |
| Paid orders and appeals | The provider reports the fiat as paid, the payer has 30 minutes to appeal, and an appealed order stays reserved. A silent provider can be appealed too. | Signet |
| Staged committees | Stage 1: four providers, three key holders, two sign, pool of exactly 1,000,000 sats. Stage 2: six providers, five key holders, four sign, pool of exactly 2,000,000 sats. Stage 3: ten providers, nine key holders, six sign. | Signet, stages 1, 2 and 3 (stage 3 on 20 December 2026) |
| Judging | Stage 1: the key holders judge. Stage 2: three registered payers are drawn by lot from a block mined after the appeal, and two decide. Stage 3: five are drawn, and three decide. A refund is always the full amount; there is no partial refund. | Signet |
| Public judge lists | Who can be drawn is fixed and published before the draw block exists, and anyone can repeat the draw. | Signet |
| The provider must sign | The pool's lock has no path for the key holders alone: every refund and top-up needs the provider's signature as well as the key holders' threshold. The old exit states E and F, which had such a path, are removed from the code. | Signet, stage 1 (18 December 2026) |
| Notes | A pool is held as twenty equal notes. Each order gets its own, with room for its refund's fee at 100 sat/vB; an order the free notes cannot cover waits. | Signet, stage 1 (18 December 2026); notes running out in tests |
| Refunds signed in advance | Before the payer is shown an invoice, the provider signs the order's refund at 2, 15 and 100 sat/vB, to the address the payer committed to. The key holders can only complete one of those: the exact amount, to that payer, from that order's notes. | Signet, stage 1 (18 December 2026) |
| Refunds | A decided refund waits a 144-block round, then the cheapest refund signed in advance that covers the fee rate goes out; the key holders complete it, the daemon broadcasts it and closes the order after six confirmations. Refunds of one pool are paid one after another. | Signet, stage 1 (18 December 2026); several refunds in a row in tests |
| Successor pools | What is left after a refund is registered as the pool. | Signet |
| Short pools and the floor | After a refund the pool keeps taking orders with a smaller limit. Below half its stage size it takes no new orders, and still pays what it owes. | Short pool on Signet; the floor in tests |
| Provider top-up | The provider may bring a short note back to full, and replace notes refunds used up, with its own coins, signed by it and the key holders. It is never forced. | Signet, stage 1 (18 December 2026) |
| Refund first | A refund always goes ahead of a top-up. No top-up can start or be broadcast while a decided refund waits. | Tests |
| Collateral monitor | The daemon rechecks every pool on both nodes. A check that could not finish pauses the pool; a check that saw something wrong halts it. | Signet |
| Operator command | `abslctl register-pool` opens a pool on the running daemon with no restart. | Signet |
| Record checker | `abslctl check-pool` replays a pool's whole public record with no key and no trust in the daemon. | Signet |
| Signed heads | The sequencer signs where each pool's record stands. The pool's key holders countersign and keep it, so a second record or hidden entries can be proven (`abslctl witness-head`, `abslctl prove-fault`). | Signet |
| Proof of payment | The service reads the Lightning invoice itself and refuses one that does not match the signed Terms. A payer proves the sats were paid by showing the invoice's preimage; a wrong one is refused. | Signet, with the run playing the provider's Lightning node; the invoice reader is tested against invoices from the BOLT11 specification |
| Payment rails | A provider signs and publishes the rails it pays out on, each with the proof it will show the judges. An order can only use a listed rail, and keeps the proof it was accepted under. | Signet, stage 1 (18 December 2026) |
| Evidence windows by rail group | Rails fall into two groups by the proof they carry: mobile money (and billers) gives each side 12 hours to file its statement, a bank 48 hours. A side that asked its operator or bank for the statement and has not got it files a signed note (`ABSL-STMT-DELAY/1`) and gets 12 hours more, once, in the first round; if the statement never comes, it still loses. | Signet, stage 1 (20 December 2026) |
| Evidence and the two clocks | Each side files its statement sealed to the drawn judges; only they can open it, and the public record keeps its hash. Votes wait until both sides have filed or 12 hours have passed. A side that files nothing while the other files cannot win. | Signet, stage 1 (18 December 2026) |
| A provider leaving | The provider asks to leave; the pool takes no new orders; payers have 3 weeks to appeal; then, with nothing open, the provider and the key holders sign all its notes back to it in one transaction. | Signet, stage 1 (18 December 2026) |
| The 6-month door | If the key holders refuse the release, the provider (or its backup key) can take each note alone about 6 months (26,280 blocks) after it was made. The key holders have no such path. | Tests |
| Renewing notes | The provider and the key holders sign one transaction that makes every free note again at the pool's script, so its six months start over; the fee comes from one note. Notes held by an open order wait for the next renewal. Notes are due about every 4 months, and a note about 5 months old is not given to new orders. | Signet, stage 1 (18 December 2026) |
| Renewal reminder | Pool status shows when the notes are due (about 4 months), when they stop backing orders (about 5) and when the provider's door opens (about 6). The daemon logs a daily reminder for each pool that is due, and `abslctl notes` exits 2 or 3 so a scheduled job can alert the provider. | Signet, stage 1 (20 December 2026) |
| Provider commands | `abslctl pool-entry` builds a pool's entry file from the provider's keys and its funding transaction. `abslctl renew` and `sign-renewal` renew notes; `abslctl top-up`, `top-up-finish` and `sign-top-up` top a pool up. Each command rebuilds the pool's script from the entry file, checks the transaction and recomputes what it signs, so it never signs what the service merely hands over. | Signet, stage 1 (20 December 2026) |
| Invoice lifetime | An invoice may stay payable for up to 10 minutes, as the provider sets it in the signed Terms. A payer may appeal a silent provider 55 minutes after the order was accepted. | Signet, stage 1 (20 December 2026) |
| A sequencer caught cheating | Two heads one sequencer key signed that cannot both be true are a proof (`ABSL-FAULT/1`, `abslctl prove-fault --out`). Shown to the service (`abslctl report-fault`), it freezes that key: no new orders, no new pools. Refunds the provider signed in advance, judging, renewals and exits go on, it signs no more heads, and key holders countersign nothing more for it. | Signet, stages 1 and 3 (20 December 2026) |
| A new sequencer key | Once a pool has nothing open, its key holders, as many as its collateral needs, each sign an approval of a new key (`ABSL-HANDOVER/1`, `abslctl sign-handover`). The frozen service then does nothing more for the pool (`abslctl hand-over`); a new service with the new key takes the pool on with the same approvals (`abslctl register-pool --handover-*`) after checking the collateral on both nodes. No coin moves: the sequencer key is not in the collateral's script. | Signet, stages 1 and 3 (20 December 2026) |
| Watchdog | `abslctl watch` raises an alarm when the service does not answer, its one-minute block timer or its Bitcoin timer stops, or its key is frozen. It can run a command on an alarm, and `--once` exits 4 for a scheduled job. The service shows its timers at `GET /v1/sequencer`. | Signet, stages 1 and 3 (20 December 2026) |
| Standby sequencers | A pool's entry names standby sequencers (`standbys`). A standby (`ABSL_STANDBY_FILE`) copies the active service's public record for the pool. When the active service is silent for the pool's silence (ten minutes; `ABSL_TAKEOVER_SILENCE_SECS`), the standby asks the key holders. Each key holder's own watch (`abslctl keyholder-watch`) checks the active service itself and signs a confirmation (`ABSL-TAKEOVER/1`) only if it too saw that silence, from the same last head, for one standby per pool. With as many as the collateral needs, the standby registers the pool's free notes under its key and carries it on. The silent service, back again, learns it from its standby and does nothing more for the pool. | Signet, stages 1 and 3 (24 December 2026) |
| Orders open at a silent sequencer | While the active service runs, each standby copies, from a route only the pool's standbys may read (`GET /v1/pools/{pool}/carry`, signed `ABSL-CARRYREAD/1`), what it needs to finish the pool's open orders safely: the public record, the notes each order holds, the refunds signed in advance, the appeal and judging state, the payer's wallet key and whether the payer accepted the offer. Not the invoice, the Terms, the offer or anything that identifies the payer. At the takeover it checks that its copy ends at the head the key holders named, then finishes those orders under its own key: the old pool takes no new orders there, events up to that head stay the old key's, every event after is the standby's, and it watches the orders' notes on both nodes. `abslctl check-pool` switches keys where the key holders' confirmations say. | Signet, stages 1 and 3 (26 December 2026) |
| Key holders sign each block | For a pool with key holders the service proposes each block (`GET /v1/pools/{pool}/proposal`) and it counts only when as many key holders as the collateral needs have signed it (`ABSL-BLOCKSIGN/1`): two of three at stage 1, four of five at stage 2, six of nine at stage 3. Until then no order in it is accepted and no next block is made; a proposal nobody completes is made again after a minute. Each key holder's `abslctl sign-blocks` signs only a block that follows the block before it and answers every order it saw waiting for more than two minutes: orders in the service's waiting list (`GET /v1/pools/{pool}/waiting`), and orders a payer sent it directly (`--listen`, `POST /v1/waiting`), which it hands to the service. An order the free notes cannot cover is refused in a block after 90 seconds instead of waiting unanswered. `abslctl check-pool` verifies the signatures on every block. | Signet, stages 1 and 3 (26 December 2026) |
| Order events pinned by the key holders | Each key holder's block signature also pins the pool's order events up to that block (their count and the last hash), so when the fiat was reported paid, when a payer appealed and when collateral was freed are fixed by the key holders, not the sequencer alone. When events happen and no order waits, the block is empty and pins them. A key holder signs only if each new event is dated within 150 seconds of when it sees it, and if no appeal it holds is missing from the record or overridden by a release. A payer whose appeal the service does not record sends it to a key holder (`POST /v1/appeals`), who hands it on. `abslctl check-pool` checks the pinned events against the record. | Signet, stages 1 and 3 (26 December 2026) |
| TLS and request limits | With `ABSL_TLS_CERT_FILE` and `ABSL_TLS_KEY_FILE` the service answers only over TLS; a service that listens beyond its own machine must. Every client (abslctl, standbys, key holders' signers and watches) reaches it at `https://host:port` and trusts the certificate named by `ABSL_TLS_CA_FILE`, or the public roots. Each client address may make 600 changing requests a minute (`ABSL_RATE_LIMIT_PER_MINUTE`), and no body may exceed one MiB. Who may do what is decided by signatures: every changing request is a record signed by the operator, provider, payer, judge or key holder it speaks for, and the private routes (relay, open orders) need the reader's signature. | Signet, stages 1 and 3, the standby over TLS (26 December 2026) |
| Stuck transactions | A refund that no block takes within an hour (`ABSL_FEE_BUMP_AFTER_SECS`) is replaced by the order's next refund the provider signed in advance: 2, then 15, then 100 sat/vB. A renewal or a provider's release is put out again at twice its fee rate or more, from the pool's notes. The key holders (and for a renewal or release the provider) sign the new one. The one it replaced is kept: if a block takes it after all, it stands. A top-up or a move is paid for by the provider's own coins, and the provider speeds a stuck one up by spending its change at a high fee. | Signet, stages 1 and 3 (26 December 2026) |
| Reorgs | The service remembers the last blocks it saw. When one leaves the chain, for an hour (`ABSL_REORG_GRACE_SECS`) collateral that lost confirmations only pauses its pool instead of halting it, and every collateral transaction sent in the last two days goes to the nodes again, so the next blocks take it. Collateral spent by something else still halts the pool. | Signet, stages 1 and 3 (26 December 2026) |
| Moving up a stage, or to new key holders | A move is a way of leaving: the provider asks to leave, payers have the same window, nothing may be open. Then, instead of paying itself, the provider moves every note, with coins of its own, to twenty full notes under the new key holders' script in one transaction (`POST /v1/pools/{pool}/exit/move`). The old key holders and the provider sign the notes; the provider signs its coins (`/exit/move/witnesses`). Six blocks deep, the old pool is closed and the new notes are registered as a new pool with the new key holders' seats, like any other, linked to the old one (`moved_from_pool_id`, `moved_to_pool_id`). The coins never leave a lock held by key holders. A pool never moves down a stage. | Signet, stage 1 to stage 2 (26 December 2026) |
| Locked keys | Every key a program uses is kept in a file locked with a passphrase (`ABSL-KEY/1`, Argon2id and XChaCha20-Poly1305); a key in the clear is refused outside tests. `abslctl key new`, `lock`, `show`. | Signet, stage 1 (18 December 2026) |
| Payer rules | Payer registration, a limit per business (all of a business's keys share one quarter of the pool), and a provider's own block list. | Tests |
| Fee gauge | New orders are limited to what the fee reserve can refund at the fee rate the nodes report. | Signet |

How to repeat the Signet runs: [`docs/ABSL_SIGNET_LIVE_RUN.md`](docs/ABSL_SIGNET_LIVE_RUN.md).

## Left

In the order they are planned.

### Agreed, not built yet

Written up in [`docs/ABSL_DESIGN_NOTES_2026-12-16.md`](docs/ABSL_DESIGN_NOTES_2026-12-16.md):

- **Splitting keys** into shares held by different people: an option for later, not required.

### Next

1. **Blocks 5 and 6: disputes and cases.**

### Known gaps in what is built

- **Judge lists:** a sequencer could leave a payer off the list. Each payer can look for its own key; nobody else can prove the list is complete.
- **Heads:** votes and open draws are not in a head, and a countersignature carries no time of its own.
- **The checker does not talk to Bitcoin.** It does not confirm that the collateral exists, that a draw value is a real block, or that a refund is confirmed.
- **Fees:** a stuck top-up or move is sped up only by the provider spending its change; the service does not do it. A refund already at 100 sat/vB cannot go higher.
- **Reorgs** deeper than the two dozen blocks the service remembers are not seen as reorgs; a pool whose collateral is still short after the hour is halted.
- **A move** keeps the exit window, so moving up a stage takes three weeks; and the new pool keeps nothing of the old one's history but the link.

### Not started

- **Lightning.** Invoices are read and a payment can be proven by its preimage, but no real Lightning node is connected: in the runs, the run itself plays the provider's node. The LNURL verify call is not built.
- **Security of the service, the rest.** TLS and request limits are built; there are no backups yet. Keys are locked with a passphrase, but the passphrase is given to the program in a file or the environment.
- **A second implementation.** An independent verifier and SDK for wallets and providers.
- **The rulebook.** The written rules have to be rewritten to match what is built, including the removal of partial refunds.
- **An outside audit,** then a capped pilot. No real funds before both.

## What ABSL cannot prove

Whatever is built, some things stay outside it. ABSL cannot see whether fiat was delivered; it can only make a provider's collateral answer for it when judges rule against the provider. A signed record does not make collateral real: only the Bitcoin nodes show that.
