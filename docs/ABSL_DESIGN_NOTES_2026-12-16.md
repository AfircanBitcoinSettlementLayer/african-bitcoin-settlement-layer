# Design notes, 16 December 2026: payment proof, evidence, and protecting the provider

**Status:** agreed in discussion. Section 1 is built (16 December 2026). In section 2, the payment rails, the sealed statements and the two clocks are built (18 December 2026). Section 3 is designed and built (18 December 2026): the new lock, the notes and the refunds signed in advance. Each item says whether it is decided or still open.

These notes cover three questions that the code does not answer today:

1. How does ABSL know the sats were paid?
2. How does a dispute about the fiat get decided on evidence?
3. What stops key holders from taking a provider's collateral?

## 1. Proof that the sats were paid

**Decided.**

- **Normal case: LNURL verify (LUD-21).** The payer's wallet asks the provider's LNURL for an invoice, pays it over Lightning, and reads the provider's verify link to see that it settled. This is the same pattern ChapSmart uses. When the provider's own link says "settled", that is the provider admitting it was paid, and its delivery clock starts.
- **Disputed case: the preimage.** The verify link is run by the provider, so "not settled" cannot be taken on its word. Every Lightning invoice carries a payment hash, and only the provider knows the secret (the preimage) that matches it. The secret leaves the provider only when it takes the payment, and the payer's wallet receives it. In a dispute the payer shows the preimage; anyone can hash it and compare it with the payment hash of the order's invoice. A match proves the provider was paid, with nobody's word needed.

**Built 2026-12-16.** The service now reads the invoice itself (`crates/absl-adapters/src/bolt11.rs`): the bech32 checksum, the payment hash, amount, times, and the node recovered from the invoice's signature. A provider's package is refused unless its invoice is a correctly signed Signet invoice that says what the signed Terms say. Anyone can hand in an order's preimage at `POST /v1/pools/{pool_id}/orders/{order_id}/payment-proof`; it is accepted only if it hashes to the order's payment hash, and it is then public at the same address. The decoder is tested against example invoices from the BOLT11 specification.

**Not built:** the LNURL verify call itself. ABSL does not yet ask a provider's verify link whether an invoice settled; a real Lightning node is still not connected, and in the test runs the run itself plays the node.

## 2. Evidence that the fiat was delivered

There is no preimage for mobile money. The collateral makes sure a refund can be paid; it does not show who is telling the truth. That is what the judges are for, and these rules say what they judge on.

**Decided.**

- **The provider lists its payment rails.** Each provider publishes the kinds of payout it accepts (for example M-Pesa). An order can only use a listed rail.
- **Each rail names its proof.** A rail is listed together with the proof it requires in a dispute. For M-Pesa that is the operator's record of the transfer: confirmation code, amount, number and time. A rail with no checkable record, such as cash in hand, cannot be listed.
- **Built 2026-12-18.** A provider signs its list of rails (`ABSL-RAILS/1`, `spec/schemas/provider-rails-v1.md`) and publishes it at `POST /v1/providers/{provider_key}/rails`; anyone can read it there. Each rail carries one of three proofs: the operator's statement (mobile money), the bank's statement, or the biller's receipt (a service such as an electricity token). There is no value for "no proof". A newer list replaces the older one and an old list cannot be replayed. The service refuses an order package whose offer names a rail that is not on the provider's current list in that currency, and each accepted order keeps the rail and proof it was made under; the judging route shows it as `rail.proof_required`.
- **Both sides hand in a full statement.** A screenshot of one message is easy to edit. So in a dispute:
  - the provider hands in the operator's full statement of its payouts for that day;
  - the payer hands in the receiver's statement for the same period. The receiver is usually the payer's customer, so the payer has to get it from them.
- **The judges match the statements against ABSL's own clock.** Every order has a signed time at which the provider reported the fiat as paid. Ten orders that day should show as ten payouts on the statement, with the same amounts and times close together. A transfer also leaves a mark on both sides: money out on the provider's statement, money in on the receiver's, or not. The two have to agree.
- **Whoever does not show in time, loses.** Each side must hand in its statement inside the evidence window.
- **Two clocks, one after the other.** 12 hours for both sides to hand in their statements. Then the judges' 12 hours to vote starts. A judge never votes before the evidence is in. A case takes about a day at the fastest.
- **Evidence is private.** A statement shows other customers' names and numbers. It goes only to the judges on that case, encrypted. The public record keeps only a hash of it, so the evidence cannot be swapped later and nobody outside can read it.
- **The wrong-number case.** If the provider's statement shows the payout but the receiver's shows nothing, the money went to another number. The number is fixed in the signed offer before anyone pays, so the judges compare: the provider paid the number in the offer, no refund; the provider paid a different number, full refund.
- **Faked evidence.** A provider shown to have faked evidence is out of the network for good.
- **Built 2026-12-18.** Each side files a signed record (`ABSL-EVIDENCE/1`, `spec/schemas/evidence-v1.md`) with the statement sealed to the round's drawn judges at `POST .../evidence`. Only those judges can open it; the service cannot. The record keeps the statement's hash. Votes are refused until both sides have filed or 12 hours have passed; the judges' 12 hours start then. If only one side filed, votes for the other side are refused. If neither filed, the judges decide freely. New judges in a later round get the same statement sealed to them again; a side that did not file in the first round cannot join later.

**Limit, stated plainly:** this is not mathematics like the preimage. A mobile-money operator signs nothing for ABSL. The rules make a lie harder and more costly than paying; they do not make it impossible.

**Still open:**
- the exact proof each rail needs, rail by rail and country by country;
- ~~what a judge does when a statement cannot be obtained in 12 hours in some region.~~ Decided and built 2026-12-20: rails fall into two groups by their proof. Mobile money (and billers) gives each side 12 hours, a bank 48 hours. A side that asked for its statement and has not received it files a signed note (`ABSL-STMT-DELAY/1`, `POST .../evidence/delay`) and gets 12 hours more, once, in the first round. If the statement still does not come, it files nothing and loses as before. What protects against made-up statements is not a short window but the match: both sides' statements must agree with each other and with the time ABSL recorded the payment.

## 2a. Standby sequencers

**Decided and built 2026-12-23.** One active sequencer per pool and standbys named in the pool's entry. A standby copies the active service's public record. When the active service has been silent for ten minutes, the standby asks the pool's key holders; each key holder's own watchdog checks the active service itself and confirms only if it also saw ten minutes of silence, from the same last head. The key holders decide, not the standby: a standby whose own connection failed cannot take a pool from a running service, and a key holder confirms one standby per pool, so two cannot both take it. With as many confirmations as the collateral needs, the standby carries the pool on. No coin moves.

**Open orders carried over, decided and built 2026-12-24.** The standby copies only what finishes an order safely: the notes it holds, the refunds signed in advance, the appeal and judging state, the payer's wallet key and the fact that the payer accepted the offer. It gets no invoice, Terms or offer, and nothing that identifies the payer. At the takeover it adopts the old pool to finish those orders only, under its own key, after checking that its copy ends at the head the key holders confirmed. The free notes go to its new pool as before.

**Key holders sign each block, decided and built 2026-12-26.** The pool's key holders, not separate operators, sign blocks with the sequencer: a block counts only with as many of their signatures as the collateral needs. Each refuses a block that leaves out an order it saw waiting for more than two minutes, whether in the service's waiting list or sent to it by the payer's wallet. If too many key holders are offline, new orders wait; refunds signed in advance and exits do not.

**Order events pinned with each block, decided and built 2026-12-26.** The key holders' block signatures also pin the pool's order events, so the time of a fiat report, an appeal or a release is fixed by them too. A payer whose appeal the service holds back sends it to a key holder, who refuses blocks until it is in the record. Collateral is freed within about a minute of its window ending.

Not solved: a network split in which the key holders also cannot reach a running service can still leave it taking orders until it learns of the takeover.

## 2b. A sequencer caught cheating

**Decided and built 2026-12-20.**

- **Proof.** Two heads signed by one sequencer key for one pool that cannot both be true prove it showed two records. Anyone who holds them can show it; nothing else is needed.
- **Freeze.** From then on the key takes no new orders and opens no new pools. The people who did nothing wrong lose nothing: refunds the provider signed in advance still go to the key holders to sign, appeals are still judged, renewals and exits still work, because none of these depends on the sequencer being honest. Key holders countersign nothing more for the frozen key.
- **New key.** When a pool has nothing open, its key holders, as many as its collateral needs to spend (2 of 3, 4 of 5, 6 of 9), approve a new sequencer key. The frozen service stops acting for the pool and the new service takes it on with the same approvals. No coin moves, because the sequencer key is not in the collateral's script.
- **Watchdog.** A separate program checks the service every 30 seconds and raises an alarm when it does not answer, its timers stop, or its key is frozen.

Not decided: whether the sequencer operator should lose anything beyond its role. Today it holds no collateral to lose.

## 3. Protecting the provider's collateral

### The gap today

A refund is signed by the pool's key holders alone, and Bitcoin cannot check why they sign. So at stage one, two of a pool's three key holders could sign that pool's collateral to themselves. More key holders at stages two and three (four of five, six of nine) make this harder; they do not remove it.

### The rule

**Decided.** Nobody's collateral moves unless all three of these hold:

1. there is a real order, opened by a payer who is not one of the providers;
2. that order was appealed and ruled on;
3. only that order's amount moves, never the whole pool.

Bitcoin cannot read a ruling. It can enforce the other two. That is done as follows.

### Refunds the provider signs in advance

**Decided.**

- When a provider accepts an order, its software signs that order's refund on the spot: exactly the order's amount to the payer, and the rest back to the provider's pool. The signed refund then waits, unused.
- The lock on the pool changes: spending it needs the provider's signature **and** the key holders' threshold.
- So the key holders cannot write a new transaction. The only thing they can do is complete a refund the provider already signed, for a real order, for the exact amount.
- On most orders the provider pays, the order closes, and the signed refund is thrown away. The key holders sign only when judges have ruled for a refund, the same work they do today.
- **Signing is automatic.** The provider's server signs each order's refund by itself. Its key has to be online for that, but that key moves nothing alone, so a thief who takes the server gets a key that opens nothing. The key holders' software can also sign by itself once it has checked a signed ruling. The judging stays with people.

### Collateral held as notes

A pool held as one coin breaks this: every signed refund points at the same coin, and the first refund paid replaces that coin, so the others stop working.

**Decided: 20 notes.** The pool is held as 20 notes instead of one coin. At stage one that is 20 notes of 50,000 sats.

- Each order's signed refund points at its own notes. A large order takes several notes (with room for the fee, an order of 150,000 sats takes five at stage one).
- Paying one refund touches only that order's notes. Every other signed refund still works. The provider never has to sign again.
- The number of notes limits how many orders can be open at once, and a small order still ties up a whole note. With the current limits about eight notes can be in use at a time. An order is open for about 45 minutes (delivery plus the appeal window), then its notes are free again.

### What a bad ruling could still cost

A group could still bring a friendly payer, open a real order, pay it, and rule an undeserved refund. That is a bad ruling, not a robbery, and it is small:

- one payer can hold at most a quarter of the pool's base (**decided: a quarter**), about 208,000 sats at stage one;
- all open orders together cannot pass about 417,000 sats, so more than half of the pool is always out of reach;
- the payer had to send the sats in first, so what the provider loses is the fiat it paid out.

### Considered and not adopted

**Taking the thieves' own pools to pay back the victim.** It conflicts with other rules: it would strip cover from the thieves' own open orders, it must not pay the victim more than was taken, and the payback looks exactly like a theft on Bitcoin. Two key holders could also take two pools at once and break even. Refunds signed in advance remove the theft itself, so this is not needed.

### How it is built (decided 18 December 2026)

- **The new lock.** The pool's script today has three spend paths: the key holders alone, the provider with the key holders, and the provider's backup key with the key holders. The first path is removed. Every spend of the pool now needs the provider's key (or its backup key) and the key holders' threshold. This is a new version of the collateral policy, so every pool is registered under it fresh.
- **The backup key (decided).** The backup key can stand in for the provider's signature, so the key holders must never hold it: with it they could sign as the provider. The provider keeps it himself, offline (on paper or a hardware device), never on the server.
- **Built 2026-12-18.** The pool's script has no path for the key holders alone any more. A refund and a top-up complete only with the provider's signature and the key holders' threshold, on Signet as in the tests. Until refunds are signed in advance, the provider signs a decided refund when it is built; a provider that does not sign holds it up. Signing in advance removes that.
- **Notes.** The pool is funded as 20 outputs to that script, each one twentieth of the stage size: 50,000 sats at stage one, 100,000 at stage two. The pool's registration lists all 20.
- **Room for the fee.** A refund signed in advance pays its own miner fee out of the order's notes, and that fee must fit at the ceiling rate. So an order takes enough notes to cover its amount plus the refund's fee at 100 sat/vB: at stage one a 1,000-sat order takes 1 note, a 50,000-sat order takes 2, a 150,000-sat order takes 5. Fewer orders can be open at once than with one coin.
- **The refund address.** The payer gives its refund address privately to the provider with the order, so the provider can sign the refund. The public record still keeps only the commitment to it, as today. An address that does not match the commitment is refused.
- **Signing when the order is accepted.** Before the service accepts an order's package, the provider hands in the order's refund signed three times: at 2, 15 and 100 sat/vB. Each spends the order's notes, pays the full order amount to the payer, and returns the rest, less the fee, to the pool's script as whole notes and one smaller note. The service checks the three signatures and refuses a package without them.
- **Paying a refund.** When a refund is decided and its round has passed, the key holders sign the cheapest of the three that will confirm at the fee rate the daemon reads from both nodes. With the provider's signature already in place, that completes it.
- **After a refund.** The order's notes are spent; what is left comes back as whole notes and one smaller note, and the other notes and their signed refunds are untouched. The provider may top up the smaller note back to full size, and add full notes for any the refund used up, so the pool holds twenty again. It is signed by the provider and the key holders, as top-ups work today. Without a top-up the pool keeps running with less; below half its stage size it takes no new orders and still pays what it owes.
- **One move at a time.** Refunds of one pool are paid one after another: the next refund ready in the same round goes out as soon as the one before is paid and the pool's successor is registered, without waiting a new round. A top-up waits for any refund of its pool, and a refund waits for a top-up already with the nodes.
- **Built 2026-12-18.** A pool opens only as twenty equal notes. Each accepted order is given its own notes (an order the free notes cannot cover waits in the queue). The provider hands in the three refunds signed in advance at `POST .../refund-presign`; the service checks every signature and refuses the order's package without them. A decided refund is put out at the cheapest level that covers the fee rate both nodes report, with the provider's signatures already on it; the key holders sign each input. Successors and top-ups work per note. Spec: `spec/schemas/note-refunds-v1.md`.

- **Leaving (decided 18 December 2026).** A provider who wants to leave asks the service. From that moment the pool takes no new orders. Payers then have **3 weeks** to appeal anything not yet settled, including an order whose payment has not yet been written into the record. After the 3 weeks, and once nothing is open (no paid or appealed order, no delivered order still unsettled, no unpaid refund, no top-up waiting), the provider and the key holders sign all his notes back to him in one transaction.
- **The 6-month door (decided).** If the key holders refuse to sign the release, the provider (or his backup key) can take each note alone about 6 months after it was made (26,280 blocks, a relative timelock). The key holders have no such door. Notes of a pool that is still running are to be renewed about every 4 months, so the door never opens on a live pool.
- **The exit states E and F are retired.** Pools no longer move into the E and F states, which still carry a path the key holders sign alone. Leaving is the release above, straight from the notes. The E and F descriptors were removed from the code on 20 December 2026: the pool has one state, C.
- **Locked keys (decided).** Every key a program uses (the sequencer's, each key holder's) is kept in a file locked with a passphrase, never in the clear: Argon2id then XChaCha20-Poly1305 (`ABSL-KEY/1`). The program is given the file and the passphrase; a key in the clear is refused outside tests. Everyone keeps an offline copy of the file and the passphrase. Splitting a key into shares held by different people is an option for later, not required, because pieces can be lost.
- **Built 2026-12-18.** The pool's script has a fourth path for the 6-month door. The service has the exit: `POST /v1/pools/{id}/exit` (no new orders, the 3-week window starts), `.../exit/release` and `.../exit/signatures`; the daemon broadcasts the signed release. Keys are loaded from locked files, and `abslctl key new | lock | show` makes and checks them.

- **Renewing notes (built 2026-12-18).** The service records the block each note was made in. From about 4 months (17,520 blocks) a note is due: the provider asks for a renewal, and he and the key holders sign one transaction that spends every free note and makes the same notes again at the pool's script, which starts each note's 6 months over. The miner fee comes out of one note, which the provider may top up. A note held by an open order is not renewed, because its refund was signed in advance on exactly that note; it is renewed in the next one. A note about 5 months old (21,900 blocks) is no longer given to new orders, so no open order is ever backed by a note whose door is about to open. A refund decided while a renewal is out goes first: a renewal not yet with the nodes is dropped. Routes: `GET/POST /v1/pools/{id}/renewal`, `POST .../renewal/signatures`.

### Still open

- **Reminding the provider** when notes are due: today he reads it from `GET /v1/pools/{id}/renewal`.
- **A provider that refuses to complete a refund** it signed cannot block it; a provider whose software stops signing new refunds simply takes no new orders. Both should be checked when it is built.
