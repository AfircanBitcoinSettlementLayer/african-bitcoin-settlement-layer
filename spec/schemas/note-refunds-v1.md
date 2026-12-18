# Pools held as notes, and refunds signed in advance

Status: working draft, built in the prototype. Not ratified.

## Notes

- A pool opens as exactly 20 outputs (notes) to its collateral script, each one twentieth of its collateral: 50,000 sats at stage one, 100,000 at stage two. The registration's outpoint set is those 20.
- The collateral script has no spend path for the key holders alone. Every spend needs the provider's key (or its backup key, kept offline by the provider) and the key holders' threshold.

## Notes per order

When a block accepts an order, the order is given free notes, largest first, until they can carry the order's refund at every fee level with a refund script of up to 34 bytes. An order that the free notes cannot cover is left in the queue until notes come free or the intent expires. A note is free when no order in Open, Paid or Appealed holds it.

## The refund

Built deterministically from the order's notes, the order amount `A`, the payer's script `P`, the pool's script `C`, the full note value `N` and a fee rate `r`:

- version 2, locktime 0; inputs: the order's notes in outpoint order, sequence `0xfffffffd`, empty script;
- output 0: `A` to `P`;
- then `floor(R / N)` outputs of `N` to `C` and one output of `R mod N` to `C` when that is at least 546, where `R` is the notes' total less `A` and the fee;
- the fee is `r` times an upper estimate of the signed size (`note_refund_vbytes`, plus 43 vB for each extra note returned); a remainder below 546 goes to the fee.

Levels: `r` = 2, 15 and 100 sat/vB. Each input is signed separately (BIP341 script path, default sighash, the provider-and-key-holders leaf).

## Signing in advance

1. The payer gives the provider its refund script and salt privately. They must open the commitment in the payer's signed intent.
2. The provider builds (or asks the service for) the three refunds and signs every input of each.
3. The service rebuilds them, checks each signature against the provider's key, and keeps them. Without them the order's package is refused, so no invoice is shown to the payer.

## Paying

After the refund's 144-block round, the service puts out the cheapest level whose rate is at least the fee rate both nodes report (the ceiling level when there is no reading). The provider's signatures are already on it; the key holders sign each input. Refunds of one pool are paid one after another.

## After a refund, and top-ups

The pool's successor holds the notes the refund did not spend and every output it made at `C`. A top-up spends the smallest free note below `N` (input 0) and the provider's own outputs, and makes that note full again plus one full note for each the pool is short of 20; the provider pays the fee.
