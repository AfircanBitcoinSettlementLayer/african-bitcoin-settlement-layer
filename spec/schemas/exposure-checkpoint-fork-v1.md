# Exposure, checkpoint, and fork records v1 (draft)

**Status:** implemented provider-only draft formats; not ratified or
independently cross-implemented.

The provider signs one linear exposure log. Full entries are private order
records exchanged with the provider and the wallet for that order; they are not
public discovery payloads. Wallets can retain entries and compare them with
optional checkpoints. Checkpoints do not delay invoice
delivery or payment and are not independent witness certificates. A provider
can still sign a hidden branch. Conflicting signatures prove equivocation only
after both branches are observed.

All integers are unsigned big-endian. Hashes and keys are raw fixed-width
bytes. Text and optional extensions are forbidden; new fields require a new
version tag.

## Exposure entry (`ABSL-EXPOSURE/1`)

The record is 264 bytes; a signed entry appends a 64-byte BIP340 signature for
a total of 328 bytes.

| Offset | Width | Field | Rule |
|---:|---:|---|---|
| 0 | 15 | ASCII tag `ABSL-EXPOSURE/1` | Exact |
| 15 | 32 | Chain genesis hash | Nonzero |
| 47 | 32 | Provider x-only log key | Valid point |
| 79 | 32 | Collateral-set hash | Nonzero |
| 111 | 8 | Exposure sequence | Starts at 1 |
| 119 | 32 | Previous entry hash | Zero only at sequence 1 |
| 151 | 1 | Action | 1 reserve, 2 release, 3 restore |
| 152 | 32 | Order ID | Nonzero |
| 184 | 32 | Terms digest | Nonzero |
| 216 | 32 | Canonical reservation-record hash | Nonzero; same order/Terms/principal |
| 248 | 8 | Exact order principal, sats | Positive |
| 256 | 8 | Active exposure after this event, sats | Exact arithmetic |

Signatures cover:

```text
SHA256("ABSL/EXPOSURE/1/sign\0" || canonical_record)
```

The entry hash used by the next record is:

```text
SHA256("ABSL/EXPOSURE/1/hash\0" || canonical_record)
```

The first entry must be a reservation and its resulting exposure must equal
its amount. Later entries must extend the exact prior hash and sequence.
Reserve and restore add the amount; release subtracts it; overflow or
underflow is invalid. The application must also enforce that a given
`(order_id, terms_digest)` is not reserved or released twice and that release
is permitted by the order state machine. The wire record alone cannot prove
those external conditions.

## Optional checkpoint (`ABSL-CHECKPOINT/1`)

The record is 201 bytes; the signed item is 265 bytes. It contains, in order:
17-byte tag; 32-byte chain hash; 32-byte provider key; 32-byte collateral-set
hash; 8-byte checkpoint sequence; 8-byte exposure sequence; 32-byte exposure
head hash; 8-byte active exposure; and 32-byte previous checkpoint hash.
The first checkpoint has sequence 1 and a zero parent; later checkpoints link
to the previous checkpoint hash. Exposure sequence and head must match the
referenced exposure log, and active exposure must match that head's recorded
total.

Its signing and hash domains are `ABSL/CHECKPOINT/1/sign\0` and
`ABSL/CHECKPOINT/1/hash\0`. A checkpoint is only the provider's signed
snapshot. It is useful for wallet comparison and gossip; it does not establish
that the provider has no other database, and wallets must not wait for one
before paying.

## Fork evidence (`ABSL-FORK-EVIDENCE/1`)

The proof is 676 bytes: the 20-byte tag followed by two 328-byte signed
exposure entries sorted by their raw entry hashes in ascending lexicographic
order. Both signatures must verify, and the records must have the same chain,
provider, collateral set, sequence, and parent hash but different entry
hashes. The provider's two signatures prove equivocation at that log
position. The two records alone do not prove the ancestor history is valid;
clients must validate supplied branch histories back to a common trusted head.

The fork evidence digest is:

```text
SHA256("ABSL/FORK-EVIDENCE/1/hash\0" || canonical_fork_evidence)
```

## Deterministic fork-resolution summary (`ABSL-FORK-RESOLVE/1`)

This unsigned, deterministic 296-byte summary contains: 19-byte tag; chain,
provider, and collateral-set identifiers (32 bytes each); fork sequence (8);
common parent hash (32); two conflicting branch-entry hashes (32 each); fork
evidence hash (32); unique active-obligation Merkle root (32); obligation
count (u32); combined active principal (u64); and disposition byte `1`, which
means stop new insured orders for the collateral set.

Before constructing the summary, a resolver validates both complete branches
and forms the union of active obligations. Keys are `(order_id, terms_digest)`.
An exact obligation active on both branches counts once; an obligation active
on either branch remains included. The same key with different amounts is an
invalid history. Sort unique items lexicographically by order ID, then Terms
digest. A leaf is `SHA256("ABSL/FORK-OBLIGATION/1/leaf\0" || order_id ||
terms_digest || sats_amount_be64)`. Parent nodes are
`SHA256("ABSL/FORK-OBLIGATION/1/node\0" || left || right)`; duplicate the last
hash at an odd level. The empty root is
`SHA256("ABSL/FORK-OBLIGATION/1/empty\0")`. The summary digest is
`SHA256("ABSL/FORK-RESOLVE/1/hash\0" || canonical_record)`.

Any party can recompute this summary from the evidence. It is not a committee
decision, does not select a winning branch, and does not authorize a Bitcoin
spend. Existing Bitcoin Script and dispute decision rules remain the only
authority for collateral movement. If branches cannot be completely
reconstructed, no summary is valid and new insured orders remain stopped.
