# Payer Registration v1 (working draft)

**Status:** working-draft record implemented in Rust. Not ratified, not independently cross-implemented, not for real funds.

**What a payer is.** Any business that sends sats to a provider and asks it to deliver local money or a service: a Bitcoin wallet, an NGO, a betting company, a remittance or payroll platform, an exchange, a merchant processor, or another provider. Ordinary users reach ABSL through one of these, never directly.

**One role, one path.** The record has no "kind" field. A provider that buys from another provider registers a payer key like any company and uses the same order path. No service may branch on what sort of business a payer is.

**One business, one identity (2026-12-20).** The registrar checks the business behind each key and gives every key of one business the same `identity_commitment`. The per-payer limit (a quarter of a pool's net base) is counted across all keys with that commitment, so a business cannot get more by using more keys. A renewal must keep the key's commitment: a key cannot be moved to another business.

**Privacy class.** The record itself is D0-safe: it carries only keys, times, and a salted commitment. The identity dossier behind `identity_commitment` is D2.

## Canonical bytes

The record is 192 bytes. Integers are unsigned big-endian.

| # | Field | Bytes | Notes |
|---|---|---|---|
| 1 | tag | 16 | `ABSL-PAYER/1` padded with four zero bytes |
| 2 | chain_genesis_hash | 32 | |
| 3 | payer_key | 32 | x-only; signs this payer's order intents and appeals |
| 4 | registrar_key | 32 | x-only; the authority that admits payers |
| 5 | identity_commitment | 32 | salted commitment to the private identity dossier; one per business |
| 6 | affiliated_provider_key | 32 | provider identity this payer belongs to, or all zero |
| 7 | registered_at | 8 | Unix seconds |
| 8 | valid_until | 8 | at most 90 days after `registered_at` |

Signed record: the 192 bytes, then the payer's 64-byte BIP340 signature, then the registrar's 64-byte BIP340 signature (320 bytes).

## Signatures

- Payer signs `SHA256("ABSL/PAYER/1/payer-sign\0" || record_bytes)`. This proves control of `payer_key`.
- Registrar signs `SHA256("ABSL/PAYER/1/registrar-sign\0" || record_bytes || payer_signature)`. This admits the payer.
- Record hash: `SHA256("ABSL/PAYER/1/hash\0" || record_bytes)`.

## Validation

Reject: all-zero chain hash or identity commitment; invalid x-only keys; `payer_key` equal to `registrar_key` (no self-admission) or to `affiliated_provider_key` (the order-signing key must be separate from a provider identity key); `registered_at` of zero; `valid_until` not after `registered_at` or more than 90 days later; wrong length; wrong tag.

## Sequencer rules (prototype)

- The sequencer accepts a registration only when the registrar is its own key and the record is valid at receipt time.
- Every order intent must be signed by a key with a current, unsuspended registration for the intent's chain. Otherwise the intent is refused before it reaches the queue.
- A renewal replaces the stored record only if it extends `valid_until` on the same chain.
- The operator can suspend a payer. A suspended payer cannot open new orders. Its existing orders and its right to appeal them are untouched. A renewal does not lift a suspension.
- `affiliated_provider_key` exists so a dispute panel can exclude a provider from cases against a provider it buys from. That exclusion is a Block 6 duty and is not enforced yet.

## What it proves and what it does not

It proves the payer controls the key and the named registrar admitted it for the stated period. It does not prove legal identity, honesty, or that the payer will treat its own users fairly. ABSL refunds the payer in sats; the payer answers to its own users.

## Open items

- Who the registrar should be. Using the sequencer key adds to the trust already placed in the sequencer. A governance rule must replace it.
- Admission criteria, identity checks, and the grounds and process for suspension, including an appeal.
- Whether payers post a bond or pay a fee. Registration makes abuse attributable; it does not make it costly.
- Per-payer capacity limits so one large payer cannot fill a provider's pool.

Vector: [`../vectors/payer-registration-v1/`](../vectors/payer-registration-v1/).
