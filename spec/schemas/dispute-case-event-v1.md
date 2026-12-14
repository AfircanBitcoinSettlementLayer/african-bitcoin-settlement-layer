# ABSL signed dispute case event (draft v1)

**Status:** Initial Block 6 event envelope implemented in Rust. This is a working draft, not an interoperable or production-ready case protocol.

## Purpose

The event gives a case service an append-only, signed history for one dispute. The actor signature authorizes the submitted action; the case-service signature records that it accepted the action at a sequence and time. Neither signature proves that evidence is true, that the actor was entitled to act, or that a jury decision is correct. The service must enforce actor roles, order linkage, deadlines, evidence access, voting rules, and state transitions before appending.

Events contain no plaintext evidence, but they expose case/order IDs and the actor's public key. Store and deliver raw events only through the access-controlled case service. Do not publish them to public relays or the public capacity ledger. `payload_commitment` is a 32-byte commitment to an encrypted private payload or a canonical structured payload held outside the case-event log. The exact encryption envelope, payload commitment construction, evidence reference format, and access-control policy remain to be specified. Do not publish payment hashes, preimages, refund scripts, identity documents, bank details, or fiat evidence in an event.

## Fixed wire encoding

Length: **385 bytes**. All integers are unsigned big-endian.

| Offset | Field | Bytes |
|---:|---|---:|
| 0 | tag `ABSL-CASE-EVT/1\0` | 16 |
| 16 | Bitcoin chain genesis hash | 32 |
| 48 | pool ID | 32 |
| 80 | case ID | 32 |
| 112 | order ID | 32 |
| 144 | event kind | 1 |
| 145 | actor x-only public key | 32 |
| 177 | private payload commitment | 32 |
| 209 | actor BIP340 signature | 64 |
| 273 | per-case sequence | 8 |
| 281 | case-service append time, Unix seconds | 8 |
| 289 | previous signed-event hash | 32 |
| 321 | case-service BIP340 signature | 64 |

Kinds: `1 FILED`, `2 EVIDENCE_SUBMITTED`, `3 PROVIDER_RESPONSE`, `4 CURE_PROPOSED`, `5 VOTING_OPENED`, `6 PROVISIONAL_DECISION (legacy; rejected by the journal)`, `7 APPEAL_FILED`, `8 FINAL_DECISION (legacy; rejected by the journal)`, `9 PAYOUT_PLAN_PUBLISHED`, `10 PAYOUT_CONFIRMED`, `11 CANNOT_PROCEED`, `12 PAYOUT_STUCK`, `13 ARBITRATION_RESUMED`, `14 PROVISIONAL_DEFAULT`, `15 PROVISIONAL_DISMISSAL`, `16 PROVISIONAL_CURE`, `17 PROVISIONAL_FRIVOLOUS`, `18 FINAL_DEFAULT`, `19 FINAL_DISMISSAL`, `20 FINAL_CURE`, `21 FINAL_FRIVOLOUS`, `22 APPEAL_FINAL_DEFAULT`, `23 APPEAL_FINAL_DISMISSAL`, `24 APPEAL_FINAL_CURE`, `25 APPEAL_FINAL_FRIVOLOUS`, `26 QUIET_PERIOD_ELAPSED`, `27 COMMITTEE_SPEND_SIGNED`, `28 PAYOUT_BROADCAST`.

The first event has sequence `1` and a zero previous hash. Every successor increments the sequence by one and carries the SHA-256 event hash of its predecessor. Case IDs are nonzero and unique within the pool; the authoritative service must reject duplicate case IDs and require each case to bind exactly one accepted order.

## Signature and hash rules

The actor signature digest is:

```text
SHA256("ABSL/CASE-ACTION/1/sign\0" || tag || chain_genesis_hash || pool_id || case_id || order_id || event_kind_u8 || actor_key || payload_commitment)
```

The case-service signature digest is:

```text
SHA256("ABSL/CASE-EVENT/1/sign\0" || bytes[0..273] || sequence_be64 || appended_at_be64 || previous_event_hash)
```

The event hash is:

```text
SHA256("ABSL/CASE-EVENT/1/hash\0" || all_385_encoded_bytes)
```

The caller must verify both signatures against the expected actor and case-service keys. The actor's role and authority are checked separately by the case service. The case-service signing-key authority, rotation and recovery rules are not yet ratified. A syntactically valid event must never be treated as a final decision or payout authorization by itself.

## Service requirements not yet implemented

- Validate a claim against the accepted order, payer identity, payment receipt, on-chain refund commitment, deadline, current Block 4 state, and current exposure record.
- Persist events atomically with the case projection; replay and verify the full chain on recovery; make retries idempotent. The current SQLite journal reconstructs the procedural state from outcome-specific kinds and rejects illegal transitions.
- Enforce claimant/provider/juror/coordinator role permissions and the Block 5 transition rules. The journal's transition check is defense in depth; it does not authenticate roles or verify ballots. A caller must not append an outcome event until it has independently verified the required signed ballots, appeal window, evidence references, and Rulebook hash.
- Keep encrypted evidence private, log access, revoke access when appropriate, and enforce retention/deletion terms.
- Use verified/witnessed time for filing and appeal clocks. Sender-provided timestamps are not authoritative.
- Verify signed ballots, the Rulebook §9.6 working 70%-of-original-seats quorum, appeal status, and exact-sats award before publishing a final decision payload. The case service must also enforce the Rulebook adoption hash and must not apply a draft policy to an order bound to another version.
- Keep disputed order exposure encumbered until a final dismissal/cure or a confirmed payout, as required by the Rulebook. The event record itself never releases capacity or spends Bitcoin.

`CANNOT_PROCEED` is an unresolved procedural state, not a merits outcome. It records the absent quorum/rule/registry dependency, keeps the order encumbered, and raises the EXF-02 protection alert. Governance may resume arbitration with a new roster, recorded as `ARBITRATION_RESUMED`; this does not start a second appeal.

The working quorum, routing tree, and fallback rules are in Rulebook §9.6. They remain draft until formal adoption and service implementation. The case service must fail closed when the order's Rulebook hash does not authorize the policy version being applied.
