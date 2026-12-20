# ABSL-EVIDENCE/1 and ABSL-SEALED/1: a side's statement in a dispute

Status: working draft, built in the prototype. Not ratified.

When an order is appealed and judges are drawn, the provider and the payer
each file one statement: for mobile money, the operator's statement of the
day's payouts (provider) or the receiver's statement (payer). The statement
shows other people's names and numbers, so it is sealed to the judges of that
round and nobody else can open it. The public record keeps a signed record
with the statement's hash, so the statement cannot be swapped later.

## The record: `ABSL-EVIDENCE/1`

Fixed length 218 bytes; 282 with the signature.

| Bytes | Field |
|---|---|
| 15 | magic `ABSL-EVIDENCE/1` |
| 32 | `chain_genesis_hash` |
| 32 | `pool_id` |
| 32 | `order_id` |
| 1 | `round`, 1 to 4: the judging round it is filed in |
| 1 | `party`: 1 provider, 2 payer |
| 32 | `party_key`: the order's provider key or payer key |
| 32 | `statement_hash`: SHA-256 of the statement as the judges open it |
| 32 | `bundle_hash`: SHA-256 of the sealed bytes filed with it |
| 8 | `issued_at`, big-endian seconds |
| 64 | BIP340 signature by `party_key` over SHA-256(`ABSL/EVIDENCE/1/sign\0` ‖ the 218 bytes) |

## The seal: `ABSL-SEALED/1`

| Bytes | Field |
|---|---|
| 16 | magic `ABSL-SEALED/1\0\0\0` |
| 33 | the sender's one-time public key `E` (compressed) |
| 1 | `n`, the number of judges, 1 to 9 |
| n × 80 | per judge, sorted by key: x-only key (32) ‖ wrapped content key (48) |
| 12 | nonce |
| rest | ChaCha20-Poly1305 ciphertext of the statement, up to 512 KiB |

- `context` = SHA-256(`ABSL/EVIDENCE/1/aad\0` ‖ pool_id ‖ order_id ‖ round ‖ party).
- For each judge `J` (taken with even y): wrap key = SHA-256(`ABSL/EVIDENCE/1/wrap\0` ‖ ECDH(e, J) ‖ E ‖ J's x-only key). The 32-byte content key is sealed with ChaCha20-Poly1305 under the wrap key, zero nonce, aad = `context`.
- The statement is sealed under the content key and the nonce, aad = `context` ‖ every byte before the ciphertext. Changing any judge's entry, or moving the seal to another order, round or side, makes it fail to open.
- A judge opens with its identity secret key. It then checks that SHA-256 of what it opened equals `statement_hash`.

## Rules the service applies

- **Two clocks.** When judges are drawn, each side has 12 hours to file. Votes are refused until the window closes: when every side expected has filed, or after 12 hours. The judges' 12 hours start when it closes.
- **Sealed to exactly the round's judges.** The seal's list of judges must equal the drawn judges: none missing, nobody added.
- **One filing per side per round.** The same filing again is accepted and changes nothing; a different one is refused.
- **A side that files nothing loses.** If only one side filed in the first round, votes for the other side are refused. If neither side filed, the judges decide freely.
- **Later rounds.** New judges cannot open what was sealed to the first ones. A side that filed in the first round seals the same statement (same `statement_hash`) again to the new judges in the new round's window. A side that did not file in the first round cannot file later. A round whose judges can already open every first-round filing has no evidence window.

## HTTP

- `POST /v1/pools/{pool_id}/orders/{order_id}/evidence` with `{"record_hex","bundle_hex"}`.
- `GET /v1/pools/{pool_id}/orders/{order_id}/evidence`: the window and every filing, sealed.

## What it does not do

The service holds the sealed bytes but cannot open them. It does not check that a statement is genuine: a mobile-money operator signs nothing for ABSL. The judges compare the statements against the order's signed times and amounts.


## Windows by rail group, and the delay note (20 December 2026)

The evidence window depends on the order's rail, grouped by the proof the rail carries: `operator_statement` and `biller_receipt` rails are **mobile money**, 12 hours; `bank_statement` rails are **bank**, 48 hours. A new rail needs no rule change: its proof decides its group.

`ABSL-STMT-DELAY/1` is a side's signed note that it asked its operator or bank for the statement at `requested_at` and has not received it. Fixed width, 162 bytes, then a 64-byte BIP340 signature by `party_key` over `SHA256("ABSL/STMT-DELAY/1/sign\0" || record)`:

| Field | Bytes |
|---|---|
| tag `ABSL-STMT-DELAY1` | 16 |
| chain_genesis_hash, pool_id, order_id | 32 each |
| round (must be 1) | 1 |
| party (1 provider, 2 payer) | 1 |
| party_key | 32 |
| requested_at, issued_at (big-endian seconds) | 8 each |

It is accepted at `POST /v1/pools/{pool}/orders/{order}/evidence/delay` only in the first round, while the window is open, from a side that has not filed, once per side. The first note extends the window, and the judges' deadline, by 12 hours. It proves only what the party said, not that the request was made.
