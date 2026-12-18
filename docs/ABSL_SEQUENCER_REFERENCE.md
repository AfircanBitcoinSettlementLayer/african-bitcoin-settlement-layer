# ABSL Shared Sequencer Reference Prototype

**Status:** runnable local reference for Block 3, not an audited or production service. It demonstrates durable per-pool queues, 60-second batch boundaries, full-sats admission, sequencer-signed blocks, and public block retrieval. It does not independently verify Bitcoin collateral or provide replicated consensus.

## What it does

`absl-sequencerd` accepts a canonical `OrderIntentV1`, assigns the next queue sequence in a SQLite `BEGIN IMMEDIATE` transaction, and reports `queued` with `insured: false`. At the next UTC minute boundary, one worker takes up to 10,000 queued requests for each registered pool in ascending queue order. It applies the existing full-principal capacity engine, signs one `ABSL-POOLBLOCK/1` record, and atomically stores the signed block, updates the pool head, and marks the queue rows committed. An empty pool queue produces no empty block.

Two orders in one batch cannot spend the same remaining capacity: the first accepted amount is added before the next request is evaluated. The service never partially accepts an order. A wallet should treat an order as insured only after fetching and verifying a signed block that contains that order with `Accepted`.

The database is one shared SQLite file on one sequencer host. SQLite serializes concurrent local/process writers; it does not replicate the service or establish consensus among multiple sequencers. Running multiple hosts with separate databases is unsafe and outside this prototype.

## Start locally

Use a dedicated test key and database. Never place a real key in shell history, source control, or a shared terminal transcript.

```sh
export ABSL_SEQUENCER_DB="./absl-sequencer.sqlite"
export ABSL_SEQUENCER_KEY_HEX="<64-hex-character-test-secret-key>"
export ABSL_SEQUENCER_BIND="127.0.0.1:8090"
cargo run --offline -p absl-sequencerd
```

The daemon binds to loopback by default. A non-loopback bind requires `ABSL_SEQUENCER_ALLOW_REMOTE=1`, but that switch does not add authentication or TLS; do not expose this prototype publicly.

Pool registration is imported as a sequencer-signed `SignedPoolRegistrationV1` record. The operator must only produce that record after an external collateral verifier has checked the outpoints and Script policy. The verifier, registration-signing workflow, and secure operator API are not implemented here. Without a valid registration, the daemon rejects intents for that pool.

## HTTP surface

All record bodies use canonical protocol bytes encoded as lowercase or uppercase hex in JSON. Unknown JSON fields are rejected.

| Route | Behavior |
|---|---|
| `GET /healthz` | Local health response; explicitly reports `production_ready: false`. |
| `POST /v1/pools` | Import a sequencer-signed pool registration as `{"record_hex":"..."}`. The signature and configured sequencer identity are checked. |
| `POST /v1/payers` | Import an `ABSL-PAYER/1` registration as `{"record_hex":"..."}`. It must carry the payer's signature and this sequencer's admission signature, so the route cannot admit anyone by itself. |
| `GET /v1/payers/{payer_key}` | Return a registered payer's standing: `active`, `suspended` or `expired`. Suspension is an operator action on the store and has no HTTP route, because the daemon has no authentication. |
| `POST /v1/intents` | Submit an encoded signed order intent. Refused with HTTP 403 unless the signing key has a current, unsuspended payer registration; returns HTTP 202 and a queue sequence with `insured: false`. |
| `GET /v1/pools/{pool_id}/orders/{order_id}/relay` | Private read for the order's payer or the pool's provider. Needs header `x-absl-relay-access` with a fresh signed `ABSL-RELAY/1` record. Returns the signed intent, registration, accepting block, the provider's package if delivered, and the accepted offer if recorded. Every failure returns HTTP 403. |
| `POST /v1/pools/{pool_id}/orders/{order_id}/package` | Provider delivers `invoice_bolt11`, `terms_hex`, `signed_invoice_binding_hex` and `signed_fiat_offer_hex` for an accepted order. Checked against the accepted intent, block and registered provider. The service decodes the invoice itself and refuses it (HTTP 400) unless it is a correctly signed Signet invoice whose payment hash, amount, times and node are the ones in the Terms. One package per order. The BOLT11 string is stored, not decoded. |
| `POST /v1/pools/{pool_id}/orders/{order_id}/offer-acceptance` | Payer returns the delivered offer with its countersignature as `{"record_hex":"..."}`. Must arrive inside the offer's validity window. |
| `GET /v1/pools/{pool_id}/status` | Public cover and track record: `covered`, collateral and limit amounts, queued and open exposure, order counts, the no-appeal rate, the fee gauge state, the committee stage recorded by the collateral verifier, `below_stage_size` (true after a refund until the provider tops the pool up; the pool keeps taking orders with a smaller limit), `below_floor` (true below half the stage's size; new orders are refused until a top-up), `successor_pool_id` (set once the collateral has moved to a new pool; this pool takes no new orders), and `held_for_judging` (true while the pool's provider, as a key holder elsewhere, has left a case unanswered past its time; new orders are refused). |
| `POST /v1/operator/pools` | Operator command behind `abslctl register-pool`. Body: `{"pool": <one pools-file entry>, "fee_reserve_sats": n, "aggregate_cap_sats": n}`; the limit may be left out and is then half of collateral less the fee reserve. Headers `x-absl-operator-time` (Unix seconds, within 120 of the service clock) and `x-absl-operator-signature` (the sequencer key's BIP340 signature over the route, the time and the body). The service checks the seats, verifies the collateral on both nodes, signs and stores the registration, adds the pool to the collateral monitor and to the pools file. HTTP 401 without a valid signature, 409 with the reason when the pool is refused, 503 when no Bitcoin nodes are attached. |
| `POST /v1/pools/{pool_id}/top-up` | The pool's provider asks to top the pool up. Body: `{"inputs":[{"txid":"...","vout":n}], "change_script_pubkey_hex":"...", "new_collateral_sats":n}`; the last two may be left out. Signed with the provider key in the same two headers as an operator request. The service looks the inputs up on both nodes, sets the fee, builds the transaction and opens 12 hours of signing. HTTP 401 unsigned, 409 with the reason when refused. |
| `GET /v1/pools/{pool_id}/top-up` | Public: the pool's latest top-up: the unsigned transaction, the `sighash` each key holder signs, the signatures and provider witnesses held, and whether it was broadcast or closed. |
| `POST /v1/pools/{pool_id}/top-up/signatures` | A key holder's or the pool's provider's signature on the collateral input of the top-up as `{"committee_key_hex":"...","signature_hex":"..."}` (the provider puts its own key in that field). The signature is the proof. The top-up completes only with the provider's signature and the key holders' threshold. |
| `POST /v1/pools/{pool_id}/top-up/witnesses` | The provider's witnesses for its own inputs as `{"inputs":[{"index":1,"witness":["hex",...]}]}`, signed with the provider key. |
| `POST /v1/providers` | Import a provider admission (`ABSL-PROVIDER/1`) as `{"record_hex":"..."}`. It must already carry this sequencer's registrar signature. |
| `GET /v1/pools/{pool_id}/committee` | Public: the pool's seats, each with its committee key, operator key and class, and the signed `ABSL-SEAT/1` record as `record_hex`. |
| `GET /v1/pools/{pool_id}/registration` | Public: the pool's signed registration as `signed_pool_registration_hex`. With the committee, blocks, events and judging routes this is everything `abslctl check-pool` replays. |
| `GET /v1/pools/{pool_id}/orders/{order_id}/judging` | Public: the current judging draw for an appealed order: round, `draw_entropy` (the Bitcoin block hash the draw was made from), whether outside judges or key holders were asked, the deadline, and which judges have answered. Once decided, `decision` carries the outcome (`refund` or `no_refund`), the count, the signed `ABSL-JDECISION/1` and every signed vote of the deciding round; votes are not shown before that. HTTP 404 before a draw. |
| `POST /v1/providers/{provider_key}/rails` | A provider publishes its signed rails list as `{"record_hex":"..."}` (`ABSL-RAILS/1`). The signature is the proof; the list must be for the provider in the path, who must be admitted. HTTP 201 when stored, 200 for the same list again, 409 when a list with a higher sequence is already held, 400 when malformed or dated more than two minutes ahead. |
| `GET /v1/providers/{provider_key}/rails` | Public: the provider's current list: each rail's `name`, `rail_id`, `currency` and `proof` (`operator_statement`, `bank_statement` or `biller_receipt`). HTTP 404 before the first list. An order package whose offer names a rail not on this list in that currency is refused with HTTP 409. |
| `POST /v1/pools/{pool_id}/orders/{order_id}/payment-proof` | Hand in the preimage of the order's Lightning invoice as `{"preimage_hex":"..."}`. The preimage is the proof, so nothing else is asked for. HTTP 201 when its SHA-256 is the payment hash in the order's signed Terms; 422 when it is not; 409 before the provider has delivered the order's package. |
| `GET /v1/pools/{pool_id}/orders/{order_id}/payment-proof` | Public: `paid`, `payment_hash`, `preimage` and `recorded_at` once a proof is recorded; HTTP 404 before. The judging route shows the same fact as `sats_paid_proven`. |
| `GET /v1/pools/{pool_id}/head/signed` | Public: the pool's latest sequencer-signed head (`head_hex`, an `ABSL-HEAD/1` record) with the key holders' `countersignatures`, and under `last_countersigned` the latest head any key holder has countersigned. A new head is signed on the timer whenever the pool's blocks, events or judge lists have moved. HTTP 404 before the first. See `spec/schemas/ledger-head-v1.md`. |
| `POST /v1/pools/{pool_id}/head/countersignatures` | A key holder's countersignature on one of the pool's signed heads as `{"head_hash_hex":"...","witness_key_hex":"...","signature_hex":"..."}`, made with the operator key of its seat. Returns HTTP 202 with the head and every countersignature held for it; 403 when the key holds no seat on the pool or the signature is not over that head; 404 for a head the service never signed. `abslctl witness-head` does the checking, the signing and this call. |
| `GET /v1/pools/{pool_id}/orders/{order_id}/judging/candidates` | Public: who could be drawn as an outside judge for this order. `seen_at_height` is the chain height at which the appeal was first seen; `rounds` lists, per round, the payer keys the draw picks from. The first list is fixed and readable at that height, before the block that gives the draw value exists; a payer registered later is not added. A second round's list is the first list less everyone already asked. With the list and `draw_entropy` anyone can repeat the draw; `abslctl check-pool` does. HTTP 404 until an appeal has been seen. |
| `GET /v1/pools/{pool_id}/orders/{order_id}/notes` | Public: the notes an order was given (`txid`, `vout`, `value_sats`) and `presigned_feerates`, the fee levels at which its refund is signed in advance. HTTP 404 for an order with no notes. |
| `POST /v1/pools/{pool_id}/orders/{order_id}/refund-presign/levels` | `{"intent_hex","salt_hex","script_pubkey_hex"}`: the payer's signed intent and the refund script it committed to. Returns the order's refund at 2, 15 and 100 sat/vB, unsigned: `raw_transaction_hex`, `fee_sats` and one `sighashes` entry per input. A script that does not open the commitment is refused (422). |
| `POST /v1/pools/{pool_id}/orders/{order_id}/refund-presign` | The same body with `signatures_hex[level][input]`: the provider's signature on every input of every level, cheapest first. HTTP 201 when every signature is the provider's; 422 otherwise. Until this is done, the order's package is refused with HTTP 409. |
| `POST /v1/pools/{pool_id}/orders/{order_id}/evidence` | The provider or the payer files its statement as `{"record_hex":"...","bundle_hex":"..."}`: a signed `ABSL-EVIDENCE/1` record and the statement sealed to the round's drawn judges (`ABSL-SEALED/1`). HTTP 201 when filed, 200 for the same filing again, 409 when the side already filed something else or its window is closed, 422 when the record or seal does not fit the order, round or judges. |
| `GET /v1/pools/{pool_id}/orders/{order_id}/evidence` | Public: `window` (`round`, `closes_at`, who filed in this round and in the first) and every filing, still sealed: `party`, `statement_hash`, `sealed_to`, `filed_at`, `record_hex`, `bundle_hex`. The judging route shows the window as `evidence`. |
| `POST /v1/pools/{pool_id}/orders/{order_id}/judging/votes` | A drawn judge casts a signed `ABSL-JVOTE/1` vote as `{"record_hex":"..."}`. Returns HTTP 202, with `decision_hex` when this vote decides the case. HTTP 409 before the evidence window closes (both sides filed, or 12 hours after the draw), and for a vote for a side that filed nothing while the other side filed. |
| `POST /v1/pools/{pool_id}/orders/{order_id}/refund-destination` | The payer reveals the refund script it committed to: `{"intent_hex":"...","salt_hex":"...","script_pubkey_hex":"..."}`. Accepted only if it opens the commitment in the accepted order's signed intent. |
| `GET /v1/pools/{pool_id}/orders/{order_id}/refund` | Public: the refund transaction out for signing, the message to sign, the fee, the signatures held, `signed_transaction_hex` once enough are held, the `txid`, `orders` (every order the transaction refunds), and `broadcast_at` and `paid_at` once the daemon has sent it and seen it six blocks deep. HTTP 404 until one is opened. |
| `POST /v1/pools/{pool_id}/orders/{order_id}/refund/signatures` | A key holder or the pool's provider posts `{"committee_key_hex":"...","signature_hex":"..."}`, or `"signatures_hex": [...]` with one signature per input for a refund that spends several notes (the provider puts its own key in the key field; for a refund signed in advance its signatures are already on it). Accepted only if it is a valid signature by a committee key of the pool, or by its provider, over the refund transaction. `complete` only once the provider and the key holders' threshold have signed: the pool's lock has no path for the key holders alone. `provider_signed` shows whether the provider has. |
| `POST /v1/pools/{pool_id}/payer-blocks` | Provider blocks or unblocks a payer in its own pool with a signed `ABSL-PBLOCK/1` record as `{"record_hex":"..."}`. New intents only; queued and open orders are untouched. |
| `GET /v1/pools/{pool_id}/payer-blocks/{payer_key}` | The provider's current instruction for that payer, if any. |
| `GET /v1/pools/{pool_id}/head` | Return the latest committed block sequence and hash, or `null` before the first block. |
| `GET /v1/pools/{pool_id}/blocks/{sequence}` | Return a signed canonical block as hex. |
| `GET /v1/pools/{pool_id}/orders/{order_id}/block` | Return `queued`, `accepted`, `rejected`, or `unknown`; accepted/rejected responses include the signed block. |

An HTTP 202 means “the sequencer durably queued this request.” It does not mean capacity was reserved. A rejected block decision is final for that intent ID; a new attempt needs a fresh order ID and intent. Queue sequence, not request arrival timestamp from the wallet, determines order inside the pool batch.

## Durability and fail-closed behavior

- Queue position assignment is serialized with an immediate SQLite write transaction.
- Block creation, signature, head update, and queue completion are committed atomically.
- Before each block, the daemon re-decodes and verifies every stored signed block, checks pool identity and consecutive ancestry, replays accepted entries, and confirms the stored head matches replay. Corrupt or inconsistent history prevents that batch from being committed.
- Missing pool, malformed intent, wrong chain, duplicate order ID, or unavailable sequencer means no accepted reservation is returned.
- Full-sats principal is reserved. Per-order requests over 25% of NetBase or requests that exceed the configured aggregate cap are rejected; no partial reservation is created.
- Reservations remain active indefinitely in this Block 3 slice because sequencer-signed release/status records and their lifecycle rules are not implemented yet. Do not use it for live orders.

## Not implemented / not claimed

The service trusts the sequencer operator and the imported pool registration. It does not prove that collateral exists, remains unspent, has enough confirmations, belongs to the stated Script, or is not partially reused in another outpoint set. Registration does not verify outpoint overlap across different set commitments. There is no authentication, TLS, rate limiting, key manager, multi-host consensus, fork gossip, public replication, release lifecycle, invoice mediation, provider/wallet integration, or production backup/restore procedure. Pool status cannot be independently trusted until those controls and their verification rules exist.

The source code is a prototype implementation of Block 3's queue and batch-commit mechanism. It is not a completed insured settlement system and must not be connected to mainnet funds.
