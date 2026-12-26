//! Durable reference store for the first shared ABSL pool sequencer.
//!
//! SQLite serializes queue admission and block commits with `BEGIN IMMEDIATE`.
//! This is a single-host prototype: it does not provide replicated consensus,
//! authenticated operator enrollment, or HA. The collateral verifier must use
//! the same SQLite database path so its verified record and halt are visible
//! atomically to this store.

use std::{collections::HashMap, path::Path, sync::Mutex, time::Duration};

use absl_engine::{
    batch::{PoolId, PoolReservationBook, QueuedOrder, process_pool_batch},
    capacity::{
        CapacityConditions, PAYOUT_SIZE_MODEL_V1, payer_exposure_cap_sats,
        required_fee_reserve_sats,
    },
    order::OrderState,
    reservation::Reservation,
};
use absl_protocol::{
    committee_seat::{SeatHolderClass, SignedCommitteeSeatV1, SignedProviderAdmissionV1},
    errors::ProtocolError,
    fiat_offer::{AcceptedFiatOfferV1, SignedFiatOfferV1},
    invoice_binding::SignedInvoiceBindingV1,
    judge_vote::{
        JudgeDecisionV1, JudgeOutcome, JudgingBody, SignedJudgeDecisionV1, SignedJudgeVoteV1,
    },
    order_intent::SignedOrderIntentV1,
    payer_block::SignedPayerBlockV1,
    payer_registration::SignedPayerRegistrationV1,
    pool_block::{PoolBlockV1, SignedPoolBlockV1},
    pool_lifecycle::{
        PAID_APPEAL_WINDOW_SECONDS, PoolOrderActionKind, PoolOrderActionV1,
        SignedPoolLifecycleEventV1, silent_provider_appeal_opens_at,
    },
    pool_registration::{PoolRegistrationV1, SignedPoolRegistrationV1},
    relay_access::SignedRelayAccessV1,
    terms::TermsV2,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use secp256k1::{SecretKey, XOnlyPublicKey};

const MAX_PENDING_PER_POOL: u64 = 10_000;
const MAX_PENDING_PER_WALLET: u64 = 5;
const MAX_WALLET_SUBMISSIONS_PER_MINUTE: u64 = 20;
const MIN_INTENT_RUNWAY_SECONDS: u64 = 60;
/// Longest BOLT11 string the relay stores. The relay does not parse it.
pub const MAX_RELAYED_BOLT11_LEN: usize = 2_048;
pub use absl_engine::capacity::FEE_CEILING_SAT_PER_VB;
pub use absl_engine::committee::{CommitteeRuleError, CommitteeStage, JudgeStep};
use absl_engine::committee::{
    CommitteeSeat, KeyHolderRuling, SeatClass, check_committee_composition, check_network_size,
    draw_outside_judges, first_judge_step, judging_duty_holds_new_orders, key_holder_ruling,
    next_judge_step_after_no_answer, outside_judges_per_case, votes_to_decide,
};

/// How long the judges of each round have to answer before the next step:
/// 12 hours for every round, so a case is open through a night in any region.
pub const JUDGE_ANSWER_WINDOW_SECONDS: u64 = 12 * 60 * 60;
/// How long the key holders have to sign a decided refund before the ones who
/// have not signed are put on hold.
pub const REFUND_SIGNING_WINDOW_SECONDS: u64 = 12 * 60 * 60;
/// Working number: the smallest output a refund transaction may create.
pub const WORKING_REFUND_MINIMUM_OUTPUT_SATS: u64 = 546;
/// Refunds that become ready within this many blocks of the first one are
/// paid by one transaction. It is also the quiet period before a payout.
pub const REFUND_ROUND_BLOCKS: u32 = 144;
/// A fee reading older than this is treated as unknown, and new orders stop.
pub const FEE_OBSERVATION_MAX_AGE_SECONDS: u64 = 3_600;

const SCHEMA: &str = r#"
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS sequencer_pools (
    pool_id BLOB PRIMARY KEY CHECK(length(pool_id) = 32),
    registration BLOB NOT NULL,
    outpoint_set_commitment BLOB NOT NULL UNIQUE CHECK(length(outpoint_set_commitment) = 32),
    next_queue_sequence INTEGER NOT NULL CHECK(next_queue_sequence > 0),
    next_block_sequence INTEGER NOT NULL CHECK(next_block_sequence > 0),
    head_hash BLOB NOT NULL CHECK(length(head_hash) = 32),
    halted INTEGER NOT NULL DEFAULT 0 CHECK(halted IN (0, 1))
);
CREATE TABLE IF NOT EXISTS sequencer_queue (
    pool_id BLOB NOT NULL REFERENCES sequencer_pools(pool_id),
    queue_sequence INTEGER NOT NULL CHECK(queue_sequence > 0),
    order_id BLOB NOT NULL CHECK(length(order_id) = 32),
    sats_amount INTEGER NOT NULL CHECK(sats_amount > 0),
    request_commitment BLOB NOT NULL CHECK(length(request_commitment) = 32),
    status INTEGER NOT NULL DEFAULT 0 CHECK(status IN (0, 1)),
    block_sequence INTEGER,
    PRIMARY KEY(pool_id, queue_sequence),
    UNIQUE(pool_id, order_id)
);
CREATE TABLE IF NOT EXISTS sequencer_blocks (
    pool_id BLOB NOT NULL REFERENCES sequencer_pools(pool_id),
    sequence INTEGER NOT NULL CHECK(sequence > 0),
    block_hash BLOB NOT NULL CHECK(length(block_hash) = 32),
    encoded_block BLOB NOT NULL,
    PRIMARY KEY(pool_id, sequence)
);
CREATE TABLE IF NOT EXISTS sequencer_intent_auth (
    pool_id BLOB NOT NULL,
    queue_sequence INTEGER NOT NULL,
    wallet_key BLOB NOT NULL CHECK(length(wallet_key) = 32),
    wallet_nonce BLOB NOT NULL CHECK(length(wallet_nonce) = 32),
    received_at INTEGER NOT NULL CHECK(received_at > 0),
    issued_at INTEGER NOT NULL CHECK(issued_at > 0),
    expires_at INTEGER NOT NULL CHECK(expires_at > issued_at),
    signature BLOB NOT NULL CHECK(length(signature) = 64),
    PRIMARY KEY(pool_id, queue_sequence),
    UNIQUE(wallet_key, wallet_nonce),
    FOREIGN KEY(pool_id, queue_sequence)
        REFERENCES sequencer_queue(pool_id, queue_sequence) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS sequencer_intent_auth_wallet_time
    ON sequencer_intent_auth(wallet_key, received_at);
CREATE TABLE IF NOT EXISTS sequencer_order_events (
    pool_id BLOB NOT NULL REFERENCES sequencer_pools(pool_id),
    event_sequence INTEGER NOT NULL CHECK(event_sequence > 0),
    event_hash BLOB NOT NULL CHECK(length(event_hash) = 32),
    encoded_event BLOB NOT NULL,
    PRIMARY KEY(pool_id, event_sequence),
    UNIQUE(pool_id, event_hash)
);
CREATE TABLE IF NOT EXISTS sequencer_payers (
    payer_key BLOB PRIMARY KEY CHECK(length(payer_key) = 32),
    chain_genesis_hash BLOB NOT NULL CHECK(length(chain_genesis_hash) = 32),
    registration BLOB NOT NULL,
    registered_at INTEGER NOT NULL CHECK(registered_at > 0),
    valid_until INTEGER NOT NULL CHECK(valid_until > registered_at),
    suspended INTEGER NOT NULL DEFAULT 0 CHECK(suspended IN (0, 1)),
    suspension_reason TEXT CHECK(suspension_reason IS NULL OR length(suspension_reason) BETWEEN 1 AND 64)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_providers (
    provider_key BLOB PRIMARY KEY CHECK(length(provider_key) = 32),
    chain_genesis_hash BLOB NOT NULL CHECK(length(chain_genesis_hash) = 32),
    admission BLOB NOT NULL,
    registered_at INTEGER NOT NULL CHECK(registered_at > 0),
    valid_until INTEGER NOT NULL CHECK(valid_until > registered_at)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_committee_seats (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    committee_key BLOB NOT NULL CHECK(length(committee_key) = 32),
    operator_key BLOB NOT NULL CHECK(length(operator_key) = 32),
    class INTEGER NOT NULL CHECK(class IN (1, 2)),
    record BLOB NOT NULL,
    PRIMARY KEY (pool_id, committee_key),
    UNIQUE (pool_id, operator_key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_judge_draws (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    order_id BLOB NOT NULL CHECK(length(order_id) = 32),
    round INTEGER NOT NULL CHECK(round BETWEEN 1 AND 4),
    step INTEGER NOT NULL CHECK(step IN (1, 2, 3, 4)),
    entropy BLOB NOT NULL CHECK(length(entropy) = 32),
    opened_at INTEGER NOT NULL CHECK(opened_at > 0),
    deadline INTEGER NOT NULL CHECK(deadline > opened_at),
    closed INTEGER NOT NULL DEFAULT 0 CHECK(closed IN (0, 1)),
    PRIMARY KEY (pool_id, order_id, round)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_judge_draw_members (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    order_id BLOB NOT NULL CHECK(length(order_id) = 32),
    round INTEGER NOT NULL CHECK(round BETWEEN 1 AND 4),
    judge_key BLOB NOT NULL CHECK(length(judge_key) = 32),
    answered_at INTEGER CHECK(answered_at IS NULL OR answered_at > 0),
    PRIMARY KEY (pool_id, order_id, round, judge_key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_ledger_heads (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    number INTEGER NOT NULL CHECK(number > 0),
    head_hash BLOB NOT NULL CHECK(length(head_hash) = 32),
    encoded BLOB NOT NULL,
    PRIMARY KEY (pool_id, number),
    UNIQUE (pool_id, head_hash)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_head_countersignatures (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    head_hash BLOB NOT NULL CHECK(length(head_hash) = 32),
    witness_key BLOB NOT NULL CHECK(length(witness_key) = 32),
    signature BLOB NOT NULL CHECK(length(signature) = 64),
    received_at INTEGER NOT NULL CHECK(received_at > 0),
    PRIMARY KEY (pool_id, head_hash, witness_key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_judge_candidates (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    order_id BLOB NOT NULL CHECK(length(order_id) = 32),
    round INTEGER NOT NULL CHECK(round BETWEEN 1 AND 4),
    payer_key BLOB NOT NULL CHECK(length(payer_key) = 32),
    PRIMARY KEY (pool_id, order_id, round, payer_key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_judging_pending (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    order_id BLOB NOT NULL CHECK(length(order_id) = 32),
    seen_at_height INTEGER NOT NULL CHECK(seen_at_height >= 0),
    PRIMARY KEY (pool_id, order_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_judge_votes (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    order_id BLOB NOT NULL CHECK(length(order_id) = 32),
    round INTEGER NOT NULL CHECK(round BETWEEN 1 AND 4),
    judge_key BLOB NOT NULL CHECK(length(judge_key) = 32),
    outcome INTEGER NOT NULL CHECK(outcome IN (1, 2)),
    vote BLOB NOT NULL,
    PRIMARY KEY (pool_id, order_id, round, judge_key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_judge_decisions (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    order_id BLOB NOT NULL CHECK(length(order_id) = 32),
    decision BLOB NOT NULL,
    PRIMARY KEY (pool_id, order_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_key_holder_holds (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    order_id BLOB NOT NULL CHECK(length(order_id) = 32),
    operator_key BLOB NOT NULL CHECK(length(operator_key) = 32),
    PRIMARY KEY (pool_id, order_id, operator_key)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS sequencer_key_holder_holds_by_operator
    ON sequencer_key_holder_holds(operator_key);
CREATE TABLE IF NOT EXISTS sequencer_pool_successions (
    predecessor_pool_id BLOB PRIMARY KEY CHECK(length(predecessor_pool_id) = 32),
    successor_pool_id BLOB NOT NULL UNIQUE CHECK(length(successor_pool_id) = 32),
    spending_txid BLOB NOT NULL CHECK(length(spending_txid) = 32),
    successor_vout INTEGER NOT NULL CHECK(successor_vout >= 0),
    reason INTEGER NOT NULL CHECK(reason IN (1, 2, 3)),
    rolled_at INTEGER NOT NULL CHECK(rolled_at > 0)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_refund_destinations (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    order_id BLOB NOT NULL CHECK(length(order_id) = 32),
    script_pubkey BLOB NOT NULL CHECK(length(script_pubkey) > 0),
    PRIMARY KEY (pool_id, order_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_refund_signing (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    order_id BLOB NOT NULL CHECK(length(order_id) = 32),
    raw_transaction BLOB NOT NULL,
    leaf_script_hex TEXT NOT NULL,
    control_block_hex TEXT NOT NULL,
    sighash BLOB NOT NULL CHECK(length(sighash) >= 32 AND length(sighash) % 32 = 0),
    refund_sats INTEGER NOT NULL CHECK(refund_sats > 0),
    miner_fee_sats INTEGER NOT NULL CHECK(miner_fee_sats > 0),
    signatures_needed INTEGER NOT NULL CHECK(signatures_needed > 0),
    opened_at INTEGER NOT NULL CHECK(opened_at > 0),
    deadline INTEGER NOT NULL CHECK(deadline > opened_at),
    overdue INTEGER NOT NULL DEFAULT 0 CHECK(overdue IN (0, 1)),
    complete INTEGER NOT NULL DEFAULT 0 CHECK(complete IN (0, 1)),
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    source_txid BLOB NOT NULL CHECK(length(source_txid) = 32),
    source_vout INTEGER NOT NULL CHECK(source_vout >= 0),
    broadcast_at INTEGER CHECK(broadcast_at IS NULL OR broadcast_at > 0),
    paid_at INTEGER CHECK(paid_at IS NULL OR paid_at > 0),
    PRIMARY KEY (pool_id, order_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_pool_moves (
    pool_id BLOB PRIMARY KEY CHECK(length(pool_id) = 32),
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    target_script BLOB NOT NULL,
    key_holders INTEGER NOT NULL CHECK(key_holders IN (3, 5, 9)),
    note_sats INTEGER NOT NULL CHECK(note_sats > 0),
    note_inputs INTEGER NOT NULL CHECK(note_inputs > 0),
    provider_inputs INTEGER NOT NULL CHECK(provider_inputs > 0),
    opened_at INTEGER NOT NULL CHECK(opened_at > 0),
    new_pool_id BLOB CHECK(new_pool_id IS NULL OR length(new_pool_id) = 32)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_move_prevouts (
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    input_index INTEGER NOT NULL CHECK(input_index >= 0),
    value_sats INTEGER NOT NULL CHECK(value_sats > 0),
    script_pubkey BLOB NOT NULL,
    PRIMARY KEY (txid, input_index)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_move_witnesses (
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    input_index INTEGER NOT NULL CHECK(input_index > 0),
    witness BLOB NOT NULL,
    PRIMARY KEY (txid, input_index)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_spend_replaced (
    kind INTEGER NOT NULL CHECK(kind IN (1, 2)),
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    signed_transaction BLOB NOT NULL,
    replaced_at INTEGER NOT NULL CHECK(replaced_at > 0),
    PRIMARY KEY (kind, pool_id, txid)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_refund_replaced (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    order_id BLOB NOT NULL CHECK(length(order_id) = 32),
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    raw_transaction BLOB NOT NULL,
    sighash BLOB NOT NULL,
    miner_fee_sats INTEGER NOT NULL CHECK(miner_fee_sats > 0),
    replaced_at INTEGER NOT NULL CHECK(replaced_at > 0),
    PRIMARY KEY (pool_id, order_id, txid)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_refund_tx_signatures (
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    committee_key BLOB NOT NULL CHECK(length(committee_key) = 32),
    signature BLOB NOT NULL CHECK(length(signature) >= 64 AND length(signature) % 64 = 0),
    PRIMARY KEY (txid, committee_key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_refund_rounds (
    collateral_pool_id BLOB PRIMARY KEY CHECK(length(collateral_pool_id) = 32),
    first_seen_height INTEGER NOT NULL CHECK(first_seen_height >= 0)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_top_ups (
    txid BLOB PRIMARY KEY CHECK(length(txid) = 32),
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    raw_transaction BLOB NOT NULL,
    sighash BLOB NOT NULL CHECK(length(sighash) = 32),
    leaf_script_hex TEXT NOT NULL,
    control_block_hex TEXT NOT NULL,
    collateral_sats INTEGER NOT NULL CHECK(collateral_sats > 0),
    new_collateral_sats INTEGER NOT NULL CHECK(new_collateral_sats > collateral_sats),
    miner_fee_sats INTEGER NOT NULL CHECK(miner_fee_sats > 0),
    provider_inputs INTEGER NOT NULL CHECK(provider_inputs > 0),
    signatures_needed INTEGER NOT NULL CHECK(signatures_needed > 0),
    opened_at INTEGER NOT NULL CHECK(opened_at > 0),
    deadline INTEGER NOT NULL CHECK(deadline > opened_at),
    signed_transaction BLOB,
    broadcast_at INTEGER,
    closed INTEGER NOT NULL DEFAULT 0 CHECK(closed IN (0, 1))
);
CREATE INDEX IF NOT EXISTS sequencer_top_ups_by_pool ON sequencer_top_ups(pool_id, opened_at);
CREATE TABLE IF NOT EXISTS sequencer_top_up_prevouts (
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    input_index INTEGER NOT NULL CHECK(input_index >= 0),
    value_sats INTEGER NOT NULL CHECK(value_sats > 0),
    script_pubkey BLOB NOT NULL,
    PRIMARY KEY (txid, input_index)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_top_up_signatures (
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    committee_key BLOB NOT NULL CHECK(length(committee_key) = 32),
    signature BLOB NOT NULL CHECK(length(signature) = 64),
    PRIMARY KEY (txid, committee_key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_top_up_witnesses (
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    input_index INTEGER NOT NULL CHECK(input_index > 0),
    witness BLOB NOT NULL,
    PRIMARY KEY (txid, input_index)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_judging_duty (
    payer_key BLOB PRIMARY KEY CHECK(length(payer_key) = 32),
    missed_since_served INTEGER NOT NULL CHECK(missed_since_served >= 0)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_order_relay (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    order_id BLOB NOT NULL CHECK(length(order_id) = 32),
    signed_intent BLOB NOT NULL,
    bolt11 TEXT CHECK(bolt11 IS NULL OR length(bolt11) BETWEEN 1 AND 2048),
    terms BLOB,
    signed_binding BLOB,
    signed_offer BLOB,
    delivered_at INTEGER CHECK(delivered_at IS NULL OR delivered_at > 0),
    accepted_offer BLOB,
    accepted_at INTEGER CHECK(accepted_at IS NULL OR accepted_at > 0),
    PRIMARY KEY (pool_id, order_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_pool_scripts (
    pool_id BLOB PRIMARY KEY CHECK(length(pool_id) = 32),
    script_pubkey BLOB NOT NULL,
    leaf_script_hex TEXT NOT NULL,
    control_block_hex TEXT NOT NULL,
    key_holders INTEGER NOT NULL,
    threshold INTEGER NOT NULL,
    full_note_sats INTEGER NOT NULL CHECK(full_note_sats > 0)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_pool_notes (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    vout INTEGER NOT NULL CHECK(vout >= 0),
    value_sats INTEGER NOT NULL CHECK(value_sats > 0),
    PRIMARY KEY (pool_id, txid, vout)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_order_notes (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    order_id BLOB NOT NULL CHECK(length(order_id) = 32),
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    vout INTEGER NOT NULL CHECK(vout >= 0),
    value_sats INTEGER NOT NULL CHECK(value_sats > 0),
    PRIMARY KEY (pool_id, order_id, txid, vout)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS sequencer_order_notes_by_note ON sequencer_order_notes(txid, vout);
CREATE TABLE IF NOT EXISTS sequencer_presigned_refunds (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    order_id BLOB NOT NULL CHECK(length(order_id) = 32),
    feerate INTEGER NOT NULL CHECK(feerate > 0),
    fee_sats INTEGER NOT NULL CHECK(fee_sats > 0),
    raw_transaction BLOB NOT NULL,
    sighashes BLOB NOT NULL,
    provider_signatures BLOB NOT NULL,
    PRIMARY KEY (pool_id, order_id, feerate)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_pool_exits (
    pool_id BLOB PRIMARY KEY CHECK(length(pool_id) = 32),
    requested_at INTEGER NOT NULL CHECK(requested_at > 0),
    release_after INTEGER NOT NULL CHECK(release_after >= requested_at),
    raw_transaction BLOB,
    sighashes BLOB,
    released_sats INTEGER,
    miner_fee_sats INTEGER,
    signatures_needed INTEGER,
    opened_at INTEGER,
    broadcast_at INTEGER,
    released_at INTEGER
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_note_renewals (
    pool_id BLOB PRIMARY KEY CHECK(length(pool_id) = 32),
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    raw_transaction BLOB NOT NULL,
    sighashes BLOB NOT NULL,
    renewed_sats INTEGER NOT NULL CHECK(renewed_sats > 0),
    miner_fee_sats INTEGER NOT NULL CHECK(miner_fee_sats > 0),
    signatures_needed INTEGER NOT NULL CHECK(signatures_needed > 0),
    opened_at INTEGER NOT NULL,
    broadcast_at INTEGER
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_note_heights (
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    vout INTEGER NOT NULL CHECK(vout >= 0),
    height INTEGER NOT NULL CHECK(height >= 0),
    PRIMARY KEY (txid, vout)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_chain_tip (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    height INTEGER NOT NULL CHECK(height >= 0)
);
CREATE TABLE IF NOT EXISTS sequencer_exit_signatures (
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    signer_key BLOB NOT NULL CHECK(length(signer_key) = 32),
    signatures BLOB NOT NULL CHECK(length(signatures) >= 64 AND length(signatures) % 64 = 0),
    PRIMARY KEY (txid, signer_key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_evidence (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    order_id BLOB NOT NULL CHECK(length(order_id) = 32),
    round INTEGER NOT NULL CHECK(round BETWEEN 1 AND 4),
    party INTEGER NOT NULL CHECK(party IN (1, 2)),
    record BLOB NOT NULL,
    sealed BLOB NOT NULL,
    filed_at INTEGER NOT NULL CHECK(filed_at > 0),
    PRIMARY KEY (pool_id, order_id, round, party)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_provider_rails (
    provider_key BLOB PRIMARY KEY CHECK(length(provider_key) = 32),
    sequence INTEGER NOT NULL CHECK(sequence > 0),
    encoded BLOB NOT NULL,
    received_at INTEGER NOT NULL CHECK(received_at > 0)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_order_rails (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    order_id BLOB NOT NULL CHECK(length(order_id) = 32),
    rail_name TEXT NOT NULL,
    rail_id BLOB NOT NULL CHECK(length(rail_id) = 32),
    proof INTEGER NOT NULL CHECK(proof BETWEEN 1 AND 3),
    rails_sequence INTEGER NOT NULL CHECK(rails_sequence > 0),
    PRIMARY KEY (pool_id, order_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_statement_delays (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    order_id BLOB NOT NULL CHECK(length(order_id) = 32),
    party INTEGER NOT NULL CHECK(party IN (1, 2)),
    record BLOB NOT NULL,
    filed_at INTEGER NOT NULL CHECK(filed_at > 0),
    PRIMARY KEY (pool_id, order_id, party)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_standbys (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    position INTEGER NOT NULL CHECK(position >= 0),
    sequencer_key BLOB NOT NULL CHECK(length(sequencer_key) = 32),
    service TEXT NOT NULL,
    PRIMARY KEY(pool_id, position)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_takeover_approvals (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    committee_key BLOB NOT NULL CHECK(length(committee_key) = 32),
    record BLOB NOT NULL,
    PRIMARY KEY(pool_id, committee_key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_takeovers (
    pool_id BLOB PRIMARY KEY CHECK(length(pool_id) = 32),
    new_pool_id BLOB CHECK(new_pool_id IS NULL OR length(new_pool_id) = 32),
    old_sequencer_key BLOB NOT NULL CHECK(length(old_sequencer_key) = 32),
    new_sequencer_key BLOB NOT NULL CHECK(length(new_sequencer_key) = 32),
    last_head_hash BLOB NOT NULL CHECK(length(last_head_hash) = 32),
    approvals BLOB NOT NULL,
    recorded_at INTEGER NOT NULL CHECK(recorded_at > 0)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_carry_snapshots (
    pool_id BLOB PRIMARY KEY CHECK(length(pool_id) = 32),
    head_hash BLOB NOT NULL CHECK(length(head_hash) = 32),
    snapshot TEXT NOT NULL,
    fetched_at INTEGER NOT NULL CHECK(fetched_at > 0)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_block_proposals (
    pool_id BLOB PRIMARY KEY CHECK(length(pool_id) = 32),
    sequence INTEGER NOT NULL CHECK(sequence > 0),
    block_hash BLOB NOT NULL CHECK(length(block_hash) = 32),
    encoded_block BLOB NOT NULL,
    answered TEXT NOT NULL,
    notes TEXT NOT NULL,
    proposed_at INTEGER NOT NULL CHECK(proposed_at > 0),
    event_count INTEGER NOT NULL DEFAULT 0,
    event_hash BLOB NOT NULL DEFAULT X'0000000000000000000000000000000000000000000000000000000000000000'
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_pinned_events (
    pool_id BLOB PRIMARY KEY CHECK(length(pool_id) = 32),
    event_count INTEGER NOT NULL CHECK(event_count >= 0),
    block_sequence INTEGER NOT NULL CHECK(block_sequence > 0)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_block_signatures (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    sequence INTEGER NOT NULL CHECK(sequence > 0),
    committee_key BLOB NOT NULL CHECK(length(committee_key) = 32),
    block_hash BLOB NOT NULL CHECK(length(block_hash) = 32),
    encoded BLOB NOT NULL,
    PRIMARY KEY (pool_id, sequence, committee_key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_carried_acceptances (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    order_id BLOB NOT NULL CHECK(length(order_id) = 32),
    accepted_at INTEGER NOT NULL CHECK(accepted_at > 0),
    PRIMARY KEY (pool_id, order_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_adopted_pools (
    pool_id BLOB PRIMARY KEY CHECK(length(pool_id) = 32),
    old_sequencer_key BLOB NOT NULL CHECK(length(old_sequencer_key) = 32),
    new_sequencer_key BLOB NOT NULL CHECK(length(new_sequencer_key) = 32),
    carried_events INTEGER NOT NULL CHECK(carried_events >= 0),
    adopted_at INTEGER NOT NULL CHECK(adopted_at > 0)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_faults (
    sequencer_key BLOB PRIMARY KEY CHECK(length(sequencer_key) = 32),
    conflict TEXT NOT NULL,
    fault BLOB NOT NULL,
    filed_at INTEGER NOT NULL CHECK(filed_at > 0)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_handovers (
    pool_id BLOB PRIMARY KEY CHECK(length(pool_id) = 32),
    old_sequencer_key BLOB NOT NULL CHECK(length(old_sequencer_key) = 32),
    new_sequencer_key BLOB NOT NULL CHECK(length(new_sequencer_key) = 32),
    fault_hash BLOB NOT NULL CHECK(length(fault_hash) = 32),
    last_head_hash BLOB NOT NULL CHECK(length(last_head_hash) = 32),
    approvals BLOB NOT NULL,
    recorded_at INTEGER NOT NULL CHECK(recorded_at > 0)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_payment_proofs (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    order_id BLOB NOT NULL CHECK(length(order_id) = 32),
    preimage BLOB NOT NULL CHECK(length(preimage) = 32),
    recorded_at INTEGER NOT NULL CHECK(recorded_at > 0),
    PRIMARY KEY (pool_id, order_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sequencer_payer_blocks (
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    payer_key BLOB NOT NULL CHECK(length(payer_key) = 32),
    blocked INTEGER NOT NULL CHECK(blocked IN (0, 1)),
    issued_at INTEGER NOT NULL CHECK(issued_at > 0),
    record BLOB NOT NULL,
    PRIMARY KEY (pool_id, payer_key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS chain_fee_observations (
    genesis_hash BLOB PRIMARY KEY CHECK(length(genesis_hash) = 32),
    feerate_sat_per_vb INTEGER NOT NULL CHECK(feerate_sat_per_vb > 0),
    tip_height INTEGER NOT NULL CHECK(tip_height >= 0),
    observed_at INTEGER NOT NULL CHECK(observed_at > 0)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS collateral_pool_halts (
    genesis_hash BLOB NOT NULL CHECK(length(genesis_hash) = 32),
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    reason_code TEXT NOT NULL CHECK(length(reason_code) BETWEEN 1 AND 64),
    halted_at_unix INTEGER NOT NULL CHECK(halted_at_unix >= 0),
    PRIMARY KEY (genesis_hash, pool_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS collateral_pool_pauses (
    genesis_hash BLOB NOT NULL CHECK(length(genesis_hash) = 32),
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    reason_code TEXT NOT NULL CHECK(length(reason_code) BETWEEN 1 AND 64),
    paused_at_unix INTEGER NOT NULL CHECK(paused_at_unix >= 0),
    PRIMARY KEY (genesis_hash, pool_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS collateral_pool_committees (
    genesis_hash BLOB NOT NULL CHECK(length(genesis_hash) = 32),
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    key_holders INTEGER NOT NULL CHECK(key_holders IN (3, 5, 9)),
    PRIMARY KEY (genesis_hash, pool_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS collateral_pool_verifications (
    genesis_hash BLOB NOT NULL CHECK(length(genesis_hash) = 32),
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 32),
    outpoint_set_commitment BLOB NOT NULL CHECK(length(outpoint_set_commitment) = 32),
    collateral_sats INTEGER NOT NULL CHECK(collateral_sats > 0),
    verification_reference BLOB NOT NULL CHECK(length(verification_reference) = 32),
    tip_height INTEGER NOT NULL CHECK(tip_height >= 0),
    tip_hash BLOB NOT NULL CHECK(length(tip_hash) = 32),
    PRIMARY KEY (genesis_hash, pool_id)
) WITHOUT ROWID;
"#;

#[derive(Debug)]
pub enum SequencerStoreError {
    Database(rusqlite::Error),
    Protocol(ProtocolError),
    Corrupt(&'static str),
    UnknownPool,
    PoolAlreadyRegistered,
    CollateralSetAlreadyRegistered,
    CollateralNotVerified,
    BitcoinVerification(crate::bitcoin::BitcoinVerificationError),
    PoolHalted,
    /// The last collateral check could not be completed. New orders and
    /// blocks wait until a clean check lifts the pause.
    PoolPaused,
    WrongSequencer,
    InvalidIntent,
    PayerNotRegistered,
    PayerSuspended,
    InvalidPayerRegistration,
    ReplayedIntent,
    RateLimited,
    DuplicateOrder,
    InvalidLifecycleAction,
    OrderNotAccepted,
    RelayAccessDenied,
    InvalidOrderPackage,
    OrderPackageAlreadyDelivered,
    OrderPackageNotDelivered,
    FiatOfferExpired,
    FiatOfferAlreadyAccepted,
    FiatOfferNotAccepted,
    PayerExposureLimit,
    FeeReserveInsufficient,
    FeeObservationStale,
    InvalidFeeObservation,
    PayerBlockedByProvider,
    InvalidPayerBlock,
    StalePayerBlock,
    InvalidProviderAdmission,
    ProviderNotAdmitted,
    InvalidCommitteeSeat,
    CommitteeRule(CommitteeRuleError),
    CommitteeSeatsMissing,
    JudgingDutyHold,
    ProviderJudgingHold,
    InvalidJudgeVote,
    JudgeVoteAlreadyCast,
    CaseAlreadyDecided,
    RefundNotDecided,
    RefundDestinationMissing,
    InvalidRefundDestination,
    RefundSigningAlreadyOpen,
    RefundAlreadyInFlight,
    RefundSigningNotOpen,
    InvalidRefundSignature,
    CollateralRequestMismatch,
    RefundTransaction(crate::bitcoin_tx::FixedPayoutError),
    PoolBelowFloor,
    /// The pool already has a top-up out for signing.
    TopUpAlreadyOpen,
    /// The preimage does not hash to the payment hash in the order's Terms.
    InvalidPaymentPreimage,
    /// The rails list is malformed or not signed by its provider.
    InvalidProviderRails,
    /// The provider asked to exit: the pool takes no new orders.
    PoolExiting,
    /// No exit was asked for this pool.
    ExitNotRequested,
    /// The three weeks for appeals after an exit request have not passed.
    ExitWindowOpen,
    /// An order, refund or top-up of the pool is still open.
    ExitBlockedByOpenItems,
    /// The release does not fit, or a signature is not the provider's or a
    /// key holder's over every input.
    InvalidExitRelease,
    /// A refund, top-up or exit of the pool is under way: its notes are not
    /// renewed now.
    RenewalBlocked,
    /// The pool has no renewal out for signing.
    RenewalNotOpen,
    /// The renewal does not fit (no free note, or the fee does not fit in
    /// the last note), or a signature is not the provider's or a key
    /// holder's over every input.
    InvalidRenewal,
    /// The pool's notes are being renewed.
    RenewalOpen,
    /// The note that a statement was asked for and has not come is not the
    /// order's side's, or is not for the first round.
    InvalidStatementDelay,
    /// This side already filed a different such note.
    StatementAlreadyDelayed,
    /// A proof that this sequencer key signed two records has been shown.
    /// The key takes no new orders and opens no new pools.
    SequencerKeyFrozen,
    /// A handover is for a frozen key; this one has no proof against it.
    SequencerNotFrozen,
    InvalidHandover,
    /// A pool is handed over only once nothing is open in it.
    HandoverBlockedByOpenItems,
    /// The pool moved to another sequencer key.
    PoolHandedOver,
    /// The takeover is not confirmed by enough of the pool's key holders
    /// for one of its standbys.
    InvalidTakeover,
    /// The copy of a pool's open orders is malformed, or does not end at
    /// the head the key holders named.
    InvalidCarry,
    /// A key holder's signature on a block is invalid, not from one of the
    /// pool's key holders, or not on the block waiting for them.
    InvalidBlockSignature,
    /// A pool must open as twenty equal notes, one twentieth of its
    /// collateral each.
    CollateralNotInNotes,
    /// The pool is not held as notes.
    PoolNotHeldAsNotes,
    /// The order was given no notes.
    OrderHasNoNotes,
    /// The refunds signed in advance are missing a level or an input, or a
    /// signature is not the provider's over that input.
    InvalidPresignedRefund,
    /// The provider has not signed the order's refund in advance.
    RefundNotPresigned,
    /// The evidence record or its sealed statement does not fit the order,
    /// the round or its judges.
    InvalidEvidence,
    /// The party has already filed something else for this round.
    EvidenceAlreadyFiled,
    /// The round's evidence window has closed, or this party may not file in
    /// it.
    EvidenceWindowClosed,
    /// Votes are refused until the evidence window closes.
    EvidenceWindowOpen,
    /// A vote for a side that filed nothing while the other side filed.
    VoteForSilentParty,
    /// A rails list must have a higher sequence than the one already held.
    StaleProviderRails,
    /// The offer names a rail the provider has not listed, or lists in
    /// another currency.
    RailNotListed,
    /// The pool has no signed head with this hash.
    UnknownLedgerHead,
    /// The countersignature is not a key holder's of this pool over this
    /// head.
    InvalidHeadCountersignature,
    /// A refund is to be paid from this collateral first; a top-up can be
    /// asked for once it is paid.
    TopUpWaitsForRefund,
    /// The pool has no top-up in progress.
    TopUpNotOpen,
    /// The signature is not a committee key's over the top-up transaction.
    InvalidTopUpSignature,
    /// The witness is for no input of the provider's, or the top-up was
    /// already broadcast.
    InvalidTopUpWitness,
    TopUpTransaction(crate::bitcoin_tx::StageUpError),
    PoolRetired,
    InvalidSuccession,
    SuccessorAlreadyRegistered,
    CommitteeStageUnknown,
    OrderNotAppealed,
    JudgingAlreadyOpen,
    JudgingNotOpen,
    NotADrawnJudge,
    JudgingStalled,
    IntegerRange,
    LockPoisoned,
}

impl std::fmt::Display for SequencerStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Database(e) => write!(f, "sequencer database error: {e}"),
            Self::Protocol(e) => write!(f, "invalid sequencer record: {e}"),
            Self::Corrupt(e) => write!(f, "sequencer database integrity error: {e}"),
            Self::UnknownPool => f.write_str("unknown pool"),
            Self::PoolAlreadyRegistered => f.write_str("pool is already registered"),
            Self::CollateralSetAlreadyRegistered => {
                f.write_str("collateral set is already assigned to a pool")
            }
            Self::CollateralNotVerified => {
                f.write_str("pool collateral has no matching Bitcoin verification record")
            }
            Self::BitcoinVerification(error) => {
                write!(f, "Bitcoin collateral verification failed: {error:?}")
            }
            Self::PoolHalted => f.write_str("pool is halted"),
            Self::PoolPaused => {
                f.write_str("pool is paused until its collateral is checked again")
            }
            Self::WrongSequencer => f.write_str("record uses a different sequencer key"),
            Self::InvalidIntent => f.write_str("invalid order intent"),
            Self::PayerNotRegistered => {
                f.write_str("intent was signed by a key with no current payer registration")
            }
            Self::PayerSuspended => f.write_str("payer is suspended"),
            Self::InvalidPayerRegistration => {
                f.write_str("payer registration is invalid, expired, or older than the stored one")
            }
            Self::ReplayedIntent => f.write_str("wallet nonce was already used"),
            Self::RateLimited => f.write_str("wallet or pool request limit was reached"),
            Self::DuplicateOrder => f.write_str("order ID was already submitted to this pool"),
            Self::InvalidLifecycleAction => {
                f.write_str("lifecycle action is invalid for this order")
            }
            Self::OrderNotAccepted => {
                f.write_str("order has no accepted entry in a committed pool block")
            }
            Self::RelayAccessDenied => {
                f.write_str("relay access request is invalid or not from a party to this order")
            }
            Self::InvalidOrderPackage => {
                f.write_str("order package does not match the accepted intent, pool, or provider")
            }
            Self::OrderPackageAlreadyDelivered => {
                f.write_str("a different order package was already delivered for this order")
            }
            Self::OrderPackageNotDelivered => {
                f.write_str("the provider has not delivered an order package for this order")
            }
            Self::FiatOfferExpired => f.write_str("fiat offer is outside its validity window"),
            Self::FiatOfferAlreadyAccepted => {
                f.write_str("a different acceptance is already recorded for this order")
            }
            Self::FiatOfferNotAccepted => f.write_str(
                "FIAT_PAID refused: no payer-accepted fiat offer is recorded for this order",
            ),
            Self::PayerExposureLimit => {
                f.write_str("payer's queued and open orders would exceed its limit in this pool")
            }
            Self::FeeReserveInsufficient => {
                f.write_str("fee reserve cannot refund every open order at the current feerate")
            }
            Self::FeeObservationStale => {
                f.write_str("the last Bitcoin fee reading is too old to admit new orders")
            }
            Self::InvalidFeeObservation => f.write_str("fee reading is zero or malformed"),
            Self::PayerBlockedByProvider => {
                f.write_str("this pool's provider does not accept new orders from this payer")
            }
            Self::InvalidPayerBlock => f.write_str(
                "payer block is invalid, future-dated, or not from this pool's provider",
            ),
            Self::StalePayerBlock => {
                f.write_str("a newer payer block instruction is already recorded")
            }
            Self::InvalidProviderAdmission => f.write_str(
                "provider admission is invalid, expired, or not from this sequencer's registrar",
            ),
            Self::ProviderNotAdmitted => {
                f.write_str("provider has no current admission on this chain")
            }
            Self::InvalidCommitteeSeat => f.write_str(
                "committee seats do not match the pool's committee keys or their holders",
            ),
            Self::CommitteeRule(error) => write!(f, "committee rule refused the pool: {error:?}"),
            Self::CommitteeSeatsMissing => f.write_str(
                "pool has a committee on Bitcoin but no checked seat record for every key",
            ),
            Self::JudgingDutyHold => f.write_str(
                "payer skipped too many judging draws; new orders are held until it serves on a case",
            ),
            Self::ProviderJudgingHold => f.write_str(
                "the pool's provider holds a key to another pool and has not voted on a case or signed a refund there; new orders are held until it does",
            ),
            Self::InvalidJudgeVote => {
                f.write_str("judge vote does not match the open draw for this order")
            }
            Self::JudgeVoteAlreadyCast => {
                f.write_str("this judge already cast a different vote in this round")
            }
            Self::CaseAlreadyDecided => f.write_str("the case is already decided"),
            Self::RefundNotDecided => f.write_str("no final decision refunds this order"),
            Self::RefundDestinationMissing => {
                f.write_str("the payer has not revealed the refund destination for this order")
            }
            Self::InvalidRefundDestination => f.write_str(
                "refund destination does not open the commitment in the order's signed intent",
            ),
            Self::RefundSigningAlreadyOpen => {
                f.write_str("the refund transaction for this order is already out for signing")
            }
            Self::RefundAlreadyInFlight => f.write_str(
                "a refund transaction already spends this collateral output; later refunds wait for its successor",
            ),
            Self::RefundSigningNotOpen => {
                f.write_str("no refund transaction is out for signing for this order")
            }
            Self::InvalidRefundSignature => f.write_str(
                "signature is not by a committee key of this pool over this refund transaction",
            ),
            Self::CollateralRequestMismatch => f.write_str(
                "collateral description does not match the registered pool, or is not a single active output",
            ),
            Self::RefundTransaction(error) => {
                write!(f, "refund transaction could not be built: {error:?}")
            }
            Self::PoolBelowFloor => f.write_str(
                "pool collateral is below half its stage's size after refunds; new orders wait for the provider's top-up",
            ),
            Self::TopUpAlreadyOpen => {
                f.write_str("the pool already has a top-up out for signing")
            }
            Self::TopUpWaitsForRefund => f.write_str(
                "a refund is to be paid from this collateral first; ask for the top-up once it is paid",
            ),
            Self::TopUpNotOpen => f.write_str("the pool has no top-up in progress"),
            Self::PoolExiting => {
                f.write_str("the provider is leaving: this pool takes no new orders")
            }
            Self::ExitNotRequested => f.write_str("no exit was asked for this pool"),
            Self::ExitWindowOpen => f.write_str(
                "the three weeks for appeals after the exit request have not passed",
            ),
            Self::ExitBlockedByOpenItems => f.write_str(
                "an order, refund or top-up of this pool is still open; the notes stay until it is settled",
            ),
            Self::InvalidExitRelease => f.write_str(
                "the release does not fit, or a signature is not the provider's or a key holder's over every input",
            ),
            Self::RenewalBlocked => f.write_str(
                "a refund, top-up or exit of this pool is under way; its notes are renewed after it",
            ),
            Self::RenewalNotOpen => f.write_str("the pool has no renewal out for signing"),
            Self::InvalidRenewal => f.write_str(
                "the renewal does not fit, or a signature is not the provider's or a key holder's over every input",
            ),
            Self::RenewalOpen => f.write_str("the pool's notes are being renewed"),
            Self::InvalidStatementDelay => f.write_str(
                "the note that a statement was asked for is not signed by the order's side, or is not for the first round",
            ),
            Self::SequencerKeyFrozen => f.write_str(
                "this sequencer key is frozen: a proof that it signed two records was shown",
            ),
            Self::SequencerNotFrozen => {
                f.write_str("no proof against this sequencer key has been shown")
            }
            Self::InvalidHandover => f.write_str(
                "the handover is not approved by enough of the pool's key holders for one new key",
            ),
            Self::HandoverBlockedByOpenItems => {
                f.write_str("the pool still has something open; it is handed over once nothing is")
            }
            Self::InvalidTakeover => f.write_str(
                "the takeover is not confirmed by enough of the pool's key holders for one of its standbys",
            ),
            Self::PoolHandedOver => f.write_str("the pool moved to another sequencer key"),
            Self::InvalidBlockSignature => f.write_str(
                "the signature is not one of the pool's key holders' on the block waiting for them",
            ),
            Self::InvalidCarry => f.write_str(
                "the copy of the pool's open orders is malformed or does not end at the head the key holders named",
            ),
            Self::StatementAlreadyDelayed => {
                f.write_str("this side already filed a note that its statement was delayed")
            }
            Self::CollateralNotInNotes => f.write_str(
                "the pool must open as twenty equal notes, one twentieth of its collateral each",
            ),
            Self::PoolNotHeldAsNotes => f.write_str("the pool is not held as notes"),
            Self::OrderHasNoNotes => f.write_str("the order was given no notes"),
            Self::InvalidPresignedRefund => f.write_str(
                "the refunds signed in advance need every fee level and every input, each signed by the provider",
            ),
            Self::RefundNotPresigned => {
                f.write_str("the provider has not signed this order's refund in advance")
            }
            Self::InvalidEvidence => f.write_str(
                "the evidence does not fit this order, round or its judges, or is not signed by the party",
            ),
            Self::EvidenceAlreadyFiled => {
                f.write_str("this party has already filed other evidence for this round")
            }
            Self::EvidenceWindowClosed => {
                f.write_str("the evidence window is closed for this party")
            }
            Self::EvidenceWindowOpen => f.write_str(
                "votes open when both sides have filed their evidence or 12 hours after the draw",
            ),
            Self::VoteForSilentParty => f.write_str(
                "a side that filed no evidence while the other side did cannot win",
            ),
            Self::InvalidProviderRails => f.write_str(
                "the rails list is malformed, dated in the future, or not signed by its provider",
            ),
            Self::StaleProviderRails => f.write_str(
                "a newer rails list is already held for this provider",
            ),
            Self::RailNotListed => f.write_str(
                "the offer's rail is not on the provider's rails list in that currency",
            ),
            Self::InvalidPaymentPreimage => f.write_str(
                "the preimage does not hash to the payment hash in the order's Terms",
            ),
            Self::UnknownLedgerHead => f.write_str("the pool has no signed head with this hash"),
            Self::InvalidHeadCountersignature => f.write_str(
                "the countersignature is not one of this pool's key holders' over this head",
            ),
            Self::InvalidTopUpSignature => f.write_str(
                "the signature is not one of the pool's committee keys' over the top-up transaction",
            ),
            Self::InvalidTopUpWitness => f.write_str(
                "the witness is not for one of the provider's inputs, or the top-up was already broadcast",
            ),
            Self::TopUpTransaction(error) => {
                write!(f, "top-up transaction could not be built: {error:?}")
            }
            Self::PoolRetired => f.write_str(
                "pool collateral has moved to a successor pool; new orders go there",
            ),
            Self::InvalidSuccession => f.write_str(
                "successor collateral is not the output of a paid refund or a top-up of this pool",
            ),
            Self::SuccessorAlreadyRegistered => {
                f.write_str("this pool already has a registered successor")
            }
            Self::CommitteeStageUnknown => {
                f.write_str("no committee stage is recorded for this pool")
            }
            Self::OrderNotAppealed => f.write_str("order is not under appeal"),
            Self::JudgingAlreadyOpen => f.write_str("judges were already drawn for this order"),
            Self::JudgingNotOpen => f.write_str("no judging draw is open for this order"),
            Self::NotADrawnJudge => {
                f.write_str("key is not a judge in the open draw, or the draw's time has passed")
            }
            Self::JudgingStalled => f.write_str(
                "the pool's key holders did not answer; the case needs escalation",
            ),
            Self::IntegerRange => f.write_str("integer is outside SQLite's signed range"),
            Self::LockPoisoned => f.write_str("sequencer database lock was poisoned"),
        }
    }
}

impl std::error::Error for SequencerStoreError {}
impl From<rusqlite::Error> for SequencerStoreError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Database(value)
    }
}
impl From<ProtocolError> for SequencerStoreError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueueReceipt {
    pub pool_id: PoolId,
    pub order_id: [u8; 32],
    pub queue_sequence: u64,
}

/// Service-side standing of a registered payer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PayerStanding {
    Active,
    Suspended,
    Expired,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PayerStatus {
    pub registration: SignedPayerRegistrationV1,
    pub standing: PayerStanding,
}

/// Where one order stands, from the sequencer's own signed records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OrderPhase {
    /// Submitted, waiting for the next pool block.
    Queued,
    /// A block refused it. It never consumed capacity.
    Rejected,
    /// Accepted; the provider has not reported delivery.
    Open,
    /// Delivery reported; the appeal window is running.
    Paid,
    /// The payer appealed. Capacity stays reserved.
    Appealed,
    /// Released after the appeal window passed with no appeal.
    Released,
    /// Appealed, and the judges ruled no refund. Closed; capacity released.
    Dismissed,
    /// Appealed, the judges ruled a refund, and the refund confirmed on
    /// Bitcoin. Closed; capacity released.
    Refunded,
}

impl OrderPhase {
    /// Whether the order still counts against the payer and the pool.
    #[must_use]
    pub const fn holds_exposure(self) -> bool {
        matches!(
            self,
            Self::Queued | Self::Open | Self::Paid | Self::Appealed
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct OrderSummary {
    order_id: [u8; 32],
    payer_key: [u8; 32],
    sats: u64,
    phase: OrderPhase,
}

/// What the fee gauge says about one pool right now.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FeeGaugeState {
    /// No fee reading has ever been recorded for this chain, so the gauge is
    /// not running and the registered reserve is not being checked.
    NotObserved,
    /// The reserve can refund every queued and open order at the last reading.
    Sufficient,
    /// It cannot. New orders are refused until orders close or fees fall.
    Short,
    /// The last reading is too old. New orders are refused.
    Stale,
}

/// The last fee reading and what it requires of one pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FeeGauge {
    pub state: FeeGaugeState,
    pub feerate_sat_per_vb: Option<u64>,
    pub observed_at: Option<u64>,
    /// Reserve needed for the pool's queued and open orders at that feerate.
    pub required_reserve_sats: Option<u64>,
}

/// Public solvency and track-record view of one pool, computed from the
/// registration, the collateral verification state and the signed ledger.
///
/// `covered` is true only when the collateral is currently verified, the pool
/// is not halted, every queued and open order fits inside the net base, and
/// the fee gauge does not report the reserve short or its reading stale.
/// The track record counts what this sequencer recorded. It cannot show a
/// delivery that was never disputed but never happened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PoolStatus {
    pub collateral_sats: u64,
    pub fee_reserve_sats: u64,
    pub net_base_sats: u64,
    pub aggregate_cap_sats: u64,
    pub payer_cap_sats: u64,
    pub queued_sats: u64,
    pub open_exposure_sats: u64,
    pub collateral_verified: bool,
    pub halted: bool,
    /// True while the last collateral check could not be completed. New
    /// orders wait; the next clean check lifts it.
    pub paused: bool,
    pub covered: bool,
    /// The committee stage the collateral verifier recorded for this pool,
    /// or `None` if no verifier has recorded one.
    pub committee_stage: Option<CommitteeStage>,
    /// True while the pool's provider, as a key holder of another pool, has
    /// left a case there unanswered past its time. New orders are refused.
    pub held_for_judging: bool,
    /// True when the collateral is below the stage's fixed size, as it is
    /// after a refund until the provider tops it up. New orders are refused.
    pub below_stage_size: bool,
    /// True when the pool holds less than half its stage's size. New orders
    /// are refused until the provider tops it up.
    pub below_floor: bool,
    /// Set once this pool's collateral has moved on: the pool that holds it
    /// now. This pool takes no new orders.
    pub successor_pool_id: Option<PoolId>,
    pub fee_gauge: FeeGauge,
    pub orders_accepted: u64,
    pub orders_open: u64,
    pub orders_closed_without_appeal: u64,
    pub orders_appealed: u64,
    /// Appealed orders the judges ruled for the payer and whose refund has
    /// confirmed on Bitcoin. Also counted in `orders_appealed`.
    pub orders_refunded: u64,
    /// Share of finished orders that closed with no appeal, in basis points.
    /// `None` until at least one order has finished.
    pub no_appeal_rate_bps: Option<u32>,
}

/// The judges asked to decide one appealed order, and by when.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JudgeDraw {
    /// 1 for the first draw, counting up with each step taken.
    pub round: u8,
    pub step: JudgeStep,
    pub opened_at: u64,
    pub deadline: u64,
    /// Identity keys of the judges, in drawn order, with when each answered.
    pub judges: Vec<([u8; 32], Option<u64>)>,
}

/// Why a pool's collateral moved to a new output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SuccessionReason {
    /// A decided refund was paid out of the collateral. Wire code 1.
    RefundPaid,
    /// The provider topped the collateral back up. Wire code 2.
    TopUp,
    /// The provider and the key holders renewed the pool's free notes, so
    /// no note's six-month door opens while the pool runs. Wire code 3.
    Renewal,
}

/// A pool's collateral moved: the predecessor is retired and the successor
/// pool holds the collateral, under the same provider and committee.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PoolSuccession {
    pub predecessor_pool_id: PoolId,
    pub successor_pool_id: PoolId,
    /// The transaction that spent the predecessor's collateral.
    pub spending_txid: [u8; 32],
    /// Which of its outputs is the successor's collateral.
    pub successor_vout: u32,
    pub reason: SuccessionReason,
    pub rolled_at: u64,
}

/// A decided refund that is out for the key holders' signatures.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefundSigning {
    /// The unsigned refund transaction, consensus-serialized.
    pub raw_transaction: Vec<u8>,
    /// The message each key signs for the first input (BIP341, default
    /// type). See `sighashes` for every input.
    pub sighash: [u8; 32],
    /// One message per input, in input order. A refund spending several
    /// notes has one input per note, and every signer signs each.
    pub sighashes: Vec<[u8; 32]>,
    /// Paid to the payer: the order's full principal.
    pub refund_sats: u64,
    pub miner_fee_sats: u64,
    pub signatures_needed: usize,
    pub opened_at: u64,
    pub deadline: u64,
    /// Keys that have signed, with their signature on the first input: key
    /// holders' committee keys, and the provider's key once it has signed.
    pub signatures: Vec<([u8; 32], [u8; 64])>,
    /// Every signer's signatures, one per input.
    pub input_signatures: Vec<([u8; 32], Vec<[u8; 64]>)>,
    /// True once the pool's provider has signed. The pool cannot be spent
    /// without it.
    pub provider_signed: bool,
    /// True once the provider and `signatures_needed` key holders have
    /// signed.
    pub complete: bool,
    /// Once complete: the refund transaction with its witness attached,
    /// consensus-serialized and ready to broadcast.
    pub signed_transaction: Option<Vec<u8>>,
    /// The refund transaction's id. Signatures do not change it.
    pub txid: [u8; 32],
    /// Every order this transaction refunds, as (pool, order).
    pub batch_orders: Vec<(PoolId, [u8; 32])>,
    /// When this sequencer handed the transaction to its Bitcoin nodes.
    pub broadcast_at: Option<u64>,
    /// When both nodes showed it confirmed deeply enough and the order was
    /// closed.
    pub paid_at: Option<u64>,
}

/// Which party a verified relay-access request came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayParty {
    Payer,
    Provider,
}

/// What the provider privately delivers for an accepted order.
#[derive(Clone, Debug)]
pub struct ProviderOrderPackage {
    pub bolt11: String,
    pub terms: TermsV2,
    pub binding: SignedInvoiceBindingV1,
    pub offer: SignedFiatOfferV1,
}

/// Everything the relay holds for one order. `package` is absent until the
/// provider delivers it; `accepted_offer` is absent until the payer accepts.
#[derive(Clone, Debug)]
pub struct RelayedOrder {
    pub registration: SignedPoolRegistrationV1,
    pub block: SignedPoolBlockV1,
    pub intent: SignedOrderIntentV1,
    pub package: Option<ProviderOrderPackage>,
    pub accepted_offer: Option<AcceptedFiatOfferV1>,
    pub accepted_at: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoolHead {
    pub sequence: u64,
    pub block_hash: [u8; 32],
}

pub struct SqliteSequencerStore {
    connection: Mutex<Connection>,
    sequencer_key: [u8; 32],
}

impl SqliteSequencerStore {
    pub fn open(
        path: impl AsRef<Path>,
        sequencer_key: [u8; 32],
    ) -> Result<Self, SequencerStoreError> {
        XOnlyPublicKey::from_slice(&sequencer_key)
            .map_err(|_| SequencerStoreError::WrongSequencer)?;
        let connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_secs(10))?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        connection.execute_batch(SCHEMA)?;
        Ok(Self {
            connection: Mutex::new(connection),
            sequencer_key,
        })
    }

    /// The public key this sequencer signs with.
    #[must_use]
    pub const fn sequencer_key(&self) -> [u8; 32] {
        self.sequencer_key
    }

    pub fn in_memory(sequencer_key: [u8; 32]) -> Result<Self, SequencerStoreError> {
        XOnlyPublicKey::from_slice(&sequencer_key)
            .map_err(|_| SequencerStoreError::WrongSequencer)?;
        let connection = Connection::open_in_memory()?;
        connection.execute_batch(SCHEMA)?;
        Ok(Self {
            connection: Mutex::new(connection),
            sequencer_key,
        })
    }

    /// Import a sequencer-signed registration after the operator's collateral
    /// verifier has approved it. This function verifies signatures and identity;
    /// it cannot independently inspect Bitcoin or validate the verifier report.
    pub fn register_pool(
        &self,
        registration: SignedPoolRegistrationV1,
    ) -> Result<(), SequencerStoreError> {
        self.register_pool_inner(registration, None)
    }

    /// Register a pool and atomically persist the verifier result that gates
    /// all future order admission. Production callers should pass the result
    /// returned by `BitcoinCollateralVerifier`; the sequencer HTTP import path
    /// can instead read the same record written by a verifier sharing this DB.
    pub fn register_verified_pool(
        &self,
        registration: SignedPoolRegistrationV1,
        verified: &crate::bitcoin::VerifiedPoolCollateral,
    ) -> Result<(), SequencerStoreError> {
        self.register_pool_inner(registration, Some(verified))
    }

    /// Verify a new C-state pool and create/register its sequencer-signed
    /// registration only after the Bitcoin verifier succeeds. The verifier's
    /// SQLite registry and this sequencer store must point to the same file.
    pub fn verify_and_register_pool(
        &self,
        request: &crate::bitcoin::PoolCollateralRequest,
        fee_reserve_sats: u64,
        aggregate_cap_sats: u64,
        registry_sequence: u64,
        previous_registration_hash: [u8; 32],
        seats: &[SignedCommitteeSeatV1],
        now: u64,
        verifier: &dyn crate::bitcoin::BitcoinCollateralVerifier,
        signing_key: &SecretKey,
    ) -> Result<SignedPoolRegistrationV1, SequencerStoreError> {
        self.verify_and_register_pool_as(
            request,
            fee_reserve_sats,
            aggregate_cap_sats,
            registry_sequence,
            previous_registration_hash,
            seats,
            now,
            verifier,
            signing_key,
            false,
        )
    }

    /// Take on a pool its key holders handed over from a frozen sequencer
    /// key. The approvals are checked before anything else; the pool is then
    /// verified on Bitcoin like a new one, except that its notes are as the
    /// old service left them: up to twenty, the largest a full note, not
    /// necessarily all equal after refunds and renewals.
    pub fn take_over_pool(
        &self,
        request: &crate::bitcoin::PoolCollateralRequest,
        fee_reserve_sats: u64,
        aggregate_cap_sats: u64,
        seats: &[SignedCommitteeSeatV1],
        fault: &absl_protocol::sequencer_handover::SequencerFaultV1,
        approvals: &[absl_protocol::sequencer_handover::SignedSequencerHandoverV1],
        now: u64,
        verifier: &dyn crate::bitcoin::BitcoinCollateralVerifier,
        signing_key: &SecretKey,
    ) -> Result<(SignedPoolRegistrationV1, HandoverRecord), SequencerStoreError> {
        let approved = self.check_incoming_handover(request.pool_id, fault, approvals, seats)?;
        let registration = self.verify_and_register_pool_as(
            request,
            fee_reserve_sats,
            aggregate_cap_sats,
            1,
            [0; 32],
            seats,
            now,
            verifier,
            signing_key,
            true,
        )?;
        let record = self.record_incoming_handover(fault, &approved, approvals, now)?;
        Ok((registration, record))
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_and_register_pool_as(
        &self,
        request: &crate::bitcoin::PoolCollateralRequest,
        fee_reserve_sats: u64,
        aggregate_cap_sats: u64,
        registry_sequence: u64,
        previous_registration_hash: [u8; 32],
        seats: &[SignedCommitteeSeatV1],
        now: u64,
        verifier: &dyn crate::bitcoin::BitcoinCollateralVerifier,
        signing_key: &SecretKey,
        taken_over: bool,
    ) -> Result<SignedPoolRegistrationV1, SequencerStoreError> {
        {
            let connection = self
                .connection
                .lock()
                .map_err(|_| SequencerStoreError::LockPoisoned)?;
            faults::refuse_if_frozen(&connection, &self.sequencer_key)?;
        }
        if request.state != crate::bitcoin::CollateralState::C
            || request.pool_id
                != PoolRegistrationV1::derive_pool_id(
                    &request.chain_genesis_hash,
                    &request.provider_key,
                    &request.collateral_policy_hash,
                    &PoolRegistrationV1::outpoint_set_commitment(&request.outpoints)?,
                )
        {
            return Err(SequencerStoreError::CollateralNotVerified);
        }
        // Who holds the keys is checked before any Bitcoin lookup and before
        // the sequencer signs anything.
        self.check_committee_seats(request, seats, now)?;
        // A pool taken over may be short of its stage's size after refunds,
        // like a successor; it may never be above it.
        let verified = if taken_over {
            verifier.verify_successor_collateral(request)
        } else {
            verifier.verify_pool_collateral(request)
        }
        .map_err(SequencerStoreError::BitcoinVerification)?;
        // The pool opens as twenty equal notes at its script; refunds and
        // top-ups spend them through the provider-and-key-holders path.
        let (opening_notes, full_note_sats) = if taken_over {
            notes::check_taken_over_notes(&request.outpoints, &verified.note_values)?
        } else {
            notes::check_opening_notes(
                &request.outpoints,
                &verified.note_values,
                verified.collateral_sats,
            )?
        };
        let pool_notes = {
            let profile = request
                .key_profile
                .clone()
                .validate()
                .map_err(|_| SequencerStoreError::CollateralNotVerified)?;
            let descriptors = crate::bitcoin_descriptor::build_block7_state_descriptors_v1(
                &profile,
                request.nums_tweak,
            )
            .map_err(|_| SequencerStoreError::CollateralNotVerified)?;
            let (key_holders, threshold) =
                notes::stage_signers(request.key_profile.committee_keys.len())
                    .ok_or(SequencerStoreError::CollateralNotVerified)?;
            PoolNotes {
                script_pubkey: decode_hex_bytes(&descriptors.c.script_pubkey_hex)
                    .ok_or(SequencerStoreError::CollateralNotVerified)?,
                leaf: descriptors
                    .c
                    .leaves
                    .first()
                    .cloned()
                    .ok_or(SequencerStoreError::CollateralNotVerified)?,
                key_holders,
                threshold,
                full_note_sats,
                notes: opening_notes,
            }
        };
        let net_base = verified
            .collateral_sats
            .checked_sub(fee_reserve_sats)
            .ok_or(SequencerStoreError::CollateralNotVerified)?;
        let record = PoolRegistrationV1 {
            chain_genesis_hash: request.chain_genesis_hash,
            pool_id: request.pool_id,
            provider_key: request.provider_key,
            collateral_policy_hash: request.collateral_policy_hash,
            outpoint_set_commitment: verified.outpoint_set_commitment,
            collateral_verification_ref: verified.verification_reference,
            collateral_sats: verified.collateral_sats,
            fee_reserve_sats,
            aggregate_cap_sats,
            sequencer_key: self.sequencer_key,
            registry_sequence,
            previous_registration_hash,
        };
        if aggregate_cap_sats > net_base / 2 {
            return Err(SequencerStoreError::CollateralNotVerified);
        }
        let signed = SignedPoolRegistrationV1::sign(record, signing_key)?;
        self.store_committee_seats(request.pool_id, seats)?;
        self.register_pool(signed.clone())?;
        {
            let connection = self
                .connection
                .lock()
                .map_err(|_| SequencerStoreError::LockPoisoned)?;
            notes::record_pool_notes(&connection, request.pool_id, &pool_notes)?;
            renewal::record_note_heights(
                &connection,
                &request.outpoints,
                &verified.note_heights,
                verified.lowest_confirmation_height,
            )?;
        }
        Ok(signed)
    }

    /// Check a pool's seat records against its collateral request and store
    /// them. A pool with a staged committee cannot be registered until this
    /// has succeeded for all of its committee keys.
    pub fn record_committee_seats(
        &self,
        request: &crate::bitcoin::PoolCollateralRequest,
        seats: &[SignedCommitteeSeatV1],
        now: u64,
    ) -> Result<(), SequencerStoreError> {
        self.check_committee_seats(request, seats, now)?;
        self.store_committee_seats(request.pool_id, seats)
    }

    fn store_committee_seats(
        &self,
        pool_id: PoolId,
        seats: &[SignedCommitteeSeatV1],
    ) -> Result<(), SequencerStoreError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "DELETE FROM sequencer_committee_seats WHERE pool_id=?1",
            params![pool_id.as_slice()],
        )?;
        for seat in seats {
            transaction.execute(
                "INSERT INTO sequencer_committee_seats(pool_id, committee_key, operator_key, class, record) VALUES(?1, ?2, ?3, ?4, ?5)",
                params![
                    pool_id.as_slice(),
                    seat.record.committee_key.as_slice(),
                    seat.record.operator_key.as_slice(),
                    match seat.record.class {
                        SeatHolderClass::Provider => 1,
                        SeatHolderClass::Wallet => 2,
                    },
                    seat.encode()?.as_slice()
                ],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// Check a new pool's committee before it opens: the pool's provider is
    /// admitted, the network is large enough for the stage, every committee
    /// key in the collateral script has exactly one seat signed by its holder,
    /// each holder is an admitted provider or a registered payer, and the
    /// seats obey the stage's rules.
    fn check_committee_seats(
        &self,
        request: &crate::bitcoin::PoolCollateralRequest,
        seats: &[SignedCommitteeSeatV1],
        now: u64,
    ) -> Result<(), SequencerStoreError> {
        let chain = request.chain_genesis_hash;
        let committee_keys = &request.key_profile.committee_keys;
        let stage = CommitteeStage::for_key_holders(committee_keys.len()).ok_or(
            SequencerStoreError::CommitteeRule(CommitteeRuleError::WrongSeatCount),
        )?;
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        if !provider_is_admitted(
            &connection,
            &self.sequencer_key,
            &request.provider_key,
            &chain,
            now,
        )? {
            return Err(SequencerStoreError::ProviderNotAdmitted);
        }
        let providers: i64 = connection.query_row(
            "SELECT COUNT(*) FROM sequencer_providers WHERE chain_genesis_hash=?1 AND registered_at<=?2 AND valid_until>?2",
            params![chain.as_slice(), to_i64(now)?],
            |row| row.get(0),
        )?;
        check_network_size(stage, usize::try_from(providers).unwrap_or(0))
            .map_err(SequencerStoreError::CommitteeRule)?;

        let mut seated_keys: Vec<[u8; 32]> = Vec::with_capacity(seats.len());
        let mut composition: Vec<CommitteeSeat> = Vec::with_capacity(seats.len());
        for seat in seats {
            seat.verify()
                .map_err(|_| SequencerStoreError::InvalidCommitteeSeat)?;
            let record = &seat.record;
            if record.chain_genesis_hash != chain
                || record.pool_provider_key != request.provider_key
                || record.issued_at > now.saturating_add(60)
                || !committee_keys.contains(&record.committee_key)
                || seated_keys.contains(&record.committee_key)
            {
                return Err(SequencerStoreError::InvalidCommitteeSeat);
            }
            seated_keys.push(record.committee_key);
            let class = match record.class {
                SeatHolderClass::Provider => {
                    if !provider_is_admitted(
                        &connection,
                        &self.sequencer_key,
                        &record.operator_key,
                        &chain,
                        now,
                    )? {
                        return Err(SequencerStoreError::ProviderNotAdmitted);
                    }
                    SeatClass::Provider
                }
                SeatHolderClass::Wallet => {
                    if !payer_is_active(
                        &connection,
                        &self.sequencer_key,
                        &record.operator_key,
                        &chain,
                        now,
                    )? {
                        return Err(SequencerStoreError::PayerNotRegistered);
                    }
                    SeatClass::Wallet
                }
            };
            composition.push(CommitteeSeat {
                operator_id: record.operator_key,
                class,
            });
        }
        // Every key in the script must be accounted for; the composition
        // check below then enforces the exact seat count.
        check_committee_composition(stage, &request.provider_key, &composition)
            .map_err(SequencerStoreError::CommitteeRule)
    }

    /// Record a provider's admission to the network. The record must carry
    /// this sequencer's registrar signature. A renewal must extend validity.
    pub fn admit_provider(
        &self,
        admission: &SignedProviderAdmissionV1,
        now: u64,
    ) -> Result<(), SequencerStoreError> {
        admission
            .verify_from(&self.sequencer_key)
            .map_err(|_| SequencerStoreError::InvalidProviderAdmission)?;
        let record = &admission.record;
        if !record.is_valid_at(now) {
            return Err(SequencerStoreError::InvalidProviderAdmission);
        }
        let encoded = admission.encode()?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<(Vec<u8>, Vec<u8>, i64)> = transaction
            .query_row(
                "SELECT admission, chain_genesis_hash, valid_until FROM sequencer_providers WHERE provider_key = ?1",
                params![record.provider_key.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        match existing {
            Some((stored, _, _)) if stored.as_slice() == encoded => {}
            Some((_, chain, valid_until))
                if chain.as_slice() != record.chain_genesis_hash
                    || record.valid_until <= positive(valid_until)? =>
            {
                return Err(SequencerStoreError::InvalidProviderAdmission);
            }
            _ => {
                transaction.execute(
                    "INSERT INTO sequencer_providers(provider_key, chain_genesis_hash, admission, registered_at, valid_until) VALUES(?1, ?2, ?3, ?4, ?5) ON CONFLICT(provider_key) DO UPDATE SET admission=excluded.admission, registered_at=excluded.registered_at, valid_until=excluded.valid_until",
                    params![
                        record.provider_key.as_slice(),
                        record.chain_genesis_hash.as_slice(),
                        encoded.as_slice(),
                        to_i64(record.registered_at)?,
                        to_i64(record.valid_until)?,
                    ],
                )?;
            }
        }
        transaction.commit()?;
        Ok(())
    }

    /// How many providers hold a current admission on this chain.
    pub fn admitted_provider_count(
        &self,
        chain_genesis_hash: [u8; 32],
        now: u64,
    ) -> Result<usize, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let count: i64 = connection.query_row(
            "SELECT COUNT(*) FROM sequencer_providers WHERE chain_genesis_hash=?1 AND registered_at<=?2 AND valid_until>?2",
            params![chain_genesis_hash.as_slice(), to_i64(now)?],
            |row| row.get(0),
        )?;
        usize::try_from(count).map_err(|_| SequencerStoreError::IntegerRange)
    }

    /// The seat records stored for a pool when it opened.
    pub fn committee_seats(
        &self,
        pool_id: PoolId,
    ) -> Result<Vec<SignedCommitteeSeatV1>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let mut statement = connection.prepare(
            "SELECT record FROM sequencer_committee_seats WHERE pool_id=?1 ORDER BY committee_key",
        )?;
        let rows = statement
            .query_map(params![pool_id.as_slice()], |row| row.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        rows.iter()
            .map(|bytes| SignedCommitteeSeatV1::decode(bytes).map_err(Into::into))
            .collect()
    }

    /// Draw the judges for an appealed order. `entropy` must come from a
    /// source no party could choose, such as the hash of a Bitcoin block mined
    /// after the appeal; this method cannot check that.
    ///
    /// At stage one the pool's key holders judge. From stage two, registered
    /// payers who are not a party, not affiliated with the provider and hold
    /// no seat on this pool are drawn first; if too few are eligible the key
    /// holders judge at once.
    pub fn open_judging(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
        entropy: [u8; 32],
        now: u64,
    ) -> Result<JudgeDraw, SequencerStoreError> {
        if entropy == [0; 32] || now == 0 {
            return Err(SequencerStoreError::InvalidLifecycleAction);
        }
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let context = judging_context(&transaction, pool_id, order_id)?;
        let already: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM sequencer_judge_draws WHERE pool_id=?1 AND order_id=?2)",
            params![pool_id.as_slice(), order_id.as_slice()],
            |row| row.get(0),
        )?;
        if already {
            return Err(SequencerStoreError::JudgingAlreadyOpen);
        }
        // The list fixed when the appeal was first seen, before the block that
        // gives the draw value existed. Without one it is fixed now.
        let mut eligible = judge_candidates(&transaction, pool_id, order_id, 1)?;
        if eligible.is_empty() && outside_judges_per_case(context.stage) > 0 {
            eligible = eligible_outside_judges(
                &transaction,
                &self.sequencer_key,
                &context,
                pool_id,
                order_id,
                now,
            )?;
            write_judge_candidates(&transaction, pool_id, order_id, 1, &eligible)?;
        }
        let step = first_judge_step(
            context.stage,
            eligible.len(),
            outside_judges_per_case(context.stage),
        );
        let draw = write_judge_draw(
            &transaction,
            pool_id,
            order_id,
            1,
            step,
            entropy,
            now,
            &context,
            eligible,
        )?;
        transaction.commit()?;
        Ok(draw)
    }

    /// Open the draw for every appealed order that has none, using a block
    /// nobody knew when the appeal was first seen. The first call that sees an
    /// appealed order only notes the chain height. A later call, once the
    /// chain is higher, draws the judges from that newer block's hash.
    /// Pools with no recorded committee stage or no stored seats are skipped.
    /// Returns how many draws were opened.
    pub fn open_due_judging(
        &self,
        chain_genesis_hash: [u8; 32],
        tip_height: u32,
        tip_hash: [u8; 32],
        now: u64,
    ) -> Result<usize, SequencerStoreError> {
        let mut waiting: Vec<(PoolId, [u8; 32])> = Vec::new();
        {
            let connection = self
                .connection
                .lock()
                .map_err(|_| SequencerStoreError::LockPoisoned)?;
            let mut pools = connection
                .prepare("SELECT pool_id, registration FROM sequencer_pools ORDER BY pool_id")?;
            let rows = pools
                .query_map([], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            drop(pools);
            for (pool, registration) in rows {
                let pool_id = fixed::<32>(&pool, "pool id")?;
                let record = SignedPoolRegistrationV1::decode(&registration)?.record;
                if record.chain_genesis_hash != chain_genesis_hash {
                    continue;
                }
                let summaries = pool_order_summaries(&connection, pool_id, &record.sequencer_key)?;
                for (summary, order_id) in
                    summaries.into_iter().zip(order_ids(&connection, pool_id)?)
                {
                    if summary.phase != OrderPhase::Appealed {
                        continue;
                    }
                    let drawn: bool = connection.query_row(
                        "SELECT EXISTS(SELECT 1 FROM sequencer_judge_draws WHERE pool_id=?1 AND order_id=?2)",
                        params![pool_id.as_slice(), order_id.as_slice()],
                        |row| row.get(0),
                    )?;
                    if drawn {
                        continue;
                    }
                    let seen: Option<i64> = connection
                        .query_row(
                            "SELECT seen_at_height FROM sequencer_judging_pending WHERE pool_id=?1 AND order_id=?2",
                            params![pool_id.as_slice(), order_id.as_slice()],
                            |row| row.get(0),
                        )
                        .optional()?;
                    match seen {
                        None => {
                            // Fix who can be drawn now, before the block
                            // that picks among them exists.
                            if let Ok(context) = judging_context(&connection, pool_id, order_id)
                                && outside_judges_per_case(context.stage) > 0
                            {
                                let eligible = eligible_outside_judges(
                                    &connection,
                                    &self.sequencer_key,
                                    &context,
                                    pool_id,
                                    order_id,
                                    now,
                                )?;
                                write_judge_candidates(
                                    &connection,
                                    pool_id,
                                    order_id,
                                    1,
                                    &eligible,
                                )?;
                            }
                            connection.execute(
                                "INSERT INTO sequencer_judging_pending(pool_id, order_id, seen_at_height) VALUES(?1, ?2, ?3)",
                                params![pool_id.as_slice(), order_id.as_slice(), i64::from(tip_height)],
                            )?;
                        }
                        Some(height) if i64::from(tip_height) > height => {
                            waiting.push((pool_id, order_id));
                        }
                        Some(_) => {}
                    }
                }
            }
        }
        let mut opened = 0;
        for (pool_id, order_id) in waiting {
            match self.open_judging(pool_id, order_id, tip_hash, now) {
                Ok(_) => opened += 1,
                Err(
                    SequencerStoreError::CommitteeStageUnknown
                    | SequencerStoreError::JudgingAlreadyOpen
                    | SequencerStoreError::OrderNotAppealed,
                ) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(opened)
    }

    /// Who could be drawn as an outside judge for an order, per round, and
    /// the chain height at which the appeal was first seen. The first list is
    /// fixed at that height, before the block that gives the draw value
    /// exists. `None` when nothing is recorded for the order.
    #[allow(clippy::type_complexity)]
    pub fn judging_candidates(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
    ) -> Result<Option<(Option<u32>, Vec<(u8, Vec<[u8; 32]>)>)>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let seen: Option<i64> = connection
            .query_row(
                "SELECT seen_at_height FROM sequencer_judging_pending WHERE pool_id=?1 AND order_id=?2",
                params![pool_id.as_slice(), order_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        let mut rounds = Vec::new();
        for round in 1..=4_u8 {
            let list = judge_candidates(&connection, pool_id, order_id, round)?;
            if !list.is_empty() {
                rounds.push((round, list));
            }
        }
        if seen.is_none() && rounds.is_empty() {
            return Ok(None);
        }
        Ok(Some((
            seen.and_then(|height| u32::try_from(height).ok()),
            rounds,
        )))
    }

    /// The current judging draw for an order, if one was opened.
    pub fn judging(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
    ) -> Result<Option<JudgeDraw>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        Ok(latest_judge_draw(&connection, pool_id, order_id)?.map(|(draw, _, _)| draw))
    }

    /// Record a judge's signed vote and decide the case if enough judges of
    /// the round now agree. Returns the signed decision when this vote
    /// decides it.
    ///
    /// Outside judges must vote before their round's time passes. Key holders
    /// may vote late: their round stays open until the case is decided, and a
    /// late vote lifts the hold that their silence caused. An outside judge
    /// who votes has served, which clears its missed-draw count.
    pub fn submit_judge_vote(
        &self,
        vote: &SignedJudgeVoteV1,
        now: u64,
        signing_key: &SecretKey,
    ) -> Result<Option<SignedJudgeDecisionV1>, SequencerStoreError> {
        vote.verify()
            .map_err(|_| SequencerStoreError::InvalidJudgeVote)?;
        let record = &vote.record;
        let (pool_id, order_id) = (record.pool_id, record.order_id);
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (draw, entropy, _) = latest_judge_draw(&transaction, pool_id, order_id)?
            .ok_or(SequencerStoreError::JudgingNotOpen)?;
        if judge_decision(&transaction, pool_id, order_id)?.is_some() {
            return Err(SequencerStoreError::CaseAlreadyDecided);
        }
        let context = judging_context(&transaction, pool_id, order_id)?;
        let outside = matches!(draw.step, JudgeStep::OutsideJudges { .. });
        if record.chain_genesis_hash != context.chain
            || record.round != draw.round
            || record.issued_at > now.saturating_add(60)
            || now < draw.opened_at
        {
            return Err(SequencerStoreError::InvalidJudgeVote);
        }
        if !draw.judges.iter().any(|(key, _)| *key == record.judge_key)
            || (outside && now > draw.deadline)
        {
            return Err(SequencerStoreError::NotADrawnJudge);
        }
        evidence::check_vote_against_evidence(
            &transaction,
            pool_id,
            order_id,
            &draw,
            record.outcome,
            now,
        )?;
        let encoded = vote.encode()?;
        let existing: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT vote FROM sequencer_judge_votes WHERE pool_id=?1 AND order_id=?2 AND round=?3 AND judge_key=?4",
                params![
                    pool_id.as_slice(),
                    order_id.as_slice(),
                    i64::from(draw.round),
                    record.judge_key.as_slice()
                ],
                |row| row.get(0),
            )
            .optional()?;
        match existing {
            Some(stored) if stored.as_slice() == encoded => return Ok(None),
            Some(_) => return Err(SequencerStoreError::JudgeVoteAlreadyCast),
            None => {}
        }
        transaction.execute(
            "INSERT INTO sequencer_judge_votes(pool_id, order_id, round, judge_key, outcome, vote) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                pool_id.as_slice(),
                order_id.as_slice(),
                i64::from(draw.round),
                record.judge_key.as_slice(),
                i64::from(record.outcome as u8),
                encoded.as_slice()
            ],
        )?;
        transaction.execute(
            "UPDATE sequencer_judge_draw_members SET answered_at=?5 WHERE pool_id=?1 AND order_id=?2 AND round=?3 AND judge_key=?4",
            params![
                pool_id.as_slice(),
                order_id.as_slice(),
                i64::from(draw.round),
                record.judge_key.as_slice(),
                to_i64(now)?
            ],
        )?;
        if outside {
            transaction.execute(
                "DELETE FROM sequencer_judging_duty WHERE payer_key=?1",
                params![record.judge_key.as_slice()],
            )?;
        } else {
            transaction.execute(
                "DELETE FROM sequencer_key_holder_holds WHERE pool_id=?1 AND order_id=?2 AND operator_key=?3",
                params![
                    pool_id.as_slice(),
                    order_id.as_slice(),
                    record.judge_key.as_slice()
                ],
            )?;
        }

        // Recount the round from the stored signed votes.
        let votes = round_votes(&transaction, pool_id, order_id, draw.round)?;
        let count = |outcome: JudgeOutcome| {
            votes
                .iter()
                .filter(|vote| vote.record.outcome == outcome)
                .count()
        };
        let (refund, no_refund) = (count(JudgeOutcome::Refund), count(JudgeOutcome::NoRefund));
        let second_vote = draw.step == JudgeStep::KeyHoldersSecondVote;
        let ruling = if outside {
            // Outside judges hold no keys, so a majority decides either way
            // and the key holders are bound to carry it out.
            let needed = votes_to_decide(draw.judges.len());
            if refund >= needed {
                KeyHolderRuling::Refund
            } else if no_refund >= needed {
                KeyHolderRuling::NoRefund
            } else {
                KeyHolderRuling::Undecided
            }
        } else {
            key_holder_ruling(
                draw.judges.len(),
                context.stage.rules().threshold,
                refund,
                no_refund,
                second_vote,
            )
        };
        let (outcome, votes_for) = match ruling {
            KeyHolderRuling::Undecided => {
                transaction.commit()?;
                return Ok(None);
            }
            KeyHolderRuling::SecondVote => {
                // A refund has a majority but too few supporters to sign it.
                // The first vote is closed and opened to view, and every key
                // holder votes once more with a fresh 12 hours.
                transaction.execute(
                    "UPDATE sequencer_judge_draws SET closed=1 WHERE pool_id=?1 AND order_id=?2",
                    params![pool_id.as_slice(), order_id.as_slice()],
                )?;
                transaction.execute(
                    "DELETE FROM sequencer_key_holder_holds WHERE pool_id=?1 AND order_id=?2",
                    params![pool_id.as_slice(), order_id.as_slice()],
                )?;
                write_judge_draw(
                    &transaction,
                    pool_id,
                    order_id,
                    draw.round + 1,
                    JudgeStep::KeyHoldersSecondVote,
                    entropy,
                    now,
                    &context,
                    Vec::new(),
                )?;
                transaction.commit()?;
                return Ok(None);
            }
            KeyHolderRuling::NoRefund => (JudgeOutcome::NoRefund, no_refund),
            KeyHolderRuling::Refund | KeyHolderRuling::BindingRefund => {
                (JudgeOutcome::Refund, refund)
            }
        };
        let decision = SignedJudgeDecisionV1::sign(
            JudgeDecisionV1 {
                chain_genesis_hash: context.chain,
                pool_id,
                order_id,
                round: draw.round,
                body: if outside {
                    JudgingBody::OutsideJudges
                } else if second_vote {
                    JudgingBody::KeyHoldersSecondVote
                } else {
                    JudgingBody::KeyHolders
                },
                outcome,
                votes_for: u8::try_from(votes_for)
                    .map_err(|_| SequencerStoreError::IntegerRange)?,
                panel_size: u8::try_from(draw.judges.len())
                    .map_err(|_| SequencerStoreError::IntegerRange)?,
                votes_commitment: JudgeDecisionV1::votes_commitment_for(&votes)?,
                decided_at: now,
                sequencer_key: self.sequencer_key,
            },
            signing_key,
        )
        .map_err(|_| SequencerStoreError::WrongSequencer)?;
        transaction.execute(
            "INSERT INTO sequencer_judge_decisions(pool_id, order_id, decision) VALUES(?1, ?2, ?3)",
            params![
                pool_id.as_slice(),
                order_id.as_slice(),
                decision.encode()?.as_slice()
            ],
        )?;
        // The case is closed: nobody is left owing an answer on it.
        transaction.execute(
            "UPDATE sequencer_judge_draws SET closed=1 WHERE pool_id=?1 AND order_id=?2",
            params![pool_id.as_slice(), order_id.as_slice()],
        )?;
        transaction.execute(
            "DELETE FROM sequencer_key_holder_holds WHERE pool_id=?1 AND order_id=?2",
            params![pool_id.as_slice(), order_id.as_slice()],
        )?;
        let release = if outcome == JudgeOutcome::NoRefund {
            let row: (i64, i64, Vec<u8>, i64) = transaction.query_row(
                "SELECT queue_sequence, sats_amount, request_commitment, block_sequence FROM sequencer_queue WHERE pool_id=?1 AND order_id=?2 AND status=1",
                params![pool_id.as_slice(), order_id.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )?;
            Some(PoolOrderActionV1::release_for(
                context.chain,
                pool_id,
                positive(row.3)?,
                positive(row.0)?,
                order_id,
                positive(row.1)?,
                fixed::<32>(&row.2, "request commitment")?,
            ))
        } else {
            None
        };
        transaction.commit()?;
        drop(connection);
        // No refund: the order is closed and its capacity released, with a
        // signed ledger event. A refund keeps the capacity reserved until the
        // refund is paid.
        if let Some(action) = release {
            self.append_lifecycle_event(action, now, signing_key)?;
        }
        Ok(Some(decision))
    }

    /// The first vote of the key holders, opened to view once a second vote
    /// has been called. Empty otherwise.
    pub fn first_key_holder_votes(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
    ) -> Result<Vec<SignedJudgeVoteV1>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let second_round: Option<i64> = connection
            .query_row(
                "SELECT round FROM sequencer_judge_draws WHERE pool_id=?1 AND order_id=?2 AND step=4",
                params![pool_id.as_slice(), order_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        match second_round {
            Some(round) => round_votes(
                &connection,
                pool_id,
                order_id,
                u8::try_from(round - 1).map_err(|_| SequencerStoreError::Corrupt("judge round"))?,
            ),
            None => Ok(Vec::new()),
        }
    }

    /// Record where a decided refund is to be paid. The payer committed to a
    /// refund script when it signed the order intent; this reveals it. The
    /// signed intent, salt and script must open that exact commitment, so the
    /// destination cannot be changed after the dispute.
    pub fn record_refund_destination(
        &self,
        signed_intent: &SignedOrderIntentV1,
        salt: [u8; 32],
        script_pubkey: &[u8],
    ) -> Result<(), SequencerStoreError> {
        let intent = &signed_intent.intent;
        let request_commitment = signed_intent
            .request_commitment()
            .map_err(|_| SequencerStoreError::InvalidRefundDestination)?;
        absl_protocol::refund::verify_refund_opening(
            &intent.chain_genesis_hash,
            &intent.refund_commitment,
            &salt,
            script_pubkey,
        )
        .map_err(|_| SequencerStoreError::InvalidRefundDestination)?;
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let stored: Option<Vec<u8>> = connection
            .query_row(
                "SELECT request_commitment FROM sequencer_queue WHERE pool_id=?1 AND order_id=?2 AND status=1",
                params![intent.pool_id.as_slice(), intent.order_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        if stored.as_deref() != Some(request_commitment.as_slice()) {
            return Err(SequencerStoreError::InvalidRefundDestination);
        }
        connection.execute(
            "INSERT INTO sequencer_refund_destinations(pool_id, order_id, script_pubkey) VALUES(?1, ?2, ?3) ON CONFLICT(pool_id, order_id) DO NOTHING",
            params![
                intent.pool_id.as_slice(),
                intent.order_id.as_slice(),
                script_pubkey
            ],
        )?;
        Ok(())
    }

    /// Build the refund transaction for one decided order and put it out for
    /// the key holders' signatures. See [`Self::open_refund_batch`].
    pub fn open_refund_signing(
        &self,
        pool_id: PoolId,
        request: &crate::bitcoin::PoolCollateralRequest,
        order_id: [u8; 32],
        miner_fee_sats: u64,
        minimum_output_sats: u64,
        now: u64,
    ) -> Result<RefundSigning, SequencerStoreError> {
        self.open_refund_batch(
            request,
            &[(pool_id, order_id)],
            miner_fee_sats,
            minimum_output_sats,
            now,
        )
    }

    /// Build one refund transaction for several decided orders and put it out
    /// for the key holders' signatures.
    ///
    /// `request` must describe, as one output, the collateral that backs
    /// every listed order today: the registered pool at the end of each
    /// order's chain of successors. The transaction is the committee-only
    /// spend of that output. It pays each order's full principal to that
    /// payer's committed refund script, in order of order ID, and returns the
    /// rest, less the miner fee, to the same collateral script. The fee comes
    /// out of the collateral's fee reserve, never out of a refund.
    ///
    /// Only one refund transaction may be out per collateral output: a second
    /// would spend the same coins and could never confirm.
    pub fn open_refund_batch(
        &self,
        request: &crate::bitcoin::PoolCollateralRequest,
        orders: &[(PoolId, [u8; 32])],
        miner_fee_sats: u64,
        minimum_output_sats: u64,
        now: u64,
    ) -> Result<RefundSigning, SequencerStoreError> {
        use crate::{
            bitcoin::CollateralState,
            bitcoin_descriptor::build_block7_state_descriptors_v1,
            bitcoin_tx::{
                ClaimantPayoutV1, FixedPayoutRequestV1, build_p1_refund_transaction_v1,
                committee_spend_sighash,
            },
        };
        use absl_engine::capacity::PAYOUT_SIZE_MODEL_V1;
        use miniscript::bitcoin::{
            OutPoint, ScriptBuf, Txid, consensus::encode::serialize, hashes::Hash,
        };

        let Some(&(first_pool, first_order)) = orders.first() else {
            return Err(SequencerStoreError::RefundNotDecided);
        };
        if orders.len() as u64 > PAYOUT_SIZE_MODEL_V1.max_claims_per_payout {
            return Err(SequencerStoreError::RefundTransaction(
                crate::bitcoin_tx::FixedPayoutError::InvalidRequest,
            ));
        }
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let collateral_pool = request.pool_id;
        let mut claims = Vec::with_capacity(orders.len());
        let mut chain = None;
        for &(pool_id, order_id) in orders {
            // The order's pool may have been retired by an earlier refund or
            // top-up. The refund is paid from wherever its collateral is now.
            if collateral_head(&transaction, pool_id)? != collateral_pool {
                return Err(SequencerStoreError::CollateralRequestMismatch);
            }
            let decision = judge_decision(&transaction, pool_id, order_id)?
                .filter(|decision| decision.record.outcome == JudgeOutcome::Refund)
                .ok_or(SequencerStoreError::RefundNotDecided)?;
            chain = Some(decision.record.chain_genesis_hash);
            let open: bool = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM sequencer_refund_signing WHERE pool_id=?1 AND order_id=?2)",
                params![pool_id.as_slice(), order_id.as_slice()],
                |row| row.get(0),
            )?;
            if open {
                return Err(SequencerStoreError::RefundSigningAlreadyOpen);
            }
            let destination: Vec<u8> = transaction
                .query_row(
                    "SELECT script_pubkey FROM sequencer_refund_destinations WHERE pool_id=?1 AND order_id=?2",
                    params![pool_id.as_slice(), order_id.as_slice()],
                    |row| row.get(0),
                )
                .optional()?
                .ok_or(SequencerStoreError::RefundDestinationMissing)?;
            let principal: i64 = transaction.query_row(
                "SELECT sats_amount FROM sequencer_queue WHERE pool_id=?1 AND order_id=?2 AND status=1",
                params![pool_id.as_slice(), order_id.as_slice()],
                |row| row.get(0),
            )?;
            let refund_sats = absl_engine::dispute::refund_award_sats(positive(principal)?, 0)
                .map_err(|_| SequencerStoreError::IntegerRange)?;
            claims.push((
                pool_id,
                ClaimantPayoutV1 {
                    order_id,
                    script_pubkey: ScriptBuf::from_bytes(destination),
                    principal_sats: refund_sats,
                },
            ));
        }
        let context = judging_context(&transaction, first_pool, first_order)?;
        let registration: Vec<u8> = transaction.query_row(
            "SELECT registration FROM sequencer_pools WHERE pool_id=?1",
            params![collateral_pool.as_slice()],
            |row| row.get(0),
        )?;
        let registration = SignedPoolRegistrationV1::decode(&registration)?.record;

        // Rebuild the collateral script from the key profile instead of
        // trusting a supplied one, and require it to be the registered policy.
        let profile = request
            .key_profile
            .clone()
            .validate()
            .map_err(|_| SequencerStoreError::CollateralRequestMismatch)?;
        let descriptors = build_block7_state_descriptors_v1(&profile, request.nums_tweak)
            .map_err(|_| SequencerStoreError::CollateralRequestMismatch)?;
        if request.state != CollateralState::C
            || request.outpoints.len() != 1
            || request.chain_genesis_hash != registration.chain_genesis_hash
            || request.provider_key != registration.provider_key
            || request.collateral_policy_hash != registration.collateral_policy_hash
            || descriptors.c.descriptor_hash != registration.collateral_policy_hash
            || absl_protocol::pool_registration::PoolRegistrationV1::outpoint_set_commitment(
                &request.outpoints,
            )
            .ok()
                != Some(registration.outpoint_set_commitment)
            || chain != Some(registration.chain_genesis_hash)
        {
            return Err(SequencerStoreError::CollateralRequestMismatch);
        }
        let source = request.outpoints[0];
        if refund_spends_output(&transaction, &source)? {
            return Err(SequencerStoreError::RefundAlreadyInFlight);
        }
        // A refund goes before a top-up of the same collateral.
        if top_up::refund_must_wait_for_top_up(&transaction, collateral_pool)? {
            return Err(SequencerStoreError::RefundAlreadyInFlight);
        }
        let collateral_script = ScriptBuf::from_bytes(
            decode_hex_bytes(&descriptors.c.script_pubkey_hex)
                .ok_or(SequencerStoreError::CollateralRequestMismatch)?,
        );
        // Leaf 0 of the C tree is the committee-only path.
        let leaf = descriptors
            .c
            .leaves
            .first()
            .ok_or(SequencerStoreError::CollateralRequestMismatch)?;
        let payout = build_p1_refund_transaction_v1(&FixedPayoutRequestV1 {
            source_outpoint: OutPoint {
                txid: Txid::from_byte_array(source.txid),
                vout: source.vout,
            },
            source_value_sats: registration.collateral_sats,
            successor_script_pubkey: collateral_script.clone(),
            claims: claims.iter().map(|(_, claim)| claim.clone()).collect(),
            miner_fee_sats,
            minimum_output_sats,
        })
        .map_err(SequencerStoreError::RefundTransaction)?;
        let sighash = committee_spend_sighash(
            &payout,
            registration.collateral_sats,
            &collateral_script,
            leaf,
        )
        .ok_or(SequencerStoreError::CollateralRequestMismatch)?;
        let deadline = now
            .checked_add(REFUND_SIGNING_WINDOW_SECONDS)
            .ok_or(SequencerStoreError::IntegerRange)?;
        let raw_transaction = serialize(&payout);
        let txid = payout.compute_txid().to_byte_array();
        let signatures_needed = context.stage.rules().threshold;
        for (pool_id, claim) in &claims {
            transaction.execute(
                "INSERT INTO sequencer_refund_signing(pool_id, order_id, raw_transaction, sighash, refund_sats, miner_fee_sats, signatures_needed, opened_at, deadline, leaf_script_hex, control_block_hex, txid, source_txid, source_vout) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    pool_id.as_slice(),
                    claim.order_id.as_slice(),
                    raw_transaction.as_slice(),
                    sighash.as_slice(),
                    to_i64(claim.principal_sats)?,
                    to_i64(miner_fee_sats)?,
                    signatures_needed as i64,
                    to_i64(now)?,
                    to_i64(deadline)?,
                    leaf.script_hex.as_str(),
                    leaf.control_block_hex.as_str(),
                    txid.as_slice(),
                    source.txid.as_slice(),
                    i64::from(source.vout)
                ],
            )?;
        }
        let signing = refund_signing(&transaction, first_pool, first_order)?
            .ok_or(SequencerStoreError::RefundSigningNotOpen)?;
        transaction.commit()?;
        Ok(signing)
    }

    /// The refund transaction out for signing for an order, if any.
    pub fn refund_signing(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
    ) -> Result<Option<RefundSigning>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        refund_signing(&connection, pool_id, order_id)
    }

    /// Record one key holder's signature on a refund transaction. It must be
    /// a valid BIP340 signature by one of the pool's committee keys over the
    /// transaction's signature hash, so every signature held here can go into
    /// the Bitcoin witness as it is. One signature covers every order the
    /// transaction refunds. Once enough are held the refund is ready to
    /// broadcast and nobody is held for it any more. A late signature is
    /// accepted and lifts that key holder's hold.
    pub fn submit_refund_signature(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
        committee_key: [u8; 32],
        signature: [u8; 64],
    ) -> Result<RefundSigning, SequencerStoreError> {
        self.submit_refund_signatures(pool_id, order_id, committee_key, &[signature])
    }

    /// Record one signer's signatures on every input of the refund
    /// transaction, in input order. See [`Self::submit_refund_signature`].
    pub fn submit_refund_signatures(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
        committee_key: [u8; 32],
        signatures: &[[u8; 64]],
    ) -> Result<RefundSigning, SequencerStoreError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let signing = refund_signing(&transaction, pool_id, order_id)?
            .ok_or(SequencerStoreError::RefundSigningNotOpen)?;
        let operator: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT operator_key FROM sequencer_committee_seats WHERE pool_id=?1 AND committee_key=?2",
                params![pool_id.as_slice(), committee_key.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        // The pool's provider signs the refund as well: the pool cannot be
        // spent by the key holders alone.
        let provider = pool_provider_key(&transaction, pool_id)?;
        if operator.is_none() && committee_key != provider {
            return Err(SequencerStoreError::InvalidRefundSignature);
        }
        let valid = signatures.len() == signing.sighashes.len()
            && signing
                .sighashes
                .iter()
                .zip(signatures)
                .all(|(sighash, signature)| {
                    XOnlyPublicKey::from_slice(&committee_key)
                        .ok()
                        .zip(secp256k1::schnorr::Signature::from_slice(signature).ok())
                        .is_some_and(|(key, signature)| {
                            secp256k1::Secp256k1::verification_only()
                                .verify_schnorr(
                                    &signature,
                                    &secp256k1::Message::from_digest(*sighash),
                                    &key,
                                )
                                .is_ok()
                        })
                });
        if !valid {
            return Err(SequencerStoreError::InvalidRefundSignature);
        }
        transaction.execute(
            "INSERT INTO sequencer_refund_tx_signatures(txid, committee_key, signature) VALUES(?1, ?2, ?3) ON CONFLICT(txid, committee_key) DO NOTHING",
            params![
                signing.txid.as_slice(),
                committee_key.as_slice(),
                signatures.concat().as_slice()
            ],
        )?;
        let held: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM sequencer_refund_tx_signatures WHERE txid=?1 AND committee_key<>?2",
            params![signing.txid.as_slice(), provider.as_slice()],
            |row| row.get(0),
        )?;
        let provider_signed: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM sequencer_refund_tx_signatures WHERE txid=?1 AND committee_key=?2)",
            params![signing.txid.as_slice(), provider.as_slice()],
            |row| row.get(0),
        )?;
        let complete =
            provider_signed && usize::try_from(held).unwrap_or(0) >= signing.signatures_needed;
        if complete {
            transaction.execute(
                "UPDATE sequencer_refund_signing SET complete=1 WHERE txid=?1",
                params![signing.txid.as_slice()],
            )?;
        }
        // This key holder is no longer held for any order in the transaction;
        // once it is fully signed, nobody is.
        for (batch_pool, batch_order) in &signing.batch_orders {
            let Some(operator) = operator.as_ref() else {
                if complete {
                    transaction.execute(
                        "DELETE FROM sequencer_key_holder_holds WHERE pool_id=?1 AND order_id=?2",
                        params![batch_pool.as_slice(), batch_order.as_slice()],
                    )?;
                }
                continue;
            };
            if complete {
                transaction.execute(
                    "DELETE FROM sequencer_key_holder_holds WHERE pool_id=?1 AND order_id=?2",
                    params![batch_pool.as_slice(), batch_order.as_slice()],
                )?;
            } else {
                transaction.execute(
                    "DELETE FROM sequencer_key_holder_holds WHERE pool_id=?1 AND order_id=?2 AND operator_key=?3",
                    params![
                        batch_pool.as_slice(),
                        batch_order.as_slice(),
                        operator.as_slice()
                    ],
                )?;
            }
        }
        let updated = refund_signing(&transaction, pool_id, order_id)?
            .ok_or(SequencerStoreError::RefundSigningNotOpen)?;
        transaction.commit()?;
        Ok(updated)
    }

    /// The pool that holds this pool's collateral now.
    pub fn collateral_pool(&self, pool_id: PoolId) -> Result<PoolId, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        collateral_head(&connection, pool_id)
    }

    /// Every recorded move of a pool's collateral, oldest first.
    pub fn pool_successions(&self) -> Result<Vec<PoolSuccession>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let mut statement = connection.prepare(
            "SELECT predecessor_pool_id FROM sequencer_pool_successions ORDER BY rolled_at, predecessor_pool_id",
        )?;
        let predecessors = statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(statement);
        let mut successions = Vec::new();
        for predecessor in predecessors {
            if let Some(succession) =
                pool_succession(&connection, fixed::<32>(&predecessor, "pool id")?)?
            {
                successions.push(succession);
            }
        }
        Ok(successions)
    }

    /// Register the pool that holds a predecessor pool's collateral after it
    /// moved, and retire the predecessor.
    ///
    /// `request` describes the new collateral output. It must have the same
    /// provider and the same committee script as the predecessor, and
    /// `spending_transaction` must be the transaction that spent the
    /// predecessor's single collateral output and created the new one:
    ///
    /// - [`SuccessionReason::RefundPaid`]: a refund this sequencer recorded
    ///   as paid; the successor is its last output. It may be below the
    ///   stage's fixed size, and then takes no new orders until topped up.
    /// - [`SuccessionReason::TopUp`]: output 0 holds more than the
    ///   predecessor did and meets the stage's size exactly.
    ///
    /// The successor keeps the predecessor's seats. Orders still open in the
    /// predecessor and its own predecessors stay where they are; they are
    /// backed by this collateral, so the successor's order limit is its usual
    /// half of the net base **less** those open orders.
    #[allow(clippy::too_many_arguments)]
    pub fn register_successor_pool(
        &self,
        predecessor_pool_id: PoolId,
        request: &crate::bitcoin::PoolCollateralRequest,
        spending_transaction: &[u8],
        reason: SuccessionReason,
        fee_reserve_sats: u64,
        now: u64,
        verifier: &dyn crate::bitcoin::BitcoinCollateralVerifier,
        signing_key: &SecretKey,
    ) -> Result<SignedPoolRegistrationV1, SequencerStoreError> {
        let registration = self.register_successor_pool_inner(
            predecessor_pool_id,
            request,
            spending_transaction,
            reason,
            fee_reserve_sats,
            now,
            verifier,
            signing_key,
        )?;
        // What is left of a pool adopted from a silent service only finishes
        // that service's orders, like the pool it follows.
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        if let Some(adopted) = carry::adoption(&connection, predecessor_pool_id)? {
            connection.execute(
                "INSERT OR IGNORE INTO sequencer_adopted_pools(pool_id, old_sequencer_key, new_sequencer_key, carried_events, adopted_at) VALUES(?1, ?2, ?3, 0, ?4)",
                params![
                    registration.record.pool_id.as_slice(),
                    adopted.old_key.as_slice(),
                    adopted.new_key.as_slice(),
                    to_i64(now)?
                ],
            )?;
        }
        Ok(registration)
    }

    #[allow(clippy::too_many_arguments)]
    fn register_successor_pool_inner(
        &self,
        predecessor_pool_id: PoolId,
        request: &crate::bitcoin::PoolCollateralRequest,
        spending_transaction: &[u8],
        reason: SuccessionReason,
        fee_reserve_sats: u64,
        now: u64,
        verifier: &dyn crate::bitcoin::BitcoinCollateralVerifier,
        signing_key: &SecretKey,
    ) -> Result<SignedPoolRegistrationV1, SequencerStoreError> {
        use absl_protocol::pool_registration::PoolRegistrationV1;
        use miniscript::bitcoin::{Transaction, consensus::deserialize, hashes::Hash};

        let spend: Transaction = deserialize(spending_transaction)
            .map_err(|_| SequencerStoreError::InvalidSuccession)?;
        let predecessor_notes = {
            let connection = self
                .connection
                .lock()
                .map_err(|_| SequencerStoreError::LockPoisoned)?;
            notes::pool_notes(&connection, predecessor_pool_id)?
        };
        if let Some(predecessor_notes) = predecessor_notes {
            return self.register_note_successor(
                predecessor_pool_id,
                predecessor_notes,
                request,
                &spend,
                reason,
                fee_reserve_sats,
                now,
                verifier,
                signing_key,
            );
        }
        let [new_outpoint] = request.outpoints.as_slice() else {
            return Err(SequencerStoreError::InvalidSuccession);
        };
        let (predecessor, expected_value, inherited_exposure, seats) = {
            let connection = self
                .connection
                .lock()
                .map_err(|_| SequencerStoreError::LockPoisoned)?;
            let registration: Vec<u8> = connection
                .query_row(
                    "SELECT registration FROM sequencer_pools WHERE pool_id=?1",
                    params![predecessor_pool_id.as_slice()],
                    |row| row.get(0),
                )
                .optional()?
                .ok_or(SequencerStoreError::UnknownPool)?;
            let predecessor = SignedPoolRegistrationV1::decode(&registration)?.record;
            if predecessor.sequencer_key != self.sequencer_key
                && !carry::adopted_here(&connection, predecessor_pool_id)?
            {
                return Err(SequencerStoreError::WrongSequencer);
            }
            if pool_succession(&connection, predecessor_pool_id)?.is_some() {
                return Err(SequencerStoreError::SuccessorAlreadyRegistered);
            }
            // The predecessor's collateral: exactly one registered output.
            let mut statement = connection.prepare(
                "SELECT txid, vout FROM collateral_outpoints WHERE genesis_hash=?1 AND pool_id=?2",
            )?;
            let outpoints = statement
                .query_map(
                    params![
                        predecessor.chain_genesis_hash.as_slice(),
                        predecessor_pool_id.as_slice()
                    ],
                    |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?)),
                )?
                .collect::<Result<Vec<_>, _>>()?;
            drop(statement);
            let [(old_txid, old_vout)] = outpoints.as_slice() else {
                return Err(SequencerStoreError::InvalidSuccession);
            };
            let commitment = PoolRegistrationV1::outpoint_set_commitment(&request.outpoints)
                .map_err(|_| SequencerStoreError::InvalidSuccession)?;
            let vout = usize::try_from(new_outpoint.vout)
                .map_err(|_| SequencerStoreError::InvalidSuccession)?;
            if request.state != crate::bitcoin::CollateralState::C
                || request.chain_genesis_hash != predecessor.chain_genesis_hash
                || request.provider_key != predecessor.provider_key
                || request.collateral_policy_hash != predecessor.collateral_policy_hash
                || request.pool_id
                    != PoolRegistrationV1::derive_pool_id(
                        &request.chain_genesis_hash,
                        &request.provider_key,
                        &request.collateral_policy_hash,
                        &commitment,
                    )
                || spend.compute_txid().to_byte_array() != new_outpoint.txid
                || spend.input.first().is_none_or(|input| {
                    input.previous_output.txid.to_byte_array().as_slice() != old_txid.as_slice()
                        || i64::from(input.previous_output.vout) != *old_vout
                })
                || vout >= spend.output.len()
            {
                return Err(SequencerStoreError::InvalidSuccession);
            }
            let value = spend.output[vout].value.to_sat();
            let allowed = match reason {
                SuccessionReason::RefundPaid => {
                    let paid: bool = connection.query_row(
                        "SELECT EXISTS(SELECT 1 FROM sequencer_refund_signing WHERE txid=?1 AND paid_at IS NOT NULL)",
                        params![new_outpoint.txid.as_slice()],
                        |row| row.get(0),
                    )?;
                    paid && vout + 1 == spend.output.len()
                }
                SuccessionReason::TopUp => vout == 0 && value > predecessor.collateral_sats,
                // Only pools held as notes are renewed.
                SuccessionReason::Renewal => false,
            };
            if !allowed {
                return Err(SequencerStoreError::InvalidSuccession);
            }
            // Orders still open in this pool and the pools before it are
            // backed by the collateral that is moving.
            let mut inherited = 0_u64;
            let mut ancestor = Some(predecessor_pool_id);
            let mut steps = 0;
            while let Some(pool) = ancestor {
                for order in pool_order_summaries(&connection, pool, &self.sequencer_key)? {
                    if matches!(
                        order.phase,
                        OrderPhase::Open | OrderPhase::Paid | OrderPhase::Appealed
                    ) {
                        inherited = inherited
                            .checked_add(order.sats)
                            .ok_or(SequencerStoreError::IntegerRange)?;
                    }
                }
                let earlier: Option<Vec<u8>> = connection
                    .query_row(
                        "SELECT predecessor_pool_id FROM sequencer_pool_successions WHERE successor_pool_id=?1",
                        params![pool.as_slice()],
                        |row| row.get(0),
                    )
                    .optional()?;
                ancestor = earlier
                    .map(|bytes| fixed::<32>(&bytes, "pool id"))
                    .transpose()?;
                steps += 1;
                if steps > 10_000 {
                    return Err(SequencerStoreError::Corrupt("pool succession chain"));
                }
            }
            let mut statement = connection.prepare(
                "SELECT record FROM sequencer_committee_seats WHERE pool_id=?1 ORDER BY committee_key",
            )?;
            let seats = statement
                .query_map(params![predecessor_pool_id.as_slice()], |row| {
                    row.get::<_, Vec<u8>>(0)
                })?
                .collect::<Result<Vec<_>, _>>()?
                .iter()
                .map(|bytes| SignedCommitteeSeatV1::decode(bytes).map_err(Into::into))
                .collect::<Result<Vec<_>, SequencerStoreError>>()?;
            (predecessor, value, inherited, seats)
        };

        // Both nodes must show the new output: confirmed, unspent, at the
        // committee script, with this value.
        let verified = match reason {
            SuccessionReason::RefundPaid => verifier.verify_successor_collateral(request),
            SuccessionReason::TopUp => verifier.verify_pool_collateral(request),
            SuccessionReason::Renewal => return Err(SequencerStoreError::InvalidSuccession),
        }
        .map_err(SequencerStoreError::BitcoinVerification)?;
        if verified.collateral_sats != expected_value {
            return Err(SequencerStoreError::InvalidSuccession);
        }
        let net_base = verified
            .collateral_sats
            .checked_sub(fee_reserve_sats)
            .filter(|net| *net > 0)
            .ok_or(SequencerStoreError::InvalidSuccession)?;
        let signed = SignedPoolRegistrationV1::sign(
            PoolRegistrationV1 {
                chain_genesis_hash: request.chain_genesis_hash,
                pool_id: request.pool_id,
                provider_key: request.provider_key,
                collateral_policy_hash: request.collateral_policy_hash,
                outpoint_set_commitment: verified.outpoint_set_commitment,
                collateral_verification_ref: verified.verification_reference,
                collateral_sats: verified.collateral_sats,
                fee_reserve_sats,
                aggregate_cap_sats: (net_base / 2).saturating_sub(inherited_exposure),
                sequencer_key: self.sequencer_key,
                registry_sequence: predecessor
                    .registry_sequence
                    .checked_add(1)
                    .ok_or(SequencerStoreError::IntegerRange)?,
                previous_registration_hash: predecessor.record_hash()?,
            },
            signing_key,
        )?;
        self.store_committee_seats(request.pool_id, &seats)?;
        self.register_pool(signed.clone())?;
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        connection.execute(
            "INSERT INTO sequencer_pool_successions(predecessor_pool_id, successor_pool_id, spending_txid, successor_vout, reason, rolled_at) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                predecessor_pool_id.as_slice(),
                request.pool_id.as_slice(),
                new_outpoint.txid.as_slice(),
                i64::from(new_outpoint.vout),
                match reason {
                    SuccessionReason::RefundPaid => 1,
                    SuccessionReason::TopUp => 2,
                    SuccessionReason::Renewal => 3,
                },
                to_i64(now)?
            ],
        )?;
        Ok(signed)
    }

    /// Fully signed refunds that are not yet paid, as (pool, order). The
    /// daemon broadcasts these and watches them confirm.
    pub fn refunds_in_flight(&self) -> Result<Vec<(PoolId, [u8; 32])>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let mut statement = connection.prepare(
            "SELECT pool_id, order_id FROM sequencer_refund_signing WHERE complete=1 AND paid_at IS NULL ORDER BY pool_id, order_id",
        )?;
        statement
            .query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?
            .iter()
            .map(|(pool, order)| {
                Ok((
                    fixed::<32>(pool, "pool id")?,
                    fixed::<32>(order, "order id")?,
                ))
            })
            .collect()
    }

    /// Note that a fully signed refund was handed to the Bitcoin nodes.
    pub fn record_refund_broadcast(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
        now: u64,
    ) -> Result<(), SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let updated = connection.execute(
            "UPDATE sequencer_refund_signing SET broadcast_at=COALESCE(broadcast_at, ?3) WHERE complete=1 AND txid=(SELECT txid FROM sequencer_refund_signing WHERE pool_id=?1 AND order_id=?2)",
            params![pool_id.as_slice(), order_id.as_slice(), to_i64(now)?],
        )?;
        if updated == 0 {
            return Err(SequencerStoreError::RefundSigningNotOpen);
        }
        Ok(())
    }

    /// Close a refunded order. `confirmations` is what both Bitcoin nodes
    /// agreed for the transaction `txid`; it must be this order's refund
    /// transaction and at least `required_confirmations` deep. The order is
    /// closed with a signed ledger event and its capacity is released.
    /// Returns `false`, changing nothing, while the refund is too shallow.
    pub fn record_refund_confirmed(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
        txid: [u8; 32],
        confirmations: u32,
        required_confirmations: u32,
        now: u64,
        signing_key: &SecretKey,
    ) -> Result<bool, SequencerStoreError> {
        let action = {
            let mut connection = self
                .connection
                .lock()
                .map_err(|_| SequencerStoreError::LockPoisoned)?;
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let signing = refund_signing(&transaction, pool_id, order_id)?
                .ok_or(SequencerStoreError::RefundSigningNotOpen)?;
            if !signing.complete || signing.txid != txid || required_confirmations == 0 {
                return Err(SequencerStoreError::InvalidRefundSignature);
            }
            // If an earlier call recorded the payment but could not append
            // the release, finish the job now instead of leaving it half done.
            if signing.paid_at.is_some()
                && lifecycle_state_tx(&transaction, pool_id, order_id, &self.sequencer_key)?
                    .is_some_and(|(_, _, released)| released)
            {
                return Ok(true);
            }
            if signing.paid_at.is_none() && confirmations < required_confirmations {
                return Ok(false);
            }
            let chain: Vec<u8> = transaction.query_row(
                "SELECT registration FROM sequencer_pools WHERE pool_id=?1",
                params![pool_id.as_slice()],
                |row| row.get(0),
            )?;
            let chain = SignedPoolRegistrationV1::decode(&chain)?
                .record
                .chain_genesis_hash;
            let row: (i64, i64, Vec<u8>, i64) = transaction.query_row(
                "SELECT queue_sequence, sats_amount, request_commitment, block_sequence FROM sequencer_queue WHERE pool_id=?1 AND order_id=?2 AND status=1",
                params![pool_id.as_slice(), order_id.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )?;
            transaction.execute(
                "UPDATE sequencer_refund_signing SET paid_at=COALESCE(paid_at, ?3), broadcast_at=COALESCE(broadcast_at, ?3) WHERE pool_id=?1 AND order_id=?2",
                params![pool_id.as_slice(), order_id.as_slice(), to_i64(now)?],
            )?;
            transaction.commit()?;
            PoolOrderActionV1::release_for(
                chain,
                pool_id,
                positive(row.3)?,
                positive(row.0)?,
                order_id,
                positive(row.1)?,
                fixed::<32>(&row.2, "request commitment")?,
            )
        };
        self.append_lifecycle_event(action, now, signing_key)?;
        Ok(true)
    }

    /// Put on hold every key holder that has not signed a refund transaction
    /// whose signing time has passed without enough signatures. This is the
    /// binding part of a ruling: it applies to a key holder whichever way it
    /// voted. Returns how many orders are waiting on an overdue transaction.
    pub fn advance_all_due_refund_signing(&self, now: u64) -> Result<usize, SequencerStoreError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let due: Vec<(Vec<u8>, Vec<u8>, Vec<u8>, i64)> = {
            let mut statement = transaction.prepare(
                "SELECT pool_id, order_id, txid, overdue FROM sequencer_refund_signing WHERE complete=0 AND deadline < ?1",
            )?;
            statement
                .query_map(params![to_i64(now)?], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })?
                .collect::<Result<Vec<_>, _>>()?
        };
        for (pool, order, txid, overdue) in &due {
            if *overdue != 0 {
                continue;
            }
            transaction.execute(
                "INSERT OR IGNORE INTO sequencer_key_holder_holds(pool_id, order_id, operator_key) SELECT s.pool_id, ?2, s.operator_key FROM sequencer_committee_seats s WHERE s.pool_id=?1 AND NOT EXISTS(SELECT 1 FROM sequencer_refund_tx_signatures g WHERE g.txid=?3 AND g.committee_key=s.committee_key)",
                params![pool.as_slice(), order.as_slice(), txid.as_slice()],
            )?;
            transaction.execute(
                "UPDATE sequencer_refund_signing SET overdue=1 WHERE pool_id=?1 AND order_id=?2",
                params![pool.as_slice(), order.as_slice()],
            )?;
        }
        transaction.commit()?;
        Ok(due.len())
    }

    /// Put decided refunds out for signing, one transaction per collateral
    /// output per round.
    ///
    /// A refund is ready when its order has a refund decision and the payer
    /// has revealed the destination. When the first ready refund for a
    /// collateral output is seen, the chain height is noted and a round of
    /// [`REFUND_ROUND_BLOCKS`] begins. Every refund that becomes ready during
    /// the round joins it. When the round ends they are all paid by one
    /// transaction. This is also the quiet period before a payout.
    ///
    /// Nothing is opened for a collateral output that a refund transaction
    /// already spends; later refunds wait for its successor pool. Pools not
    /// in `requests` are skipped. The fee is the transaction's size at twice
    /// the last observed feerate, at most the 100 sat/vB ceiling the fee
    /// reserve is sized for; with no reading, the ceiling is used. Returns
    /// how many transactions were opened.
    pub fn open_due_refund_signing(
        &self,
        requests: &[crate::bitcoin::PoolCollateralRequest],
        tip_height: u32,
        now: u64,
    ) -> Result<usize, SequencerStoreError> {
        use absl_engine::capacity::PAYOUT_SIZE_MODEL_V1;
        // Ready refunds grouped by the pool that holds their collateral now.
        let mut ready: std::collections::BTreeMap<PoolId, Vec<(PoolId, [u8; 32], usize)>> =
            std::collections::BTreeMap::new();
        let mut rounds_ended: Vec<(PoolId, Option<u64>)> = Vec::new();
        {
            let connection = self
                .connection
                .lock()
                .map_err(|_| SequencerStoreError::LockPoisoned)?;
            let mut statement = connection.prepare(
                "SELECT d.pool_id, d.order_id, d.decision, length(r.script_pubkey) FROM sequencer_judge_decisions d JOIN sequencer_refund_destinations r ON r.pool_id=d.pool_id AND r.order_id=d.order_id WHERE NOT EXISTS(SELECT 1 FROM sequencer_refund_signing s WHERE s.pool_id=d.pool_id AND s.order_id=d.order_id) ORDER BY d.pool_id, d.order_id",
            )?;
            let rows = statement
                .query_map([], |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            drop(statement);
            for (pool, order, decision, script_len) in rows {
                if SignedJudgeDecisionV1::decode(&decision)?.record.outcome != JudgeOutcome::Refund
                {
                    continue;
                }
                let pool_id = fixed::<32>(&pool, "pool id")?;
                ready
                    .entry(collateral_head(&connection, pool_id)?)
                    .or_default()
                    .push((
                        pool_id,
                        fixed::<32>(&order, "order id")?,
                        usize::try_from(script_len)
                            .map_err(|_| SequencerStoreError::IntegerRange)?,
                    ));
            }
            for collateral_pool in ready.keys() {
                // The refund's round is running: a top-up that has not
                // reached the Bitcoin nodes is dropped now, so it cannot be
                // broadcast mid-round and make the refund start over.
                top_up::refund_must_wait_for_top_up(&connection, *collateral_pool)?;
                // A pool held as notes pays each refund from the order's own
                // notes, with what the provider signed in advance.
                let held_as_notes = notes::pool_notes(&connection, *collateral_pool)?.is_some();
                let chain = if held_as_notes {
                    let registration: Vec<u8> = connection.query_row(
                        "SELECT registration FROM sequencer_pools WHERE pool_id=?1",
                        params![collateral_pool.as_slice()],
                        |row| row.get(0),
                    )?;
                    SignedPoolRegistrationV1::decode(&registration)?
                        .record
                        .chain_genesis_hash
                } else {
                    let Some(request) = requests
                        .iter()
                        .find(|request| request.pool_id == *collateral_pool)
                    else {
                        continue;
                    };
                    let [source] = request.outpoints.as_slice() else {
                        continue;
                    };
                    if refund_spends_output(&connection, source)? {
                        continue;
                    }
                    request.chain_genesis_hash
                };
                let started: Option<i64> = connection
                    .query_row(
                        "SELECT first_seen_height FROM sequencer_refund_rounds WHERE collateral_pool_id=?1",
                        params![collateral_pool.as_slice()],
                        |row| row.get(0),
                    )
                    .optional()?;
                match started {
                    None => {
                        connection.execute(
                            "INSERT INTO sequencer_refund_rounds(collateral_pool_id, first_seen_height) VALUES(?1, ?2)",
                            params![collateral_pool.as_slice(), i64::from(tip_height)],
                        )?;
                    }
                    Some(height)
                        if i64::from(tip_height) >= height + i64::from(REFUND_ROUND_BLOCKS) =>
                    {
                        let feerate: Option<i64> = connection
                            .query_row(
                                "SELECT feerate_sat_per_vb FROM chain_fee_observations WHERE genesis_hash = ?1",
                                params![chain.as_slice()],
                                |row| row.get(0),
                            )
                            .optional()?;
                        rounds_ended.push((*collateral_pool, feerate.map(positive).transpose()?));
                    }
                    Some(_) => {}
                }
            }
        }
        let mut opened = 0;
        for (collateral_pool, observed) in rounds_ended {
            let held_as_notes = {
                let connection = self
                    .connection
                    .lock()
                    .map_err(|_| SequencerStoreError::LockPoisoned)?;
                notes::pool_notes(&connection, collateral_pool)?.is_some()
            };
            if held_as_notes {
                // Each refund is its own transaction over its own notes, one
                // at a time per pool: the next one ready in the same round
                // goes out as soon as the one before is paid and the pool's
                // successor is registered, without a new round.
                let mut left = 0;
                for (pool_id, order_id, _) in ready[&collateral_pool].clone() {
                    match self.open_presigned_refund(pool_id, order_id, observed, now) {
                        Ok(_) => opened += 1,
                        Err(SequencerStoreError::RefundAlreadyInFlight) => left += 1,
                        Err(
                            SequencerStoreError::RefundSigningAlreadyOpen
                            | SequencerStoreError::RefundNotPresigned
                            | SequencerStoreError::CollateralRequestMismatch,
                        ) => {}
                        Err(error) => return Err(error),
                    }
                }
                if left == 0 {
                    let connection = self
                        .connection
                        .lock()
                        .map_err(|_| SequencerStoreError::LockPoisoned)?;
                    connection.execute(
                        "DELETE FROM sequencer_refund_rounds WHERE collateral_pool_id=?1",
                        params![collateral_pool.as_slice()],
                    )?;
                }
                continue;
            }
            let Some(request) = requests
                .iter()
                .find(|request| request.pool_id == collateral_pool)
            else {
                continue;
            };
            let batch: Vec<_> = ready[&collateral_pool]
                .iter()
                .take(usize::try_from(PAYOUT_SIZE_MODEL_V1.max_claims_per_payout).unwrap_or(1))
                .copied()
                .collect();
            let script_lens: Vec<usize> = batch.iter().map(|(_, _, length)| *length).collect();
            let Some(vbytes) = request
                .key_profile
                .clone()
                .validate()
                .ok()
                .and_then(|profile| {
                    crate::bitcoin_descriptor::build_block7_state_descriptors_v1(
                        &profile,
                        request.nums_tweak,
                    )
                    .ok()
                })
                .and_then(|descriptors| {
                    crate::bitcoin_tx::committee_payout_vbytes(
                        descriptors.c.leaves.first()?,
                        &script_lens,
                    )
                })
            else {
                continue;
            };
            let feerate = observed
                .map_or(FEE_CEILING_SAT_PER_VB, |rate| rate.saturating_mul(2))
                .clamp(1, FEE_CEILING_SAT_PER_VB);
            let orders: Vec<(PoolId, [u8; 32])> = batch
                .iter()
                .map(|(pool, order, _)| (*pool, *order))
                .collect();
            match self.open_refund_batch(
                request,
                &orders,
                vbytes.saturating_mul(feerate),
                WORKING_REFUND_MINIMUM_OUTPUT_SATS,
                now,
            ) {
                Ok(_) => {
                    opened += 1;
                    // The round is over. Refunds that become ready later
                    // start a new one against the successor collateral.
                    let connection = self
                        .connection
                        .lock()
                        .map_err(|_| SequencerStoreError::LockPoisoned)?;
                    connection.execute(
                        "DELETE FROM sequencer_refund_rounds WHERE collateral_pool_id=?1",
                        params![collateral_pool.as_slice()],
                    )?;
                }
                Err(
                    SequencerStoreError::RefundSigningAlreadyOpen
                    | SequencerStoreError::RefundAlreadyInFlight
                    | SequencerStoreError::CollateralRequestMismatch
                    | SequencerStoreError::RefundTransaction(_),
                ) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(opened)
    }

    /// The signed decision on an appealed order, if the judges reached one.
    pub fn judge_decision(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
    ) -> Result<Option<SignedJudgeDecisionV1>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        judge_decision(&connection, pool_id, order_id)
    }

    /// The signed votes of the deciding round, dissent included, so the
    /// decision can be recounted. Empty until the case is decided: votes stay
    /// private while judges can still be influenced by each other.
    pub fn decided_votes(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
    ) -> Result<Vec<SignedJudgeVoteV1>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        match judge_decision(&connection, pool_id, order_id)? {
            Some(decision) => round_votes(&connection, pool_id, order_id, decision.record.round),
            None => Ok(Vec::new()),
        }
    }

    /// True while this operator, as a key holder, has left a case unanswered
    /// past its time. A provider in this state takes no new orders in its own
    /// pool; a wallet in this state sends none.
    pub fn has_judging_hold(&self, operator_key: [u8; 32]) -> Result<bool, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        operator_has_judging_hold(&connection, &operator_key)
    }

    /// Move a draw on once its time has passed with no decision.
    ///
    /// Outside judges who did not vote each get one missed draw counted, and
    /// the next step is taken: one redraw of outside judges who were not
    /// drawn before, then the pool's key holders. Votes of a round that did
    /// not reach a majority are not carried over. Returns the new draw.
    ///
    /// When the key holders' own time passes, every key holder who has not
    /// voted is put on hold until it votes or the case is decided, and this
    /// returns [`SequencerStoreError::JudgingStalled`] on every call until
    /// then, so the case cannot be lost silently. Returns `None` if the time
    /// has not passed or the case is decided.
    pub fn advance_judging(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
        now: u64,
    ) -> Result<Option<JudgeDraw>, SequencerStoreError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (draw, entropy, closed) = latest_judge_draw(&transaction, pool_id, order_id)?
            .ok_or(SequencerStoreError::JudgingNotOpen)?;
        if now <= draw.deadline || judge_decision(&transaction, pool_id, order_id)?.is_some() {
            return Ok(None);
        }
        let silent = draw.judges.iter().filter(|(_, at)| at.is_none());
        if matches!(
            draw.step,
            JudgeStep::KeyHolders | JudgeStep::KeyHoldersSecondVote
        ) {
            if !closed {
                for (key, _) in silent {
                    transaction.execute(
                        "INSERT OR IGNORE INTO sequencer_key_holder_holds(pool_id, order_id, operator_key) VALUES(?1, ?2, ?3)",
                        params![pool_id.as_slice(), order_id.as_slice(), key.as_slice()],
                    )?;
                }
                transaction.execute(
                    "UPDATE sequencer_judge_draws SET closed=1 WHERE pool_id=?1 AND order_id=?2 AND round=?3",
                    params![pool_id.as_slice(), order_id.as_slice(), i64::from(draw.round)],
                )?;
                transaction.commit()?;
            }
            return Err(SequencerStoreError::JudgingStalled);
        }
        for (key, _) in silent {
            transaction.execute(
                "INSERT INTO sequencer_judging_duty(payer_key, missed_since_served) VALUES(?1, 1) ON CONFLICT(payer_key) DO UPDATE SET missed_since_served = missed_since_served + 1",
                params![key.as_slice()],
            )?;
        }
        transaction.execute(
            "UPDATE sequencer_judge_draws SET closed=1 WHERE pool_id=?1 AND order_id=?2 AND round=?3",
            params![pool_id.as_slice(), order_id.as_slice(), i64::from(draw.round)],
        )?;
        let next = next_judge_step_after_no_answer(draw.step)
            .ok_or(SequencerStoreError::Corrupt("judge step"))?;
        let context = judging_context(&transaction, pool_id, order_id)?;
        let mut eligible = eligible_outside_judges(
            &transaction,
            &self.sequencer_key,
            &context,
            pool_id,
            order_id,
            now,
        )?;
        // Nobody is asked twice for the same case.
        let mut earlier = transaction.prepare(
            "SELECT judge_key FROM sequencer_judge_draw_members WHERE pool_id=?1 AND order_id=?2",
        )?;
        let drawn_before = earlier
            .query_map(params![pool_id.as_slice(), order_id.as_slice()], |row| {
                row.get::<_, Vec<u8>>(0)
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(earlier);
        eligible.retain(|key| !drawn_before.iter().any(|drawn| drawn.as_slice() == key));
        // Nobody who was not on the first list either: it was fixed before
        // the draw value was known, and this round reuses that value.
        let first_list = judge_candidates(&transaction, pool_id, order_id, 1)?;
        eligible.retain(|key| first_list.contains(key));
        if matches!(next, JudgeStep::OutsideJudges { .. }) {
            write_judge_candidates(&transaction, pool_id, order_id, draw.round + 1, &eligible)?;
        }
        let step = match next {
            JudgeStep::OutsideJudges { .. }
                if eligible.len() < outside_judges_per_case(context.stage) =>
            {
                JudgeStep::KeyHolders
            }
            other => other,
        };
        let new_draw = write_judge_draw(
            &transaction,
            pool_id,
            order_id,
            draw.round + 1,
            step,
            entropy,
            now,
            &context,
            eligible,
        )?;
        transaction.commit()?;
        Ok(Some(new_draw))
    }

    /// Advance every open draw whose time has passed. Returns how many steps
    /// were taken and how many cases are stalled at the key holders.
    pub fn advance_all_due_judging(&self, now: u64) -> Result<(usize, usize), SequencerStoreError> {
        let due: Vec<(Vec<u8>, Vec<u8>)> = {
            let connection = self
                .connection
                .lock()
                .map_err(|_| SequencerStoreError::LockPoisoned)?;
            let mut statement = connection.prepare(
                "SELECT d.pool_id, d.order_id FROM sequencer_judge_draws d WHERE d.deadline < ?1 AND d.round = (SELECT MAX(round) FROM sequencer_judge_draws x WHERE x.pool_id=d.pool_id AND x.order_id=d.order_id) AND NOT EXISTS(SELECT 1 FROM sequencer_judge_decisions j WHERE j.pool_id=d.pool_id AND j.order_id=d.order_id)",
            )?;
            statement
                .query_map(params![to_i64(now)?], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?
        };
        let (mut stepped, mut stalled) = (0, 0);
        for (pool, order) in due {
            match self.advance_judging(
                fixed::<32>(&pool, "pool id")?,
                fixed::<32>(&order, "order id")?,
                now,
            ) {
                Ok(Some(_)) => stepped += 1,
                Ok(None) => {}
                Err(SequencerStoreError::JudgingStalled) => stalled += 1,
                Err(error) => return Err(error),
            }
        }
        Ok((stepped, stalled))
    }

    /// Missed judging draws counted against a payer since it last served.
    pub fn missed_judging_draws(&self, payer_key: [u8; 32]) -> Result<u32, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        missed_judging_draws(&connection, &payer_key)
    }

    /// Persist a fail-closed collateral halt. The Bitcoin monitor should use
    /// the same database path as this sequencer; this method is also useful to
    /// an in-process monitor that shares the sequencer store directly.
    pub fn halt_pool(
        &self,
        genesis_hash: [u8; 32],
        pool_id: [u8; 32],
        reason_code: &str,
    ) -> Result<(), SequencerStoreError> {
        if genesis_hash == [0; 32]
            || pool_id == [0; 32]
            || reason_code.is_empty()
            || reason_code.len() > 64
        {
            return Err(SequencerStoreError::Corrupt(
                "invalid collateral halt record",
            ));
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| SequencerStoreError::Corrupt("system clock before epoch"))?
            .as_secs();
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        connection.execute(
            "INSERT OR IGNORE INTO collateral_pool_halts
             (genesis_hash, pool_id, reason_code, halted_at_unix) VALUES (?1, ?2, ?3, ?4)",
            params![
                genesis_hash.as_slice(),
                pool_id.as_slice(),
                reason_code,
                to_i64(now)?
            ],
        )?;
        Ok(())
    }

    fn register_pool_inner(
        &self,
        registration: SignedPoolRegistrationV1,
        verified: Option<&crate::bitcoin::VerifiedPoolCollateral>,
    ) -> Result<(), SequencerStoreError> {
        registration.verify()?;
        let record = &registration.record;
        if record.sequencer_key != self.sequencer_key {
            return Err(SequencerStoreError::WrongSequencer);
        }
        let bytes = registration.encode()?.to_vec();
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        faults::refuse_if_frozen(&transaction, &self.sequencer_key)?;
        if let Some(verified) = verified {
            if verified.outpoint_set_commitment != record.outpoint_set_commitment
                || verified.collateral_sats != record.collateral_sats
                || verified.verification_reference != record.collateral_verification_ref
            {
                return Err(SequencerStoreError::CollateralNotVerified);
            }
            transaction.execute(
                "INSERT INTO collateral_pool_verifications
                 (genesis_hash, pool_id, outpoint_set_commitment, collateral_sats, verification_reference, tip_height, tip_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT (genesis_hash, pool_id) DO UPDATE SET
                     outpoint_set_commitment = excluded.outpoint_set_commitment,
                     collateral_sats = excluded.collateral_sats,
                     verification_reference = excluded.verification_reference,
                     tip_height = excluded.tip_height,
                     tip_hash = excluded.tip_hash",
                params![
                    record.chain_genesis_hash.as_slice(), record.pool_id.as_slice(),
                    verified.outpoint_set_commitment.as_slice(),
                    to_i64(verified.collateral_sats)?, verified.verification_reference.as_slice(),
                    i64::from(verified.tip_height), verified.tip_hash.as_slice()
                ],
            )?;
        }
        // A pool whose collateral sits under a staged committee opens only
        // once every committee key has a checked seat record.
        let key_holders: Option<i64> = transaction
            .query_row(
                "SELECT key_holders FROM collateral_pool_committees WHERE genesis_hash=?1 AND pool_id=?2",
                params![record.chain_genesis_hash.as_slice(), record.pool_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(key_holders) = key_holders {
            let seats: i64 = transaction.query_row(
                "SELECT COUNT(*) FROM sequencer_committee_seats WHERE pool_id=?1",
                params![record.pool_id.as_slice()],
                |row| row.get(0),
            )?;
            if seats != key_holders {
                return Err(SequencerStoreError::CommitteeSeatsMissing);
            }
        }
        require_collateral_gate(&transaction, record)?;
        let existing_pool: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT pool_id FROM sequencer_pools WHERE pool_id = ?1",
                params![record.pool_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        if existing_pool.is_some() {
            return Err(SequencerStoreError::PoolAlreadyRegistered);
        }
        let existing_set: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT pool_id FROM sequencer_pools WHERE outpoint_set_commitment = ?1",
                params![record.outpoint_set_commitment.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        if existing_set.is_some() {
            return Err(SequencerStoreError::CollateralSetAlreadyRegistered);
        }
        transaction.execute(
            "INSERT INTO sequencer_pools(pool_id, registration, outpoint_set_commitment, next_queue_sequence, next_block_sequence, head_hash, halted) VALUES(?1, ?2, ?3, 1, 1, ?4, 0)",
            params![record.pool_id.as_slice(), bytes, record.outpoint_set_commitment.as_slice(), [0_u8; 32].as_slice()],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Admit a payer. The record must carry the payer's own signature and an
    /// admission signature from this sequencer's key, which is the prototype
    /// registrar. A renewal replaces the stored record only when it extends
    /// the validity; it never clears a suspension.
    pub fn register_payer(
        &self,
        registration: &SignedPayerRegistrationV1,
        now: u64,
    ) -> Result<(), SequencerStoreError> {
        registration
            .verify_from(&self.sequencer_key)
            .map_err(|_| SequencerStoreError::InvalidPayerRegistration)?;
        let record = &registration.record;
        if !record.is_valid_at(now) {
            return Err(SequencerStoreError::InvalidPayerRegistration);
        }
        let encoded = registration.encode()?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<(Vec<u8>, Vec<u8>, i64)> = transaction
            .query_row(
                "SELECT registration, chain_genesis_hash, valid_until FROM sequencer_payers WHERE payer_key = ?1",
                params![record.payer_key.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        match existing {
            None => {
                transaction.execute(
                    "INSERT INTO sequencer_payers(payer_key, chain_genesis_hash, registration, registered_at, valid_until) VALUES(?1, ?2, ?3, ?4, ?5)",
                    params![
                        record.payer_key.as_slice(),
                        record.chain_genesis_hash.as_slice(),
                        encoded.as_slice(),
                        to_i64(record.registered_at)?,
                        to_i64(record.valid_until)?,
                    ],
                )?;
            }
            Some((stored, _, _)) if stored.as_slice() == encoded => {}
            Some((stored, chain, valid_until)) => {
                // A renewal keeps the key with the same business: the
                // per-business limit could be escaped by moving a key to
                // another identity.
                let stored = SignedPayerRegistrationV1::decode(&stored)?;
                if chain.as_slice() != record.chain_genesis_hash
                    || record.valid_until <= positive(valid_until)?
                    || stored.record.identity_commitment != record.identity_commitment
                {
                    return Err(SequencerStoreError::InvalidPayerRegistration);
                }
                transaction.execute(
                    "UPDATE sequencer_payers SET registration = ?2, registered_at = ?3, valid_until = ?4 WHERE payer_key = ?1",
                    params![
                        record.payer_key.as_slice(),
                        encoded.as_slice(),
                        to_i64(record.registered_at)?,
                        to_i64(record.valid_until)?,
                    ],
                )?;
            }
        }
        transaction.commit()?;
        Ok(())
    }

    /// Stop a registered payer from opening new orders. Orders it already
    /// has, and its right to appeal them, are not affected.
    pub fn suspend_payer(
        &self,
        payer_key: [u8; 32],
        reason_code: &str,
    ) -> Result<(), SequencerStoreError> {
        if reason_code.is_empty() || reason_code.len() > 64 {
            return Err(SequencerStoreError::InvalidPayerRegistration);
        }
        self.set_payer_suspension(payer_key, Some(reason_code))
    }

    pub fn reinstate_payer(&self, payer_key: [u8; 32]) -> Result<(), SequencerStoreError> {
        self.set_payer_suspension(payer_key, None)
    }

    fn set_payer_suspension(
        &self,
        payer_key: [u8; 32],
        reason_code: Option<&str>,
    ) -> Result<(), SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let changed = connection.execute(
            "UPDATE sequencer_payers SET suspended = ?2, suspension_reason = ?3 WHERE payer_key = ?1",
            params![
                payer_key.as_slice(),
                i64::from(reason_code.is_some()),
                reason_code
            ],
        )?;
        if changed == 0 {
            return Err(SequencerStoreError::PayerNotRegistered);
        }
        Ok(())
    }

    pub fn payer_status(
        &self,
        payer_key: [u8; 32],
        now: u64,
    ) -> Result<Option<PayerStatus>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let row: Option<(Vec<u8>, i64)> = connection
            .query_row(
                "SELECT registration, suspended FROM sequencer_payers WHERE payer_key = ?1",
                params![payer_key.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((bytes, suspended)) = row else {
            return Ok(None);
        };
        let registration = SignedPayerRegistrationV1::decode(&bytes)?;
        let standing = if suspended != 0 {
            PayerStanding::Suspended
        } else if registration.record.is_valid_at(now) {
            PayerStanding::Active
        } else {
            PayerStanding::Expired
        };
        Ok(Some(PayerStatus {
            registration,
            standing,
        }))
    }

    /// Atomically assign queue position. The private refund commitment is
    /// validated but only its salted request commitment is persisted/published.
    pub fn submit_intent(
        &self,
        signed_intent: &SignedOrderIntentV1,
        received_at: u64,
    ) -> Result<QueueReceipt, SequencerStoreError> {
        signed_intent
            .verify_at(received_at)
            .map_err(|_| SequencerStoreError::InvalidIntent)?;
        if signed_intent.expires_at.saturating_sub(received_at) < MIN_INTENT_RUNWAY_SECONDS {
            return Err(SequencerStoreError::InvalidIntent);
        }
        let intent = &signed_intent.intent;
        let commitment = signed_intent.request_commitment()?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        faults::refuse_if_frozen(&connection, &self.sequencer_key)?;
        faults::refuse_if_handed_over(&connection, intent.pool_id, &self.sequencer_key)?;
        if carry::adopted_here(&connection, collateral_head(&connection, intent.pool_id)?)? {
            return Err(SequencerStoreError::PoolHandedOver);
        }
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_active_payer(
            &transaction,
            &self.sequencer_key,
            signed_intent,
            received_at,
        )?;
        let registration_row: Option<(Vec<u8>, i64)> = transaction
            .query_row(
                "SELECT registration, halted FROM sequencer_pools WHERE pool_id = ?1",
                params![intent.pool_id.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let (registration_bytes, halted) =
            registration_row.ok_or(SequencerStoreError::UnknownPool)?;
        if halted != 0 {
            return Err(SequencerStoreError::PoolHalted);
        }
        let registration = SignedPoolRegistrationV1::decode(&registration_bytes)?;
        if registration.record.pool_id != intent.pool_id
            || registration.record.chain_genesis_hash != intent.chain_genesis_hash
        {
            return Err(SequencerStoreError::InvalidIntent);
        }
        require_collateral_gate(&transaction, &registration.record)?;
        let provider_blocked: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM sequencer_payer_blocks WHERE pool_id=?1 AND payer_key=?2 AND blocked=1)",
            params![intent.pool_id.as_slice(), signed_intent.wallet_key.as_slice()],
            |row| row.get(0),
        )?;
        let existing_order: Option<(i64, Vec<u8>)> = transaction
            .query_row(
                "SELECT queue_sequence, request_commitment FROM sequencer_queue WHERE pool_id = ?1 AND order_id = ?2",
                params![intent.pool_id.as_slice(), intent.order_id.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((sequence, existing_commitment)) = existing_order {
            if existing_commitment.as_slice() == commitment {
                transaction.commit()?;
                return Ok(QueueReceipt {
                    pool_id: intent.pool_id,
                    order_id: intent.order_id,
                    queue_sequence: positive(sequence)?,
                });
            }
            return Err(SequencerStoreError::DuplicateOrder);
        }
        let nonce_used: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM sequencer_intent_auth WHERE wallet_key = ?1 AND wallet_nonce = ?2)",
            params![signed_intent.wallet_key.as_slice(), intent.wallet_nonce.as_slice()],
            |row| row.get(0),
        )?;
        if nonce_used {
            return Err(SequencerStoreError::ReplayedIntent);
        }
        let pending_pool: i64 = transaction.query_row(
            "SELECT count(*) FROM sequencer_queue WHERE pool_id = ?1 AND status = 0",
            params![intent.pool_id.as_slice()],
            |row| row.get(0),
        )?;
        let pending_wallet: i64 = transaction.query_row(
            "SELECT count(*) FROM sequencer_queue q JOIN sequencer_intent_auth a USING(pool_id, queue_sequence) WHERE q.status = 0 AND a.wallet_key = ?1",
            params![signed_intent.wallet_key.as_slice()],
            |row| row.get(0),
        )?;
        let recent_wallet: i64 = transaction.query_row(
            "SELECT count(*) FROM sequencer_intent_auth WHERE wallet_key = ?1 AND received_at > ?2",
            params![
                signed_intent.wallet_key.as_slice(),
                to_i64(received_at.saturating_sub(60))?
            ],
            |row| row.get(0),
        )?;
        if pending_pool >= MAX_PENDING_PER_POOL as i64
            || pending_wallet >= MAX_PENDING_PER_WALLET as i64
            || recent_wallet >= MAX_WALLET_SUBMISSIONS_PER_MINUTE as i64
        {
            return Err(SequencerStoreError::RateLimited);
        }
        // A provider's block and the per-payer limit apply to new orders only.
        // An exact retry of an order already queued returned above.
        if provider_blocked {
            return Err(SequencerStoreError::PayerBlockedByProvider);
        }
        if judging_duty_holds_new_orders(missed_judging_draws(
            &transaction,
            &signed_intent.wallet_key,
        )?) || operator_has_judging_hold(&transaction, &signed_intent.wallet_key)?
        {
            return Err(SequencerStoreError::JudgingDutyHold);
        }
        // Collateral that moved on, or is short of its stage's fixed size
        // after a refund, backs no new orders.
        if pool_succession(&transaction, intent.pool_id)?.is_some() {
            return Err(SequencerStoreError::PoolRetired);
        }
        // A provider that asked to leave takes no new orders.
        if exit::exit_of(&transaction, intent.pool_id)?.is_some() {
            return Err(SequencerStoreError::PoolExiting);
        }
        if pool_below_floor(&transaction, &registration.record)? {
            return Err(SequencerStoreError::PoolBelowFloor);
        }
        // A provider that holds a key to someone else's pool and ignores a
        // case there takes no new orders in its own pool until it votes.
        if operator_has_judging_hold(&transaction, &registration.record.provider_key)? {
            return Err(SequencerStoreError::ProviderJudgingHold);
        }
        let live_orders: Vec<OrderSummary> = pool_order_summaries(
            &transaction,
            intent.pool_id,
            &registration.record.sequencer_key,
        )?
        .into_iter()
        .filter(|order| order.phase.holds_exposure())
        .collect();
        // The limit is per business, not per key: every key the registrar
        // admitted under the same identity counts against one cap.
        let business = same_business_keys(&transaction, &signed_intent.wallet_key)?;
        let payer_exposure = live_orders
            .iter()
            .filter(|order| business.contains(&order.payer_key))
            .try_fold(0_u64, |total, order| total.checked_add(order.sats))
            .ok_or(SequencerStoreError::IntegerRange)?;
        if payer_exposure
            .checked_add(intent.sats_amount)
            .is_none_or(|total| {
                total > payer_exposure_cap_sats(registration.record.net_base_sats())
            })
        {
            return Err(SequencerStoreError::PayerExposureLimit);
        }
        // Fee gauge: with this order added, the registered reserve must still
        // refund every queued and open order at the last observed feerate.
        let gauge = fee_gauge(
            &transaction,
            &registration.record,
            u64::try_from(live_orders.len())
                .ok()
                .and_then(|count| count.checked_add(1))
                .ok_or(SequencerStoreError::IntegerRange)?,
            received_at,
        )?;
        match gauge.state {
            FeeGaugeState::NotObserved | FeeGaugeState::Sufficient => {}
            FeeGaugeState::Short => return Err(SequencerStoreError::FeeReserveInsufficient),
            FeeGaugeState::Stale => return Err(SequencerStoreError::FeeObservationStale),
        }
        let next: i64 = transaction.query_row(
            "SELECT next_queue_sequence FROM sequencer_pools WHERE pool_id = ?1",
            params![intent.pool_id.as_slice()],
            |row| row.get(0),
        )?;
        let sequence = positive(next)?;
        let result = transaction.execute(
            "INSERT INTO sequencer_queue(pool_id, queue_sequence, order_id, sats_amount, request_commitment, status) VALUES(?1, ?2, ?3, ?4, ?5, 0)",
            params![intent.pool_id.as_slice(), to_i64(sequence)?, intent.order_id.as_slice(), to_i64(intent.sats_amount)?, commitment.as_slice()],
        );
        if let Err(rusqlite::Error::SqliteFailure(error, _)) = &result {
            if error.code == rusqlite::ErrorCode::ConstraintViolation {
                return Err(SequencerStoreError::DuplicateOrder);
            }
        }
        result?;
        transaction.execute(
            "INSERT INTO sequencer_intent_auth(pool_id, queue_sequence, wallet_key, wallet_nonce, received_at, issued_at, expires_at, signature) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                intent.pool_id.as_slice(),
                to_i64(sequence)?,
                signed_intent.wallet_key.as_slice(),
                intent.wallet_nonce.as_slice(),
                to_i64(received_at)?,
                to_i64(signed_intent.issued_at)?,
                to_i64(signed_intent.expires_at)?,
                signed_intent.signature.as_slice(),
            ],
        )?;
        // The full signed intent is kept only in the private relay so the
        // provider can build Terms for it. Public blocks carry the commitment.
        transaction.execute(
            "INSERT INTO sequencer_order_relay(pool_id, order_id, signed_intent) VALUES(?1, ?2, ?3)",
            params![
                intent.pool_id.as_slice(),
                intent.order_id.as_slice(),
                signed_intent.encode()?.as_slice()
            ],
        )?;
        transaction.execute(
            "UPDATE sequencer_pools SET next_queue_sequence = ?2 WHERE pool_id = ?1",
            params![
                intent.pool_id.as_slice(),
                to_i64(
                    sequence
                        .checked_add(1)
                        .ok_or(SequencerStoreError::IntegerRange)?
                )?
            ],
        )?;
        transaction.commit()?;
        Ok(QueueReceipt {
            pool_id: intent.pool_id,
            order_id: intent.order_id,
            queue_sequence: sequence,
        })
    }

    /// Commit the next nonempty batch for a pool. Queue rows, signed block,
    /// block head, and queue status change in a single durable transaction.
    pub fn commit_next_block(
        &self,
        pool_id: PoolId,
        window_start: u64,
        committed_at: u64,
        key: &SecretKey,
    ) -> Result<Option<SignedPoolBlockV1>, SequencerStoreError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(built) =
            self.build_block(&transaction, pool_id, window_start, committed_at, false)?
        else {
            transaction.commit()?;
            return Ok(None);
        };
        let signed = SignedPoolBlockV1::sign(built.block.clone(), key)?;
        apply_block(&transaction, &signed, &built)?;
        transaction.commit()?;
        Ok(Some(signed))
    }

    /// The next block for `pool_id` as this service would make it now, with
    /// no change to the store: the orders it answers and the notes it gives
    /// the accepted ones. `None` when no order waits.
    pub(super) fn build_block(
        &self,
        transaction: &Transaction<'_>,
        pool_id: PoolId,
        window_start: u64,
        committed_at: u64,
        allow_empty: bool,
    ) -> Result<Option<BuiltBlock>, SequencerStoreError> {
        // A frozen key accepts nothing new, and a pool that moved to another
        // key gets no more blocks here.
        if faults::frozen_key(transaction, &self.sequencer_key)?.is_some()
            || faults::refuse_if_handed_over(transaction, pool_id, &self.sequencer_key).is_err()
            || carry::adopted_here(transaction, pool_id)?
        {
            return Ok(None);
        }
        let (registration_bytes, block_seq, head_hash, halted): (Vec<u8>, i64, Vec<u8>, i64) = transaction.query_row(
            "SELECT registration, next_block_sequence, head_hash, halted FROM sequencer_pools WHERE pool_id = ?1",
            params![pool_id.as_slice()], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        ).optional()?.ok_or(SequencerStoreError::UnknownPool)?;
        if halted != 0 {
            return Err(SequencerStoreError::PoolHalted);
        }
        let registration = SignedPoolRegistrationV1::decode(&registration_bytes)?;
        if registration.record.sequencer_key != self.sequencer_key
            || registration.record.pool_id != pool_id
        {
            return Err(SequencerStoreError::WrongSequencer);
        }
        require_collateral_gate(transaction, &registration.record)?;
        let block_sequence = positive(block_seq)?;
        let previous_hash: [u8; 32] = head_hash
            .try_into()
            .map_err(|_| SequencerStoreError::Corrupt("bad head hash length"))?;

        let mut statement = transaction.prepare(
            "SELECT q.queue_sequence, q.order_id, q.sats_amount, q.request_commitment, a.expires_at, a.received_at FROM sequencer_queue q LEFT JOIN sequencer_intent_auth a USING(pool_id, queue_sequence) WHERE q.pool_id = ?1 AND q.status = 0 ORDER BY q.queue_sequence LIMIT 10000",
        )?;
        let queued = statement
            .query_map(params![pool_id.as_slice()], |row| {
                let seq: i64 = row.get(0)?;
                let order: Vec<u8> = row.get(1)?;
                let sats: i64 = row.get(2)?;
                let commitment: Vec<u8> = row.get(3)?;
                let expires_at: Option<i64> = row.get(4)?;
                let received_at: Option<i64> = row.get(5)?;
                Ok((seq, order, sats, commitment, expires_at, received_at))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(statement);
        if queued.is_empty() && !allow_empty {
            return Ok(None);
        }

        let mut requests = Vec::with_capacity(queued.len());
        let mut received = std::collections::HashMap::new();
        for (seq, order, sats, commitment, expires_at, received_at) in &queued {
            received.insert(positive(*seq)?, received_at.map_or(Ok(0), positive)?);
            let expires_at = expires_at.ok_or(SequencerStoreError::Corrupt(
                "pending order lacks authenticated intent metadata",
            ))?;
            requests.push(QueuedOrder {
                queue_sequence: positive(*seq)?,
                pool_id,
                order_id: fixed::<32>(order, "queued order id")?,
                sats: positive(*sats)?,
                request_commitment: fixed::<32>(commitment, "request commitment")?,
                expires_at: positive(expires_at)?,
            });
        }

        // A pool held as notes gives each order enough free notes for its
        // amount and its refund's fee. An order the free notes cannot cover
        // waits in the queue for notes to come free, until it expires.
        let block_time = committed_at.max(window_start);
        let mut tentative: std::collections::HashMap<u64, Vec<crate::note_refund::Note>> =
            std::collections::HashMap::new();
        let mut refused: Vec<QueuedOrder> = Vec::new();
        if let Some(pool) = notes::pool_notes(transaction, pool_id)? {
            let mut free = notes::free_notes(transaction, &pool, &self.sequencer_key)?;
            // A note about five months old backs no new order: its six-month
            // door must never open under an open order.
            renewal::keep_young_notes(transaction, &mut free)?;
            requests.retain(|request| {
                if request.expires_at < block_time {
                    return true;
                }
                match notes::pick_notes(&free, request.sats, &pool) {
                    Some(chosen) => {
                        free.retain(|note| !chosen.contains(note));
                        tentative.insert(request.queue_sequence, chosen);
                        true
                    }
                    None => {
                        // It waits for notes to come free, but not past the
                        // time a key holder allows: then it is refused in
                        // the open, so every order is answered by a block.
                        let since = received.get(&request.queue_sequence).copied().unwrap_or(0);
                        if since > 0 && block_time >= since + REFUSE_WAITING_AFTER_SECONDS {
                            refused.push(request.clone());
                        }
                        false
                    }
                }
            });
            if requests.is_empty() && refused.is_empty() && !allow_empty {
                return Ok(None);
            }
        }

        let (reservations, revision) = load_accepted_reservations(
            transaction,
            pool_id,
            &registration,
            &previous_hash,
            block_sequence,
        )?;
        let mut book = PoolReservationBook::from_snapshot(pool_id, revision, reservations)
            .map_err(|_| SequencerStoreError::Corrupt("accepted order history does not replay"))?;
        let conditions = CapacityConditions {
            collateral_sats: Some(registration.record.collateral_sats),
            fee_reserve_sats: Some(registration.record.fee_reserve_sats),
            provider_aggregate_cap_sats: Some(registration.record.aggregate_cap_sats),
            collateral_verified: true,
            ledger_verified: true,
            fork_resolved: true,
        };
        let outcome = process_pool_batch(&mut book, revision, conditions, block_time, &requests)
            .map_err(|_| SequencerStoreError::Corrupt("batch calculator rejected ledger state"))?;
        let mut entries = outcome.block_entries();
        entries.extend(refused.iter().map(|request| absl_protocol::pool_block::PoolBlockEntryV1 {
            queue_sequence: request.queue_sequence,
            order_id: request.order_id,
            sats_amount: request.sats,
            request_commitment: request.request_commitment,
            decision: absl_protocol::pool_block::PoolBlockDecision::RejectedCapacity,
        }));
        entries.sort_by_key(|entry| entry.queue_sequence);
        let active_after = outcome.active_exposure_after_sats;
        let net_base = registration.record.net_base_sats();
        let available_after = registration
            .record
            .aggregate_cap_sats
            .saturating_sub(active_after);
        let unencumbered_after = net_base.saturating_sub(active_after);
        let block = PoolBlockV1 {
            chain_genesis_hash: registration.record.chain_genesis_hash,
            pool_id,
            sequencer_key: self.sequencer_key,
            sequence: block_sequence,
            previous_block_hash: previous_hash,
            window_start,
            committed_at: block_time,
            net_base_sats: net_base,
            aggregate_cap_sats: registration.record.aggregate_cap_sats,
            active_exposure_before: outcome.active_exposure_before_sats,
            active_exposure_after: active_after,
            available_after_sats: available_after,
            unencumbered_after_sats: unencumbered_after,
            entries,
        };
        if let Some(previous) = load_block(transaction, pool_id, block_sequence - 1)? {
            block.verify_successor_of(&previous.block)?;
        } else if block_sequence != 1 {
            return Err(SequencerStoreError::Corrupt("missing preceding pool block"));
        }
        let mut answered: Vec<u64> = requests.iter().map(|request| request.queue_sequence).collect();
        answered.extend(refused.iter().map(|request| request.queue_sequence));
        let mut notes_for = Vec::new();
        for (request, decision) in &outcome.requests {
            if matches!(decision, absl_engine::batch::RequestOutcome::Accepted(_))
                && let Some(chosen) = tentative.get(&request.queue_sequence)
            {
                notes_for.push((request.order_id, chosen.clone()));
            }
        }
        Ok(Some(BuiltBlock {
            block,
            answered,
            notes: notes_for,
        }))
    }

    /// Append a provider FIAT_PAID report or payer-signed appeal to the durable
    /// pool event chain. The report is an assertion; this method does not prove
    /// fiat delivery or Lightning settlement.
    pub fn append_order_action(
        &self,
        action: &PoolOrderActionV1,
        appended_at: u64,
        key: &SecretKey,
    ) -> Result<SignedPoolLifecycleEventV1, SequencerStoreError> {
        if action.kind == PoolOrderActionKind::Release {
            return Err(SequencerStoreError::InvalidLifecycleAction);
        }
        action.validate_actor()?;
        self.append_lifecycle_event(action.clone(), appended_at, key)
    }

    /// Append a sequencer-authorized release for every accepted paid order
    /// whose 30-minute appeal window elapsed without an appeal.
    pub fn release_due_orders(
        &self,
        pool_id: PoolId,
        now: u64,
        key: &SecretKey,
    ) -> Result<Vec<SignedPoolLifecycleEventV1>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let mut statement = connection.prepare(
            "SELECT q.queue_sequence, q.order_id, q.sats_amount, q.request_commitment, q.block_sequence, b.encoded_block FROM sequencer_queue q JOIN sequencer_blocks b ON b.pool_id=q.pool_id AND b.sequence=q.block_sequence WHERE q.pool_id=?1 AND q.status=1 ORDER BY q.queue_sequence",
        )?;
        let rows = statement
            .query_map(params![pool_id.as_slice()], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(statement);
        drop(connection);
        let mut due = Vec::new();
        for (queue_seq, order, sats, commitment, block_seq, block_bytes) in rows {
            let order = fixed::<32>(&order, "order id")?;
            let signed_block = SignedPoolBlockV1::decode(&block_bytes)?;
            if !signed_block.block.entries.iter().any(|entry| {
                entry.order_id == order
                    && entry.decision == absl_protocol::pool_block::PoolBlockDecision::Accepted
            }) {
                // Committed rejection rows have no insured exposure to release.
                continue;
            }
            let action = PoolOrderActionV1::release_for(
                signed_block.block.chain_genesis_hash,
                pool_id,
                positive(block_seq)?,
                positive(queue_seq)?,
                order,
                positive(sats)?,
                fixed::<32>(&commitment, "request commitment")?,
            );
            if self
                .lifecycle_state(pool_id, order)?
                .is_some_and(|(paid_at, appealed, released)| {
                    !appealed
                        && !released
                        && now >= paid_at.saturating_add(PAID_APPEAL_WINDOW_SECONDS)
                })
            {
                due.push(action);
            }
        }
        due.into_iter()
            .map(|action| self.append_lifecycle_event(action, now, key))
            .collect()
    }

    pub fn order_events(
        &self,
        pool_id: PoolId,
        after_sequence: u64,
    ) -> Result<Vec<SignedPoolLifecycleEventV1>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let adopted = carry::adoption(&connection, pool_id)?;
        let mut statement = connection.prepare("SELECT event_sequence, encoded_event FROM sequencer_order_events WHERE pool_id=?1 AND event_sequence>?2 ORDER BY event_sequence")?;
        let rows = statement.query_map(
            params![pool_id.as_slice(), to_i64(after_sequence)?],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )?;
        let events = rows
            .map(|row| {
                let (sequence, bytes) = row?;
                SignedPoolLifecycleEventV1::decode(
                    &bytes,
                    &carry::event_signer(adopted, positive(sequence)?, &self.sequencer_key),
                )
                .map_err(SequencerStoreError::from)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut expected_sequence = after_sequence.saturating_add(1);
        let mut previous_hash = if after_sequence == 0 {
            [0; 32]
        } else {
            let prior: Option<Vec<u8>> = connection.query_row("SELECT event_hash FROM sequencer_order_events WHERE pool_id=?1 AND event_sequence=?2", params![pool_id.as_slice(),to_i64(after_sequence)?], |row| row.get(0)).optional()?;
            fixed::<32>(
                &prior.ok_or(SequencerStoreError::Corrupt("event cursor is not present"))?,
                "event hash",
            )?
        };
        for event in &events {
            if event.record.event_sequence != expected_sequence
                || event.record.previous_event_hash != previous_hash
                || event.record.action.pool_id != pool_id
            {
                return Err(SequencerStoreError::Corrupt(
                    "lifecycle event chain is inconsistent",
                ));
            }
            expected_sequence = expected_sequence
                .checked_add(1)
                .ok_or(SequencerStoreError::IntegerRange)?;
            previous_hash = event.event_hash()?;
        }
        Ok(events)
    }

    fn lifecycle_state(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
    ) -> Result<Option<(u64, bool, bool)>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        lifecycle_state_conn(&connection, pool_id, order_id, &self.sequencer_key)
    }

    fn append_lifecycle_event(
        &self,
        action: PoolOrderActionV1,
        appended_at: u64,
        key: &SecretKey,
    ) -> Result<SignedPoolLifecycleEventV1, SequencerStoreError> {
        if XOnlyPublicKey::from_keypair(&secp256k1::Keypair::from_secret_key(
            &secp256k1::Secp256k1::new(),
            key,
        ))
        .0
        .serialize()
            != self.sequencer_key
        {
            return Err(SequencerStoreError::WrongSequencer);
        }
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let context: Option<(Vec<u8>, i64, i64, Vec<u8>, i64, Vec<u8>)> = transaction.query_row(
            "SELECT p.registration, q.queue_sequence, q.sats_amount, q.request_commitment, q.block_sequence, b.encoded_block FROM sequencer_pools p JOIN sequencer_queue q ON q.pool_id=p.pool_id JOIN sequencer_blocks b ON b.pool_id=q.pool_id AND b.sequence=q.block_sequence WHERE p.pool_id=?1 AND q.order_id=?2 AND q.status=1",
            params![action.pool_id.as_slice(), action.order_id.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?)),
        ).optional()?;
        let (registration, queue_seq, sats, commitment, block_seq, block_bytes) =
            context.ok_or(SequencerStoreError::InvalidLifecycleAction)?;
        let registration = SignedPoolRegistrationV1::decode(&registration)?;
        let block = SignedPoolBlockV1::decode(&block_bytes)?;
        if action.chain_genesis_hash != registration.record.chain_genesis_hash
            || action.accepted_block_sequence != positive(block_seq)?
            || action.queue_sequence != positive(queue_seq)?
            || action.sats_amount != positive(sats)?
            || action.request_commitment != fixed::<32>(&commitment, "request commitment")?
            || !block.block.entries.iter().any(|entry| {
                entry.order_id == action.order_id
                    && entry.decision == absl_protocol::pool_block::PoolBlockDecision::Accepted
            })
        {
            return Err(SequencerStoreError::InvalidLifecycleAction);
        }
        let expected_actor = match action.kind {
            PoolOrderActionKind::FiatPaid => registration.record.provider_key,
            PoolOrderActionKind::Appeal => transaction.query_row("SELECT wallet_key FROM sequencer_intent_auth WHERE pool_id=?1 AND queue_sequence=?2", params![action.pool_id.as_slice(), to_i64(action.queue_sequence)?], |row| row.get::<_, Vec<u8>>(0)).optional()?.map(|key| fixed::<32>(&key, "wallet key")).transpose()?.ok_or(SequencerStoreError::InvalidLifecycleAction)?,
            PoolOrderActionKind::Release => [0; 32],
        };
        if action.actor_key != expected_actor {
            return Err(SequencerStoreError::InvalidLifecycleAction);
        }
        let state = lifecycle_state_tx(
            &transaction,
            action.pool_id,
            action.order_id,
            &self.sequencer_key,
        )?;
        let dismissed = appeal_may_close(&transaction, action.pool_id, action.order_id)?;
        match action.kind {
            // The judges ruled no refund on an appealed order, or its refund
            // confirmed: it closes.
            PoolOrderActionKind::Release
                if dismissed
                    && state.is_some_and(|(_, appealed, released)| appealed && !released) => {}
            PoolOrderActionKind::FiatPaid if state.is_none() => {}
            // The provider reported nothing. The payer may appeal once the
            // public silent-provider delay has passed since the accepting
            // block; a later FIAT_PAID for this order is then refused.
            PoolOrderActionKind::Appeal
                if state.is_none()
                    && appended_at >= silent_provider_appeal_opens_at(block.block.committed_at) => {
            }
            PoolOrderActionKind::Appeal
                if state.is_some_and(|(paid_at, appealed, released)| {
                    !appealed
                        && !released
                        && appended_at >= paid_at
                        && appended_at <= paid_at.saturating_add(PAID_APPEAL_WINDOW_SECONDS)
                }) => {}
            PoolOrderActionKind::Release
                if state.is_some_and(|(paid_at, appealed, released)| {
                    !appealed
                        && !released
                        && appended_at >= paid_at.saturating_add(PAID_APPEAL_WINDOW_SECONDS)
                }) => {}
            _ => return Err(SequencerStoreError::InvalidLifecycleAction),
        }
        // A provider cannot report delivery against nothing: the relay must
        // already hold the fiat offer this payer countersigned for this order.
        if action.kind == PoolOrderActionKind::FiatPaid {
            // A standby finishing a silent service's order holds only the
            // fact that the payer accepted, not the offer itself.
            let accepted: bool = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM sequencer_order_relay WHERE pool_id=?1 AND order_id=?2 AND accepted_offer IS NOT NULL) OR EXISTS(SELECT 1 FROM sequencer_carried_acceptances WHERE pool_id=?1 AND order_id=?2)",
                params![action.pool_id.as_slice(), action.order_id.as_slice()],
                |row| row.get(0),
            )?;
            if !accepted {
                return Err(SequencerStoreError::FiatOfferNotAccepted);
            }
        }
        let prior: Option<(i64, Vec<u8>)> = transaction.query_row("SELECT event_sequence,event_hash FROM sequencer_order_events WHERE pool_id=?1 ORDER BY event_sequence DESC LIMIT 1", params![action.pool_id.as_slice()], |row| Ok((row.get(0)?,row.get(1)?))).optional()?;
        let (sequence, previous_hash) = match prior {
            Some((seq, hash)) => (
                positive(seq)?
                    .checked_add(1)
                    .ok_or(SequencerStoreError::IntegerRange)?,
                fixed::<32>(&hash, "event hash")?,
            ),
            None => (1, [0; 32]),
        };
        let signed =
            SignedPoolLifecycleEventV1::sign(action, sequence, previous_hash, appended_at, key)?;
        signed.verify(&self.sequencer_key)?;
        let encoded = signed.encode()?;
        let hash = signed.event_hash()?;
        transaction.execute("INSERT INTO sequencer_order_events(pool_id,event_sequence,event_hash,encoded_event) VALUES(?1,?2,?3,?4)", params![signed.record.action.pool_id.as_slice(),to_i64(sequence)?,hash.as_slice(),encoded.as_slice()])?;
        transaction.commit()?;
        Ok(signed)
    }

    /// Load the relay's view of an order that a committed block accepted.
    fn relayed_order_conn(
        connection: &Connection,
        pool_id: PoolId,
        order_id: [u8; 32],
    ) -> Result<RelayedOrder, SequencerStoreError> {
        type Row = (
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Option<String>,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            Option<i64>,
        );
        let row: Option<Row> = connection
            .query_row(
                "SELECT p.registration, b.encoded_block, r.signed_intent, r.bolt11, r.terms, r.signed_binding, r.signed_offer, r.accepted_offer, r.accepted_at FROM sequencer_queue q JOIN sequencer_pools p ON p.pool_id=q.pool_id JOIN sequencer_blocks b ON b.pool_id=q.pool_id AND b.sequence=q.block_sequence JOIN sequencer_order_relay r ON r.pool_id=q.pool_id AND r.order_id=q.order_id WHERE q.pool_id=?1 AND q.order_id=?2 AND q.status=1",
                params![pool_id.as_slice(), order_id.as_slice()],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                        row.get(8)?,
                    ))
                },
            )
            .optional()?;
        let (registration, block, intent, bolt11, terms, binding, offer, accepted, accepted_at) =
            row.ok_or(SequencerStoreError::OrderNotAccepted)?;
        let registration = SignedPoolRegistrationV1::decode(&registration)?;
        let block = SignedPoolBlockV1::decode(&block)?;
        if !block.block.entries.iter().any(|entry| {
            entry.order_id == order_id
                && entry.decision == absl_protocol::pool_block::PoolBlockDecision::Accepted
        }) {
            return Err(SequencerStoreError::OrderNotAccepted);
        }
        let package = match (bolt11, terms, binding, offer) {
            (Some(bolt11), Some(terms), Some(binding), Some(offer)) => Some(ProviderOrderPackage {
                bolt11,
                terms: TermsV2::decode(&terms)?,
                binding: SignedInvoiceBindingV1::decode(&binding)?,
                offer: SignedFiatOfferV1::decode(&offer)?,
            }),
            (None, None, None, None) => None,
            _ => return Err(SequencerStoreError::Corrupt("partial order package")),
        };
        Ok(RelayedOrder {
            registration,
            block,
            intent: SignedOrderIntentV1::decode(&intent)?,
            package,
            accepted_offer: accepted
                .map(|bytes| AcceptedFiatOfferV1::decode(&bytes))
                .transpose()?,
            accepted_at: accepted_at.map(positive).transpose()?,
        })
    }

    /// Private read of an accepted order's relay record. The request must be
    /// freshly signed by the order's payer key or the pool's provider key.
    /// Anyone else, including a registered payer of another order, is refused.
    pub fn relayed_order(
        &self,
        access: &SignedRelayAccessV1,
        now: u64,
    ) -> Result<(RelayParty, RelayedOrder), SequencerStoreError> {
        let pool_id = access.access.pool_id;
        let order_id = access.access.order_id;
        access
            .verify_for(&pool_id, &order_id, now)
            .map_err(|_| SequencerStoreError::RelayAccessDenied)?;
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let order = Self::relayed_order_conn(&connection, pool_id, order_id)?;
        let party = if access.access.party_key == order.intent.wallet_key {
            RelayParty::Payer
        } else if access.access.party_key == order.registration.record.provider_key {
            RelayParty::Provider
        } else {
            return Err(SequencerStoreError::RelayAccessDenied);
        };
        Ok((party, order))
    }

    /// Provider delivers the private package for an accepted order: the
    /// invoice, its Terms, the signed invoice binding, and the signed fiat
    /// offer. The provider's two signatures authenticate the delivery. The
    /// relay checks every record against the accepted intent and block, and
    /// it decodes the invoice itself: the invoice must be a correctly signed
    /// Signet invoice whose payment hash, amount, times and node are the
    /// ones in the Terms. A payer should still decode it before paying.
    pub fn deliver_order_package(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
        package: &ProviderOrderPackage,
        now: u64,
    ) -> Result<(), SequencerStoreError> {
        if package.bolt11.is_empty()
            || package.bolt11.len() > MAX_RELAYED_BOLT11_LEN
            || !package.bolt11.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(SequencerStoreError::InvalidOrderPackage);
        }
        let invoice = crate::bolt11::decode_bolt11(&package.bolt11)
            .map_err(|_| SequencerStoreError::InvalidOrderPackage)?;
        if invoice.network != crate::bolt11::InvoiceNetwork::Signet
            || crate::lightning::validate_invoice_terms(&invoice.invoice, &package.terms).is_err()
        {
            return Err(SequencerStoreError::InvalidOrderPackage);
        }
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let order = Self::relayed_order_conn(&transaction, pool_id, order_id)?;
        let provider_key = order.registration.record.provider_key;
        let checks = || -> Result<(), ProtocolError> {
            package.binding.verify()?;
            package.offer.verify()?;
            package.terms.validate()?;
            package.binding.record.verify_accepted_intent(
                &order.block.block,
                &order.intent,
                &package.terms,
            )?;
            package.offer.offer.verify_for_order(
                &order.intent,
                &package.terms,
                &package.binding.record,
            )
        };
        if checks().is_err()
            || package.binding.record.provider_key != provider_key
            || package.offer.offer.provider_key != provider_key
            || package.terms.collateral_policy_hash
                != order.registration.record.collateral_policy_hash
        {
            return Err(SequencerStoreError::InvalidOrderPackage);
        }
        let terms = package.terms.encode()?;
        let binding = package.binding.encode()?;
        let offer = package.offer.encode()?;
        if let Some(existing) = &order.package {
            // An exact retry is harmless. A second, different package is not:
            // the payer may already be looking at the first one.
            if existing.bolt11 == package.bolt11
                && existing.terms.encode()? == terms
                && existing.binding.encode()? == binding
                && existing.offer.encode()? == offer
            {
                return Ok(());
            }
            return Err(SequencerStoreError::OrderPackageAlreadyDelivered);
        }
        if now < package.offer.offer.issued_at
            || now > package.offer.offer.expires_at
            || now >= package.terms.invoice_expiry
        {
            return Err(SequencerStoreError::FiatOfferExpired);
        }
        // In a pool held as notes the provider must have signed the order's
        // refund in advance before the payer is shown an invoice to pay.
        if notes::pool_notes(&transaction, pool_id)?.is_some()
            && notes::presigned_refunds(&transaction, pool_id, order_id)?.len()
                != absl_engine::committee::REFUND_FEE_LEVELS_SAT_PER_VB.len()
        {
            return Err(SequencerStoreError::RefundNotPresigned);
        }
        rails::bind_order_rail(
            &transaction,
            pool_id,
            order_id,
            provider_key,
            package.offer.offer.rail_id,
            package.offer.offer.currency,
        )?;
        transaction.execute(
            "UPDATE sequencer_order_relay SET bolt11=?3, terms=?4, signed_binding=?5, signed_offer=?6, delivered_at=?7 WHERE pool_id=?1 AND order_id=?2",
            params![
                pool_id.as_slice(),
                order_id.as_slice(),
                package.bolt11,
                terms.as_slice(),
                binding.as_slice(),
                offer.as_slice(),
                to_i64(now)?
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Payer returns its countersignature on the relayed fiat offer. The
    /// payer's signature authenticates the call. Only the exact offer the
    /// provider delivered can be accepted, and only inside its validity window
    /// by the relay's clock. Until this is recorded, FIAT_PAID is refused.
    pub fn accept_order_offer(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
        accepted: &AcceptedFiatOfferV1,
        now: u64,
    ) -> Result<(), SequencerStoreError> {
        accepted
            .verify()
            .map_err(|_| SequencerStoreError::InvalidOrderPackage)?;
        let encoded = accepted.encode()?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let order = Self::relayed_order_conn(&transaction, pool_id, order_id)?;
        let package = order
            .package
            .as_ref()
            .ok_or(SequencerStoreError::OrderPackageNotDelivered)?;
        if accepted.signed.encode()? != package.offer.encode()?
            || accepted.offer().payer_key != order.intent.wallet_key
        {
            return Err(SequencerStoreError::InvalidOrderPackage);
        }
        if let Some(existing) = &order.accepted_offer {
            if existing.encode()? == encoded {
                return Ok(());
            }
            return Err(SequencerStoreError::FiatOfferAlreadyAccepted);
        }
        if now < accepted.offer().issued_at || now > accepted.offer().expires_at {
            return Err(SequencerStoreError::FiatOfferExpired);
        }
        transaction.execute(
            "UPDATE sequencer_order_relay SET accepted_offer=?3, accepted_at=?4 WHERE pool_id=?1 AND order_id=?2",
            params![
                pool_id.as_slice(),
                order_id.as_slice(),
                encoded.as_slice(),
                to_i64(now)?
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Record a provider's instruction to refuse, or accept again, new orders
    /// from one payer in its own pool. The provider's signature authenticates
    /// the call. Only an instruction newer than the stored one is applied.
    /// Orders already queued or open are not affected.
    pub fn set_payer_block(
        &self,
        signed: &SignedPayerBlockV1,
        now: u64,
    ) -> Result<(), SequencerStoreError> {
        signed
            .verify()
            .map_err(|_| SequencerStoreError::InvalidPayerBlock)?;
        let record = &signed.record;
        if record.issued_at > now.saturating_add(60) {
            return Err(SequencerStoreError::InvalidPayerBlock);
        }
        let encoded = signed.encode()?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let registration: Vec<u8> = transaction
            .query_row(
                "SELECT registration FROM sequencer_pools WHERE pool_id = ?1",
                params![record.pool_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(SequencerStoreError::UnknownPool)?;
        let registration = SignedPoolRegistrationV1::decode(&registration)?;
        if registration.record.provider_key != record.provider_key
            || registration.record.chain_genesis_hash != record.chain_genesis_hash
        {
            return Err(SequencerStoreError::InvalidPayerBlock);
        }
        let existing: Option<(i64, Vec<u8>)> = transaction
            .query_row(
                "SELECT issued_at, record FROM sequencer_payer_blocks WHERE pool_id=?1 AND payer_key=?2",
                params![record.pool_id.as_slice(), record.payer_key.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((issued_at, stored)) = existing {
            if stored.as_slice() == encoded {
                return Ok(());
            }
            if record.issued_at <= positive(issued_at)? {
                return Err(SequencerStoreError::StalePayerBlock);
            }
        }
        transaction.execute(
            "INSERT INTO sequencer_payer_blocks(pool_id, payer_key, blocked, issued_at, record) VALUES(?1, ?2, ?3, ?4, ?5) ON CONFLICT(pool_id, payer_key) DO UPDATE SET blocked=excluded.blocked, issued_at=excluded.issued_at, record=excluded.record",
            params![
                record.pool_id.as_slice(),
                record.payer_key.as_slice(),
                i64::from(record.blocked),
                to_i64(record.issued_at)?,
                encoded.as_slice()
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// The provider's current instruction for a payer in this pool, if any.
    pub fn payer_block(
        &self,
        pool_id: PoolId,
        payer_key: [u8; 32],
    ) -> Result<Option<SignedPayerBlockV1>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let stored: Option<Vec<u8>> = connection
            .query_row(
                "SELECT record FROM sequencer_payer_blocks WHERE pool_id=?1 AND payer_key=?2",
                params![pool_id.as_slice(), payer_key.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(stored
            .map(|bytes| SignedPayerBlockV1::decode(&bytes))
            .transpose()?)
    }

    /// Record a Bitcoin fee reading for a chain. The collateral monitor calls
    /// this after both of its nodes answered. From the first reading on, new
    /// orders are checked against it and refused once it is more than
    /// [`FEE_OBSERVATION_MAX_AGE_SECONDS`] old.
    pub fn record_feerate(
        &self,
        genesis_hash: [u8; 32],
        feerate_sat_per_vb: u64,
        tip_height: u32,
        observed_at: u64,
    ) -> Result<(), SequencerStoreError> {
        if genesis_hash == [0; 32] || feerate_sat_per_vb == 0 || observed_at == 0 {
            return Err(SequencerStoreError::InvalidFeeObservation);
        }
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        // An older reading never replaces a newer one.
        connection.execute(
            "INSERT INTO chain_fee_observations(genesis_hash, feerate_sat_per_vb, tip_height, observed_at) VALUES(?1, ?2, ?3, ?4) ON CONFLICT(genesis_hash) DO UPDATE SET feerate_sat_per_vb=excluded.feerate_sat_per_vb, tip_height=excluded.tip_height, observed_at=excluded.observed_at WHERE excluded.observed_at >= chain_fee_observations.observed_at",
            params![
                genesis_hash.as_slice(),
                to_i64(feerate_sat_per_vb)?,
                i64::from(tip_height),
                to_i64(observed_at)?
            ],
        )?;
        Ok(())
    }

    /// Public solvency and track-record view of one pool at time `now`.
    pub fn pool_status(
        &self,
        pool_id: PoolId,
        now: u64,
    ) -> Result<Option<PoolStatus>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let row: Option<(Vec<u8>, i64)> = connection
            .query_row(
                "SELECT registration, halted FROM sequencer_pools WHERE pool_id = ?1",
                params![pool_id.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((registration, halted_flag)) = row else {
            return Ok(None);
        };
        let registration = SignedPoolRegistrationV1::decode(&registration)?;
        let record = &registration.record;
        let (collateral_verified, gate_halted, paused) =
            match require_collateral_gate(&connection, record) {
                Ok(()) => (true, false, false),
                Err(SequencerStoreError::PoolPaused) => (true, false, true),
                Err(SequencerStoreError::PoolHalted) => (false, true, false),
                Err(SequencerStoreError::CollateralNotVerified) => (false, false, false),
                Err(error) => return Err(error),
            };
        let halted = halted_flag != 0 || gate_halted;
        let mut status = PoolStatus {
            collateral_sats: record.collateral_sats,
            fee_reserve_sats: record.fee_reserve_sats,
            net_base_sats: record.net_base_sats(),
            aggregate_cap_sats: record.aggregate_cap_sats,
            payer_cap_sats: payer_exposure_cap_sats(record.net_base_sats()),
            queued_sats: 0,
            open_exposure_sats: 0,
            collateral_verified,
            halted,
            paused,
            covered: false,
            committee_stage: connection
                .query_row(
                    "SELECT key_holders FROM collateral_pool_committees WHERE genesis_hash=?1 AND pool_id=?2",
                    params![record.chain_genesis_hash.as_slice(), pool_id.as_slice()],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?
                .and_then(|key_holders| usize::try_from(key_holders).ok())
                .and_then(CommitteeStage::for_key_holders),
            held_for_judging: operator_has_judging_hold(&connection, &record.provider_key)?,
            below_stage_size: pool_below_stage_size(&connection, record)?,
            below_floor: pool_below_floor(&connection, record)?,
            successor_pool_id: pool_succession(&connection, pool_id)?
                .map(|succession| succession.successor_pool_id),
            fee_gauge: FeeGauge {
                state: FeeGaugeState::NotObserved,
                feerate_sat_per_vb: None,
                observed_at: None,
                required_reserve_sats: None,
            },
            orders_accepted: 0,
            orders_open: 0,
            orders_closed_without_appeal: 0,
            orders_appealed: 0,
            orders_refunded: 0,
            no_appeal_rate_bps: None,
        };
        let add = |total: u64, sats: u64| {
            total
                .checked_add(sats)
                .ok_or(SequencerStoreError::IntegerRange)
        };
        let mut live_orders = 0_u64;
        for order in pool_order_summaries(&connection, pool_id, &record.sequencer_key)? {
            if order.phase.holds_exposure() {
                live_orders += 1;
            }
            match order.phase {
                OrderPhase::Queued => status.queued_sats = add(status.queued_sats, order.sats)?,
                OrderPhase::Rejected => {}
                OrderPhase::Open | OrderPhase::Paid => {
                    status.orders_accepted += 1;
                    status.orders_open += 1;
                    status.open_exposure_sats = add(status.open_exposure_sats, order.sats)?;
                }
                OrderPhase::Appealed => {
                    status.orders_accepted += 1;
                    status.orders_appealed += 1;
                    status.open_exposure_sats = add(status.open_exposure_sats, order.sats)?;
                }
                OrderPhase::Released => {
                    status.orders_accepted += 1;
                    status.orders_closed_without_appeal += 1;
                }
                // An appeal the judges dismissed still counts as an appeal in
                // the track record, but no longer as exposure.
                OrderPhase::Dismissed => {
                    status.orders_accepted += 1;
                    status.orders_appealed += 1;
                }
                OrderPhase::Refunded => {
                    status.orders_accepted += 1;
                    status.orders_appealed += 1;
                    status.orders_refunded += 1;
                }
            }
        }
        status.fee_gauge = fee_gauge(&connection, record, live_orders, now)?;
        status.covered = collateral_verified
            && !halted
            && !paused
            && add(status.open_exposure_sats, status.queued_sats)? <= status.net_base_sats
            && matches!(
                status.fee_gauge.state,
                FeeGaugeState::NotObserved | FeeGaugeState::Sufficient
            );
        let finished = status.orders_closed_without_appeal + status.orders_appealed;
        if finished > 0 {
            status.no_appeal_rate_bps = Some(
                u32::try_from(status.orders_closed_without_appeal * 10_000 / finished)
                    .map_err(|_| SequencerStoreError::IntegerRange)?,
            );
        }
        Ok(Some(status))
    }

    /// A pool's signed registration, as the sequencer stored it.
    pub fn pool_registration(
        &self,
        pool_id: PoolId,
    ) -> Result<Option<SignedPoolRegistrationV1>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let encoded: Option<Vec<u8>> = connection
            .query_row(
                "SELECT registration FROM sequencer_pools WHERE pool_id=?1",
                params![pool_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        encoded
            .map(|bytes| SignedPoolRegistrationV1::decode(&bytes).map_err(Into::into))
            .transpose()
    }

    /// The value the latest judging draw for an order was made from: the
    /// hash of the Bitcoin block the sequencer took as the draw block.
    pub fn judging_draw_entropy(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
    ) -> Result<Option<[u8; 32]>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let entropy: Option<Vec<u8>> = connection
            .query_row(
                "SELECT entropy FROM sequencer_judge_draws WHERE pool_id=?1 AND order_id=?2 ORDER BY round DESC LIMIT 1",
                params![pool_id.as_slice(), order_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        entropy
            .map(|bytes| fixed::<32>(&bytes, "draw entropy"))
            .transpose()
    }

    pub fn pool_ids(&self) -> Result<Vec<PoolId>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let mut statement = connection.prepare(
            "SELECT pool_id, registration FROM sequencer_pools WHERE halted = 0 ORDER BY pool_id",
        )?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(statement);
        let mut pools = Vec::new();
        for (pool_bytes, registration_bytes) in rows {
            let pool_id = fixed::<32>(&pool_bytes, "pool id")?;
            let registration = SignedPoolRegistrationV1::decode(&registration_bytes)?;
            match require_collateral_gate(&connection, &registration.record) {
                Ok(()) => pools.push(pool_id),
                Err(SequencerStoreError::PoolHalted)
                | Err(SequencerStoreError::PoolPaused)
                | Err(SequencerStoreError::CollateralNotVerified) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(pools)
    }

    pub fn head(&self, pool_id: PoolId) -> Result<Option<PoolHead>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let found: Option<(i64, Vec<u8>)> = connection
            .query_row(
                "SELECT next_block_sequence, head_hash FROM sequencer_pools WHERE pool_id = ?1",
                params![pool_id.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        found
            .map(|(next, hash)| {
                Ok(PoolHead {
                    sequence: positive(next)?.saturating_sub(1),
                    block_hash: fixed::<32>(&hash, "head hash")?,
                })
            })
            .transpose()
    }

    pub fn block(
        &self,
        pool_id: PoolId,
        sequence: u64,
    ) -> Result<Option<SignedPoolBlockV1>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let bytes: Option<Vec<u8>> = connection
            .query_row(
                "SELECT encoded_block FROM sequencer_blocks WHERE pool_id = ?1 AND sequence = ?2",
                params![pool_id.as_slice(), to_i64(sequence)?],
                |row| row.get(0),
            )
            .optional()?;
        bytes
            .map(|bytes| SignedPoolBlockV1::decode(&bytes).map_err(Into::into))
            .transpose()
    }

    pub fn order_block(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
    ) -> Result<Option<SignedPoolBlockV1>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let sequence: Option<i64> = connection.query_row(
            "SELECT block_sequence FROM sequencer_queue WHERE pool_id = ?1 AND order_id = ?2 AND status = 1",
            params![pool_id.as_slice(), order_id.as_slice()], |row| row.get(0),
        ).optional()?.flatten();
        drop(connection);
        match sequence {
            Some(seq) => self.block(pool_id, positive(seq)?),
            None => Ok(None),
        }
    }

    pub fn pending_order_sequence(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
    ) -> Result<Option<u64>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let sequence: Option<i64> = connection
            .query_row(
                "SELECT queue_sequence FROM sequencer_queue WHERE pool_id = ?1 AND order_id = ?2 AND status = 0",
                params![pool_id.as_slice(), order_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        sequence.map(positive).transpose()
    }
}

/// Fold a pool's queue, signed blocks and signed lifecycle events into one
/// phase per order. Event signatures are checked while decoding; transition
/// legality is enforced where events are appended.
fn pool_order_summaries(
    connection: &Connection,
    pool_id: PoolId,
    sequencer_key: &[u8; 32],
) -> Result<Vec<OrderSummary>, SequencerStoreError> {
    let mut accepted = std::collections::HashSet::<[u8; 32]>::new();
    {
        let mut blocks =
            connection.prepare("SELECT encoded_block FROM sequencer_blocks WHERE pool_id = ?1")?;
        let rows = blocks.query_map(params![pool_id.as_slice()], |row| row.get::<_, Vec<u8>>(0))?;
        for row in rows {
            for entry in SignedPoolBlockV1::decode(&row?)?.block.entries {
                if entry.decision == absl_protocol::pool_block::PoolBlockDecision::Accepted {
                    accepted.insert(entry.order_id);
                }
            }
        }
    }
    // (reported paid, appealed, released)
    let mut events = HashMap::<[u8; 32], (bool, bool, bool)>::new();
    {
        let adopted = carry::adoption(connection, pool_id)?;
        let mut statement = connection.prepare(
            "SELECT event_sequence, encoded_event FROM sequencer_order_events WHERE pool_id=?1 ORDER BY event_sequence",
        )?;
        let rows = statement.query_map(params![pool_id.as_slice()], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        for row in rows {
            let (sequence, bytes) = row?;
            let event = SignedPoolLifecycleEventV1::decode(
                &bytes,
                &carry::event_signer(adopted, positive(sequence)?, sequencer_key),
            )?;
            let state = events.entry(event.record.action.order_id).or_default();
            match event.record.action.kind {
                PoolOrderActionKind::FiatPaid => state.0 = true,
                PoolOrderActionKind::Appeal => state.1 = true,
                PoolOrderActionKind::Release => state.2 = true,
            }
        }
    }
    let refunded: std::collections::HashSet<[u8; 32]> = {
        let mut paid = connection.prepare(
            "SELECT order_id FROM sequencer_refund_signing WHERE pool_id=?1 AND paid_at IS NOT NULL",
        )?;
        paid.query_map(params![pool_id.as_slice()], |row| row.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?
            .iter()
            .map(|order| fixed::<32>(order, "order id"))
            .collect::<Result<_, _>>()?
    };
    let mut statement = connection.prepare(
        "SELECT q.order_id, q.sats_amount, q.status, a.wallet_key FROM sequencer_queue q JOIN sequencer_intent_auth a USING(pool_id, queue_sequence) WHERE q.pool_id = ?1 ORDER BY q.queue_sequence",
    )?;
    let rows = statement
        .query_map(params![pool_id.as_slice()], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Vec<u8>>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(order_id, sats, status, payer_key)| {
            let order_id = fixed::<32>(&order_id, "order id")?;
            let phase = if status == 0 {
                OrderPhase::Queued
            } else if !accepted.contains(&order_id) {
                OrderPhase::Rejected
            } else {
                match events.get(&order_id).copied().unwrap_or_default() {
                    (_, true, true) if refunded.contains(&order_id) => OrderPhase::Refunded,
                    (_, true, true) => OrderPhase::Dismissed,
                    (_, false, true) => OrderPhase::Released,
                    (_, true, false) => OrderPhase::Appealed,
                    (true, false, false) => OrderPhase::Paid,
                    (false, false, false) => OrderPhase::Open,
                }
            };
            Ok(OrderSummary {
                order_id,
                payer_key: fixed::<32>(&payer_key, "payer key")?,
                sats: positive(sats)?,
                phase,
            })
        })
        .collect()
}

/// An appealed order may be closed once the judges ruled no refund, or once
/// the refund they ruled has confirmed on Bitcoin.
fn appeal_may_close(
    connection: &Connection,
    pool_id: PoolId,
    order_id: [u8; 32],
) -> Result<bool, SequencerStoreError> {
    let Some(decision) = judge_decision(connection, pool_id, order_id)? else {
        return Ok(false);
    };
    if decision.record.outcome == JudgeOutcome::NoRefund {
        return Ok(true);
    }
    Ok(connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sequencer_refund_signing WHERE pool_id=?1 AND order_id=?2 AND paid_at IS NOT NULL)",
        params![pool_id.as_slice(), order_id.as_slice()],
        |row| row.get(0),
    )?)
}

fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    (0..hex.len() / 2)
        .map(|index| u8::from_str_radix(hex.get(index * 2..index * 2 + 2)?, 16).ok())
        .collect()
}

fn refund_signing(
    connection: &Connection,
    pool_id: PoolId,
    order_id: [u8; 32],
) -> Result<Option<RefundSigning>, SequencerStoreError> {
    #[allow(clippy::type_complexity)]
    let row: Option<(
        Vec<u8>,
        Vec<u8>,
        i64,
        i64,
        i64,
        i64,
        i64,
        i64,
        String,
        String,
        Vec<u8>,
        Option<i64>,
        Option<i64>,
    )> = connection
        .query_row(
            "SELECT raw_transaction, sighash, refund_sats, miner_fee_sats, signatures_needed, opened_at, deadline, complete, leaf_script_hex, control_block_hex, txid, broadcast_at, paid_at FROM sequencer_refund_signing WHERE pool_id=?1 AND order_id=?2",
            params![pool_id.as_slice(), order_id.as_slice()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                    row.get(8)?,
                    row.get(9)?,
                    row.get(10)?,
                    row.get(11)?,
                    row.get(12)?,
                ))
            },
        )
        .optional()?;
    let Some((
        raw_transaction,
        sighash,
        refund,
        fee,
        needed,
        opened_at,
        deadline,
        complete,
        leaf_script_hex,
        control_block_hex,
        txid,
        broadcast_at,
        paid_at,
    )) = row
    else {
        return Ok(None);
    };
    let mut members = connection.prepare(
        "SELECT pool_id, order_id FROM sequencer_refund_signing WHERE txid=?1 ORDER BY order_id, pool_id",
    )?;
    let batch_orders = members
        .query_map(params![txid.as_slice()], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?
        .iter()
        .map(|(pool, order)| {
            Ok((
                fixed::<32>(pool, "pool id")?,
                fixed::<32>(order, "order id")?,
            ))
        })
        .collect::<Result<Vec<_>, SequencerStoreError>>()?;
    drop(members);
    let mut statement = connection.prepare(
        "SELECT committee_key, signature FROM sequencer_refund_tx_signatures WHERE txid=?1 ORDER BY committee_key",
    )?;
    let input_signatures = statement
        .query_map(params![txid.as_slice()], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .map(|(key, signatures)| {
            Ok((
                fixed::<32>(&key, "committee key")?,
                signatures
                    .chunks(64)
                    .map(|chunk| fixed::<64>(chunk, "refund signature"))
                    .collect::<Result<Vec<_>, _>>()?,
            ))
        })
        .collect::<Result<Vec<_>, SequencerStoreError>>()?;
    let signatures: Vec<([u8; 32], [u8; 64])> = input_signatures
        .iter()
        .filter_map(|(key, signatures)| Some((*key, *signatures.first()?)))
        .collect();
    let sighashes: Vec<[u8; 32]> = sighash
        .chunks(32)
        .map(|chunk| fixed::<32>(chunk, "refund sighash"))
        .collect::<Result<_, _>>()?;
    let provider = pool_provider_key(connection, pool_id)?;
    let provider_signed = signatures.iter().any(|(key, _)| *key == provider);
    let signed_transaction = if complete != 0 {
        // The provider's signature and exactly the threshold of key holders,
        // on every input.
        let needed_holders = usize::try_from(needed).unwrap_or(usize::MAX);
        let signers: Vec<&([u8; 32], Vec<[u8; 64]>)> = input_signatures
            .iter()
            .filter(|(key, _)| *key == provider)
            .chain(
                input_signatures
                    .iter()
                    .filter(|(key, _)| *key != provider)
                    .take(needed_holders),
            )
            .collect();
        let per_input: Vec<Vec<([u8; 32], [u8; 64])>> = (0..sighashes.len())
            .map(|index| {
                signers
                    .iter()
                    .filter_map(|(key, signatures)| Some((*key, *signatures.get(index)?)))
                    .collect()
            })
            .collect();
        let unsigned: miniscript::bitcoin::Transaction =
            miniscript::bitcoin::consensus::deserialize(&raw_transaction)
                .map_err(|_| SequencerStoreError::Corrupt("refund transaction"))?;
        crate::note_refund::assemble_note_refund(
            &unsigned,
            &crate::bitcoin_descriptor::CompiledTaprootLeaf {
                depth: 0,
                script_hex: leaf_script_hex,
                tapleaf_hash: String::new(),
                control_block_hex,
            },
            &per_input,
        )
        .map(|signed| miniscript::bitcoin::consensus::encode::serialize(&signed))
    } else {
        None
    };
    Ok(Some(RefundSigning {
        raw_transaction,
        sighash: *sighashes
            .first()
            .ok_or(SequencerStoreError::Corrupt("refund sighash"))?,
        sighashes,
        input_signatures,
        refund_sats: positive(refund)?,
        miner_fee_sats: positive(fee)?,
        signatures_needed: usize::try_from(needed)
            .map_err(|_| SequencerStoreError::IntegerRange)?,
        opened_at: positive(opened_at)?,
        deadline: positive(deadline)?,
        signatures,
        provider_signed,
        complete: complete != 0,
        signed_transaction,
        txid: fixed::<32>(&txid, "refund txid")?,
        batch_orders,
        broadcast_at: broadcast_at.map(positive).transpose()?,
        paid_at: paid_at.map(positive).transpose()?,
    }))
}

/// The provider key a pool was registered for.
fn pool_provider_key(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<[u8; 32], SequencerStoreError> {
    let registration: Vec<u8> = connection
        .query_row(
            "SELECT registration FROM sequencer_pools WHERE pool_id=?1",
            params![pool_id.as_slice()],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(SequencerStoreError::UnknownPool)?;
    Ok(SignedPoolRegistrationV1::decode(&registration)?
        .record
        .provider_key)
}

fn pool_succession(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<Option<PoolSuccession>, SequencerStoreError> {
    let row: Option<(Vec<u8>, Vec<u8>, i64, i64, i64)> = connection
        .query_row(
            "SELECT successor_pool_id, spending_txid, successor_vout, reason, rolled_at FROM sequencer_pool_successions WHERE predecessor_pool_id=?1",
            params![pool_id.as_slice()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .optional()?;
    row.map(|(successor, txid, vout, reason, rolled_at)| {
        Ok(PoolSuccession {
            predecessor_pool_id: pool_id,
            successor_pool_id: fixed::<32>(&successor, "successor pool id")?,
            spending_txid: fixed::<32>(&txid, "spending txid")?,
            successor_vout: u32::try_from(vout).map_err(|_| SequencerStoreError::IntegerRange)?,
            reason: match reason {
                1 => SuccessionReason::RefundPaid,
                2 => SuccessionReason::TopUp,
                3 => SuccessionReason::Renewal,
                _ => return Err(SequencerStoreError::Corrupt("succession reason")),
            },
            rolled_at: positive(rolled_at)?,
        })
    })
    .transpose()
}

/// The pool that holds this pool's collateral now: the end of its chain of
/// successors, or the pool itself if its collateral never moved.
/// True when a refund has been decided, the payer has named where it goes,
/// and it is to be paid from the collateral this pool holds, but its
/// transaction is not built yet. From this moment the refund's round is
/// running and nothing else may move the collateral.
fn refund_waits_on(
    connection: &Connection,
    collateral_pool: PoolId,
) -> Result<bool, SequencerStoreError> {
    let mut statement = connection.prepare(
        "SELECT d.pool_id, d.decision FROM sequencer_judge_decisions d JOIN sequencer_refund_destinations r ON r.pool_id=d.pool_id AND r.order_id=d.order_id WHERE NOT EXISTS(SELECT 1 FROM sequencer_refund_signing s WHERE s.pool_id=d.pool_id AND s.order_id=d.order_id)",
    )?;
    let rows = statement
        .query_map([], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (pool, decision) in rows {
        if SignedJudgeDecisionV1::decode(&decision)?.record.outcome == JudgeOutcome::Refund
            && collateral_head(connection, fixed::<32>(&pool, "pool id")?)? == collateral_pool
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn collateral_head(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<PoolId, SequencerStoreError> {
    let mut head = pool_id;
    for _ in 0..10_000 {
        match pool_succession(connection, head)? {
            Some(succession) => head = succession.successor_pool_id,
            None => return Ok(head),
        }
    }
    Err(SequencerStoreError::Corrupt("pool succession chain"))
}

/// True when an active pool holds less than its stage's size. It keeps
/// running with a smaller order limit unless it is also below the floor.
fn pool_below_stage_size(
    connection: &Connection,
    record: &absl_protocol::pool_registration::PoolRegistrationV1,
) -> Result<bool, SequencerStoreError> {
    Ok(pool_stage(connection, record)?
        .is_some_and(|stage| record.collateral_sats < stage.rules().min_collateral_sats))
}

/// Every payer key admitted under the same identity commitment as
/// `payer_key`, `payer_key` included. The registrar gives one business one
/// identity commitment, whatever number of keys it uses.
fn same_business_keys(
    connection: &Connection,
    payer_key: &[u8; 32],
) -> Result<Vec<[u8; 32]>, SequencerStoreError> {
    let mut statement = connection.prepare("SELECT registration FROM sequencer_payers")?;
    let registrations = statement
        .query_map([], |row| row.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let records = registrations
        .iter()
        .map(|bytes| SignedPayerRegistrationV1::decode(bytes).map(|signed| signed.record))
        .collect::<Result<Vec<_>, _>>()?;
    let Some(identity) = records
        .iter()
        .find(|record| record.payer_key == *payer_key)
        .map(|record| record.identity_commitment)
    else {
        return Ok(vec![*payer_key]);
    };
    Ok(records
        .iter()
        .filter(|record| record.identity_commitment == identity)
        .map(|record| record.payer_key)
        .collect())
}

/// True when an active pool holds less than half its stage's size. It takes
/// no new orders until it is topped up.
fn pool_below_floor(
    connection: &Connection,
    record: &absl_protocol::pool_registration::PoolRegistrationV1,
) -> Result<bool, SequencerStoreError> {
    Ok(pool_stage(connection, record)?
        .is_some_and(|stage| record.collateral_sats < stage.rules().running_floor_sats()))
}

/// The committee stage recorded for a pool, if it has a staged committee.
fn pool_stage(
    connection: &Connection,
    record: &absl_protocol::pool_registration::PoolRegistrationV1,
) -> Result<Option<CommitteeStage>, SequencerStoreError> {
    let key_holders: Option<i64> = connection
        .query_row(
            "SELECT key_holders FROM collateral_pool_committees WHERE genesis_hash=?1 AND pool_id=?2",
            params![record.chain_genesis_hash.as_slice(), record.pool_id.as_slice()],
            |row| row.get(0),
        )
        .optional()?;
    Ok(key_holders
        .and_then(|key_holders| usize::try_from(key_holders).ok())
        .and_then(CommitteeStage::for_key_holders))
}

/// True when a refund transaction, paid or not, already spends this output.
fn refund_spends_output(
    connection: &Connection,
    outpoint: &absl_protocol::pool_registration::PoolOutPointV1,
) -> Result<bool, SequencerStoreError> {
    Ok(connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sequencer_refund_signing WHERE source_txid=?1 AND source_vout=?2)",
        params![outpoint.txid.as_slice(), i64::from(outpoint.vout)],
        |row| row.get(0),
    )?)
}

fn operator_has_judging_hold(
    connection: &Connection,
    operator_key: &[u8; 32],
) -> Result<bool, SequencerStoreError> {
    Ok(connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sequencer_key_holder_holds WHERE operator_key=?1)",
        params![operator_key.as_slice()],
        |row| row.get(0),
    )?)
}

fn judge_decision(
    connection: &Connection,
    pool_id: PoolId,
    order_id: [u8; 32],
) -> Result<Option<SignedJudgeDecisionV1>, SequencerStoreError> {
    let stored: Option<Vec<u8>> = connection
        .query_row(
            "SELECT decision FROM sequencer_judge_decisions WHERE pool_id=?1 AND order_id=?2",
            params![pool_id.as_slice(), order_id.as_slice()],
            |row| row.get(0),
        )
        .optional()?;
    stored
        .map(|bytes| SignedJudgeDecisionV1::decode(&bytes).map_err(Into::into))
        .transpose()
}

/// The stored signed votes of one round, in judge-key order.
fn round_votes(
    connection: &Connection,
    pool_id: PoolId,
    order_id: [u8; 32],
    round: u8,
) -> Result<Vec<SignedJudgeVoteV1>, SequencerStoreError> {
    let mut statement = connection.prepare(
        "SELECT vote FROM sequencer_judge_votes WHERE pool_id=?1 AND order_id=?2 AND round=?3 ORDER BY judge_key",
    )?;
    let rows = statement
        .query_map(
            params![pool_id.as_slice(), order_id.as_slice(), i64::from(round)],
            |row| row.get::<_, Vec<u8>>(0),
        )?
        .collect::<Result<Vec<_>, _>>()?;
    rows.iter()
        .map(|bytes| SignedJudgeVoteV1::decode(bytes).map_err(Into::into))
        .collect()
}

fn missed_judging_draws(
    connection: &Connection,
    payer_key: &[u8; 32],
) -> Result<u32, SequencerStoreError> {
    let missed: Option<i64> = connection
        .query_row(
            "SELECT missed_since_served FROM sequencer_judging_duty WHERE payer_key=?1",
            params![payer_key.as_slice()],
            |row| row.get(0),
        )
        .optional()?;
    u32::try_from(missed.unwrap_or(0)).map_err(|_| SequencerStoreError::IntegerRange)
}

fn provider_is_admitted(
    connection: &Connection,
    sequencer_key: &[u8; 32],
    provider_key: &[u8; 32],
    chain: &[u8; 32],
    now: u64,
) -> Result<bool, SequencerStoreError> {
    let stored: Option<Vec<u8>> = connection
        .query_row(
            "SELECT admission FROM sequencer_providers WHERE provider_key=?1",
            params![provider_key.as_slice()],
            |row| row.get(0),
        )
        .optional()?;
    let Some(bytes) = stored else {
        return Ok(false);
    };
    let admission = SignedProviderAdmissionV1::decode(&bytes)?;
    Ok(admission.verify_from(sequencer_key).is_ok()
        && admission.record.provider_key == *provider_key
        && admission.record.chain_genesis_hash == *chain
        && admission.record.is_valid_at(now))
}

/// A registered payer on this chain whose registration is current and who is
/// not suspended.
fn payer_is_active(
    connection: &Connection,
    sequencer_key: &[u8; 32],
    payer_key: &[u8; 32],
    chain: &[u8; 32],
    now: u64,
) -> Result<bool, SequencerStoreError> {
    let row: Option<(Vec<u8>, i64)> = connection
        .query_row(
            "SELECT registration, suspended FROM sequencer_payers WHERE payer_key=?1",
            params![payer_key.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((bytes, suspended)) = row else {
        return Ok(false);
    };
    let registration = SignedPayerRegistrationV1::decode(&bytes)?;
    Ok(suspended == 0
        && registration.verify_from(sequencer_key).is_ok()
        && registration.record.payer_key == *payer_key
        && registration.record.chain_genesis_hash == *chain
        && registration.record.is_valid_at(now))
}

/// What a judging draw needs to know about an appealed order's pool.
struct JudgingContext {
    chain: [u8; 32],
    provider_key: [u8; 32],
    payer_key: [u8; 32],
    stage: CommitteeStage,
    /// Identity keys of the pool's seat holders.
    seat_operators: Vec<[u8; 32]>,
}

fn judging_context(
    connection: &Connection,
    pool_id: PoolId,
    order_id: [u8; 32],
) -> Result<JudgingContext, SequencerStoreError> {
    let registration: Vec<u8> = connection
        .query_row(
            "SELECT registration FROM sequencer_pools WHERE pool_id=?1",
            params![pool_id.as_slice()],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(SequencerStoreError::UnknownPool)?;
    let registration = SignedPoolRegistrationV1::decode(&registration)?;
    let record = registration.record;
    let order = pool_order_summaries(connection, pool_id, &record.sequencer_key)?
        .into_iter()
        .zip(order_ids(connection, pool_id)?)
        .find(|(_, id)| *id == order_id)
        .map(|(summary, _)| summary)
        .ok_or(SequencerStoreError::OrderNotAccepted)?;
    if order.phase != OrderPhase::Appealed {
        return Err(SequencerStoreError::OrderNotAppealed);
    }
    let stage = connection
        .query_row(
            "SELECT key_holders FROM collateral_pool_committees WHERE genesis_hash=?1 AND pool_id=?2",
            params![record.chain_genesis_hash.as_slice(), pool_id.as_slice()],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
        .and_then(|key_holders| usize::try_from(key_holders).ok())
        .and_then(CommitteeStage::for_key_holders)
        .ok_or(SequencerStoreError::CommitteeStageUnknown)?;
    let mut statement = connection.prepare(
        "SELECT operator_key FROM sequencer_committee_seats WHERE pool_id=?1 ORDER BY operator_key",
    )?;
    let seat_operators = statement
        .query_map(params![pool_id.as_slice()], |row| row.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?
        .iter()
        .map(|key| fixed::<32>(key, "operator key"))
        .collect::<Result<Vec<_>, _>>()?;
    if seat_operators.len() != stage.rules().key_holders {
        return Err(SequencerStoreError::CommitteeStageUnknown);
    }
    Ok(JudgingContext {
        chain: record.chain_genesis_hash,
        provider_key: record.provider_key,
        payer_key: order.payer_key,
        stage,
        seat_operators,
    })
}

/// Order ids in the same order as [`pool_order_summaries`] returns them.
fn order_ids(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<Vec<[u8; 32]>, SequencerStoreError> {
    let mut statement = connection.prepare(
        "SELECT q.order_id FROM sequencer_queue q JOIN sequencer_intent_auth a USING(pool_id, queue_sequence) WHERE q.pool_id = ?1 ORDER BY q.queue_sequence",
    )?;
    let rows = statement
        .query_map(params![pool_id.as_slice()], |row| row.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    rows.iter().map(|id| fixed::<32>(id, "order id")).collect()
}

/// Registered payers who may judge this case: active on this chain, not the
/// payer in the dispute, not the provider itself or affiliated with it, and
/// holding no seat on this pool.
fn eligible_outside_judges(
    connection: &Connection,
    sequencer_key: &[u8; 32],
    context: &JudgingContext,
    _pool_id: PoolId,
    _order_id: [u8; 32],
    now: u64,
) -> Result<Vec<[u8; 32]>, SequencerStoreError> {
    let mut statement = connection.prepare(
        "SELECT registration FROM sequencer_payers WHERE chain_genesis_hash=?1 AND suspended=0 ORDER BY payer_key",
    )?;
    let rows = statement
        .query_map(params![context.chain.as_slice()], |row| {
            row.get::<_, Vec<u8>>(0)
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut eligible = Vec::new();
    for bytes in rows {
        let registration = SignedPayerRegistrationV1::decode(&bytes)?;
        let record = &registration.record;
        if registration.verify_from(sequencer_key).is_ok()
            && record.is_valid_at(now)
            && record.payer_key != context.payer_key
            && record.payer_key != context.provider_key
            && record.affiliated_provider_key != context.provider_key
            && !context.seat_operators.contains(&record.payer_key)
        {
            eligible.push(record.payer_key);
        }
    }
    Ok(eligible)
}

#[allow(clippy::too_many_arguments)]
fn write_judge_draw(
    transaction: &Transaction<'_>,
    pool_id: PoolId,
    order_id: [u8; 32],
    round: u8,
    step: JudgeStep,
    entropy: [u8; 32],
    now: u64,
    context: &JudgingContext,
    eligible: Vec<[u8; 32]>,
) -> Result<JudgeDraw, SequencerStoreError> {
    let judges: Vec<[u8; 32]> = match step {
        JudgeStep::KeyHolders | JudgeStep::KeyHoldersSecondVote => context.seat_operators.clone(),
        JudgeStep::OutsideJudges { .. } => draw_outside_judges(
            &entropy,
            &pool_id,
            &order_id,
            round,
            &eligible,
            outside_judges_per_case(context.stage),
        ),
    };
    let deadline =
        evidence::new_draw_deadline(transaction, pool_id, order_id, round, &judges, now)?;
    transaction.execute(
        "INSERT INTO sequencer_judge_draws(pool_id, order_id, round, step, entropy, opened_at, deadline) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            pool_id.as_slice(),
            order_id.as_slice(),
            i64::from(round),
            match step {
                JudgeStep::OutsideJudges { attempt: 1 } => 1,
                JudgeStep::OutsideJudges { .. } => 2,
                JudgeStep::KeyHolders => 3,
                JudgeStep::KeyHoldersSecondVote => 4,
            },
            entropy.as_slice(),
            to_i64(now)?,
            to_i64(deadline)?
        ],
    )?;
    for judge in &judges {
        transaction.execute(
            "INSERT INTO sequencer_judge_draw_members(pool_id, order_id, round, judge_key) VALUES(?1, ?2, ?3, ?4)",
            params![
                pool_id.as_slice(),
                order_id.as_slice(),
                i64::from(round),
                judge.as_slice()
            ],
        )?;
    }
    // Returned in key order, the same order `judging` reads them back in.
    let mut judges = judges;
    judges.sort_unstable();
    Ok(JudgeDraw {
        round,
        step,
        opened_at: now,
        deadline,
        judges: judges.into_iter().map(|key| (key, None)).collect(),
    })
}

/// The published list of who could be drawn in one round, in key order.
fn judge_candidates(
    connection: &Connection,
    pool_id: PoolId,
    order_id: [u8; 32],
    round: u8,
) -> Result<Vec<[u8; 32]>, SequencerStoreError> {
    let mut statement = connection.prepare(
        "SELECT payer_key FROM sequencer_judge_candidates WHERE pool_id=?1 AND order_id=?2 AND round=?3 ORDER BY payer_key",
    )?;
    let rows = statement
        .query_map(
            params![pool_id.as_slice(), order_id.as_slice(), i64::from(round)],
            |row| row.get::<_, Vec<u8>>(0),
        )?
        .collect::<Result<Vec<_>, _>>()?;
    rows.iter()
        .map(|key| fixed::<32>(key, "payer key"))
        .collect()
}

fn write_judge_candidates(
    connection: &Connection,
    pool_id: PoolId,
    order_id: [u8; 32],
    round: u8,
    candidates: &[[u8; 32]],
) -> Result<(), SequencerStoreError> {
    for key in candidates {
        connection.execute(
            "INSERT OR IGNORE INTO sequencer_judge_candidates(pool_id, order_id, round, payer_key) VALUES(?1, ?2, ?3, ?4)",
            params![
                pool_id.as_slice(),
                order_id.as_slice(),
                i64::from(round),
                key.as_slice()
            ],
        )?;
    }
    Ok(())
}

/// The latest draw for an order with its entropy and whether it is closed.
fn latest_judge_draw(
    connection: &Connection,
    pool_id: PoolId,
    order_id: [u8; 32],
) -> Result<Option<(JudgeDraw, [u8; 32], bool)>, SequencerStoreError> {
    let row: Option<(i64, i64, Vec<u8>, i64, i64, i64)> = connection
        .query_row(
            "SELECT round, step, entropy, opened_at, deadline, closed FROM sequencer_judge_draws WHERE pool_id=?1 AND order_id=?2 ORDER BY round DESC LIMIT 1",
            params![pool_id.as_slice(), order_id.as_slice()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()?;
    let Some((round, step, entropy, opened_at, deadline, closed)) = row else {
        return Ok(None);
    };
    // Members are stored without a position; the drawn order is not needed
    // after the draw, so they are returned in key order.
    let mut statement = connection.prepare(
        "SELECT judge_key, answered_at FROM sequencer_judge_draw_members WHERE pool_id=?1 AND order_id=?2 AND round=?3 ORDER BY judge_key",
    )?;
    let members = statement
        .query_map(
            params![pool_id.as_slice(), order_id.as_slice(), round],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Option<i64>>(1)?)),
        )?
        .collect::<Result<Vec<_>, _>>()?;
    let judges = members
        .into_iter()
        .map(|(key, answered)| {
            Ok((
                fixed::<32>(&key, "judge key")?,
                answered.map(positive).transpose()?,
            ))
        })
        .collect::<Result<Vec<_>, SequencerStoreError>>()?;
    Ok(Some((
        JudgeDraw {
            round: u8::try_from(round).map_err(|_| SequencerStoreError::Corrupt("judge round"))?,
            step: match step {
                1 => JudgeStep::OutsideJudges { attempt: 1 },
                2 => JudgeStep::OutsideJudges { attempt: 2 },
                3 => JudgeStep::KeyHolders,
                4 => JudgeStep::KeyHoldersSecondVote,
                _ => return Err(SequencerStoreError::Corrupt("judge step")),
            },
            opened_at: positive(opened_at)?,
            deadline: positive(deadline)?,
            judges,
        },
        fixed::<32>(&entropy, "draw entropy")?,
        closed != 0,
    )))
}

/// Compare a pool's registered fee reserve with what `live_orders` refunds
/// would cost at the chain's last fee reading.
fn fee_gauge(
    connection: &Connection,
    registration: &PoolRegistrationV1,
    live_orders: u64,
    now: u64,
) -> Result<FeeGauge, SequencerStoreError> {
    let reading: Option<(i64, i64)> = connection
        .query_row(
            "SELECT feerate_sat_per_vb, observed_at FROM chain_fee_observations WHERE genesis_hash = ?1",
            params![registration.chain_genesis_hash.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((feerate, observed_at)) = reading else {
        return Ok(FeeGauge {
            state: FeeGaugeState::NotObserved,
            feerate_sat_per_vb: None,
            observed_at: None,
            required_reserve_sats: None,
        });
    };
    let feerate = positive(feerate)?;
    let observed_at = positive(observed_at)?;
    let required = required_fee_reserve_sats(PAYOUT_SIZE_MODEL_V1, feerate, live_orders)
        .ok_or(SequencerStoreError::IntegerRange)?;
    let state = if now > observed_at.saturating_add(FEE_OBSERVATION_MAX_AGE_SECONDS) {
        FeeGaugeState::Stale
    } else if required > registration.fee_reserve_sats {
        FeeGaugeState::Short
    } else {
        FeeGaugeState::Sufficient
    };
    Ok(FeeGauge {
        state,
        feerate_sat_per_vb: Some(feerate),
        observed_at: Some(observed_at),
        required_reserve_sats: Some(required),
    })
}

fn require_collateral_gate(
    connection: &Connection,
    registration: &absl_protocol::pool_registration::PoolRegistrationV1,
) -> Result<(), SequencerStoreError> {
    let halted: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM collateral_pool_halts WHERE genesis_hash = ?1 AND pool_id = ?2)",
        params![registration.chain_genesis_hash.as_slice(), registration.pool_id.as_slice()],
        |row| row.get(0),
    )?;
    if halted {
        return Err(SequencerStoreError::PoolHalted);
    }
    let verified: Option<(Vec<u8>, i64, Vec<u8>)> = connection
        .query_row(
            "SELECT outpoint_set_commitment, collateral_sats, verification_reference
             FROM collateral_pool_verifications WHERE genesis_hash = ?1 AND pool_id = ?2",
            params![
                registration.chain_genesis_hash.as_slice(),
                registration.pool_id.as_slice()
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((commitment, collateral_sats, verification_reference)) = verified else {
        return Err(SequencerStoreError::CollateralNotVerified);
    };
    if commitment.as_slice() != registration.outpoint_set_commitment
        || u64::try_from(collateral_sats).ok() != Some(registration.collateral_sats)
        || verification_reference.as_slice() != registration.collateral_verification_ref
    {
        return Err(SequencerStoreError::CollateralNotVerified);
    }
    // Checked last: a pause says only that the latest recheck could not be
    // completed. The pool is otherwise sound.
    let paused: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM collateral_pool_pauses WHERE genesis_hash = ?1 AND pool_id = ?2)",
        params![registration.chain_genesis_hash.as_slice(), registration.pool_id.as_slice()],
        |row| row.get(0),
    )?;
    if paused {
        return Err(SequencerStoreError::PoolPaused);
    }
    Ok(())
}


/// How long an order the free notes cannot cover waits for notes before a
/// block refuses it. Shorter than the key holders' limit, so the refusal is
/// in a block before they would refuse to sign.
const REFUSE_WAITING_AFTER_SECONDS: u64 =
    absl_protocol::block_signature::MAX_ORDER_WAIT_SECONDS - 30;

/// A block made but not yet stored.
#[derive(Clone, Debug)]
pub(super) struct BuiltBlock {
    pub block: PoolBlockV1,
    /// Queue sequences the block answers.
    pub answered: Vec<u64>,
    /// Notes for each accepted order of a pool held as notes.
    pub notes: Vec<([u8; 32], Vec<crate::note_refund::Note>)>,
}

/// Store a signed block and what it decides.
pub(super) fn apply_block(
    transaction: &Transaction<'_>,
    signed: &SignedPoolBlockV1,
    built: &BuiltBlock,
) -> Result<(), SequencerStoreError> {
    let pool_id = signed.block.pool_id;
    let block_sequence = signed.block.sequence;
    let encoded = signed.encode()?;
    let hash = signed.block.block_hash()?;
    transaction.execute(
        "INSERT INTO sequencer_blocks(pool_id, sequence, block_hash, encoded_block) VALUES(?1, ?2, ?3, ?4)",
        params![pool_id.as_slice(), to_i64(block_sequence)?, hash.as_slice(), encoded],
    )?;
    for queue_sequence in &built.answered {
        transaction.execute(
            "UPDATE sequencer_queue SET status = 1, block_sequence = ?3 WHERE pool_id = ?1 AND status = 0 AND queue_sequence = ?2",
            params![pool_id.as_slice(), to_i64(*queue_sequence)?, to_i64(block_sequence)?],
        )?;
    }
    for (order_id, chosen) in &built.notes {
        notes::assign_order_notes(transaction, pool_id, *order_id, chosen)?;
    }
    transaction.execute(
        "UPDATE sequencer_pools SET next_block_sequence = ?2, head_hash = ?3 WHERE pool_id = ?1",
        params![pool_id.as_slice(), to_i64(block_sequence.checked_add(1).ok_or(SequencerStoreError::IntegerRange)?)?, hash.as_slice()],
    )?;
    Ok(())
}
fn load_accepted_reservations(
    transaction: &Transaction<'_>,
    pool_id: PoolId,
    registration: &SignedPoolRegistrationV1,
    expected_head: &[u8; 32],
    next_sequence: u64,
) -> Result<(Vec<Reservation>, u64), SequencerStoreError> {
    // Replay accepted decisions directly from each canonical signed block.
    let mut blocks = transaction.prepare(
        "SELECT encoded_block FROM sequencer_blocks WHERE pool_id = ?1 ORDER BY sequence",
    )?;
    let rows = blocks.query_map(params![pool_id.as_slice()], |row| row.get::<_, Vec<u8>>(0))?;
    let mut reservations = Vec::new();
    let mut revision = 0_u64;
    let mut accepted_orders = HashMap::<[u8; 32], (u64, u64, u64, [u8; 32], u64)>::new();
    let mut previous: Option<SignedPoolBlockV1> = None;
    let mut last_hash = [0_u8; 32];
    let mut block_count = 0_u64;
    for row in rows {
        let signed = SignedPoolBlockV1::decode(&row?)?;
        block_count = block_count
            .checked_add(1)
            .ok_or(SequencerStoreError::IntegerRange)?;
        if signed.block.sequence != block_count
            || signed.block.pool_id != pool_id
            || signed.block.chain_genesis_hash != registration.record.chain_genesis_hash
            || signed.block.sequencer_key != registration.record.sequencer_key
            || signed.block.net_base_sats != registration.record.net_base_sats()
            || signed.block.aggregate_cap_sats != registration.record.aggregate_cap_sats
        {
            return Err(SequencerStoreError::Corrupt(
                "pool block identity or sequence mismatch",
            ));
        }
        if let Some(prior) = &previous {
            signed.block.verify_successor_of(&prior.block)?;
        } else if signed.block.sequence != 1
            || signed.block.previous_block_hash != [0; 32]
            || signed.block.active_exposure_before != 0
        {
            return Err(SequencerStoreError::Corrupt("invalid first pool block"));
        }
        last_hash = signed.block.block_hash()?;
        for entry in &signed.block.entries {
            if entry.decision == absl_protocol::pool_block::PoolBlockDecision::Accepted {
                revision = revision
                    .checked_add(1)
                    .ok_or(SequencerStoreError::IntegerRange)?;
                accepted_orders.insert(
                    entry.order_id,
                    (
                        signed.block.sequence,
                        entry.queue_sequence,
                        entry.sats_amount,
                        entry.request_commitment,
                        signed.block.committed_at,
                    ),
                );
                reservations.push(Reservation {
                    order_id: entry.order_id,
                    sats: entry.sats_amount,
                    sequence: revision,
                    state: OrderState::Reserved,
                });
            }
        }
        previous = Some(signed);
    }
    if block_count.checked_add(1) != Some(next_sequence) || &last_hash != expected_head {
        return Err(SequencerStoreError::Corrupt(
            "pool head does not match replayed block history",
        ));
    }
    let mut lifecycle_states = HashMap::<[u8; 32], (u64, bool, bool)>::new();
    let mut event_statement = transaction.prepare(
        "SELECT encoded_event FROM sequencer_order_events WHERE pool_id=?1 ORDER BY event_sequence",
    )?;
    let event_rows =
        event_statement.query_map(params![pool_id.as_slice()], |row| row.get::<_, Vec<u8>>(0))?;
    let mut expected_event_seq = 1_u64;
    let mut previous_event_hash = [0_u8; 32];
    let adopted = carry::adoption(transaction, pool_id)?;
    for row in event_rows {
        let event = SignedPoolLifecycleEventV1::decode(
            &row?,
            &carry::event_signer(
                adopted,
                expected_event_seq,
                &registration.record.sequencer_key,
            ),
        )?;
        if event.record.event_sequence != expected_event_seq
            || event.record.previous_event_hash != previous_event_hash
            || event.record.action.pool_id != pool_id
            || event.record.action.chain_genesis_hash != registration.record.chain_genesis_hash
        {
            return Err(SequencerStoreError::Corrupt(
                "lifecycle event chain is inconsistent",
            ));
        }
        expected_event_seq = expected_event_seq
            .checked_add(1)
            .ok_or(SequencerStoreError::IntegerRange)?;
        previous_event_hash = event.event_hash()?;
        let order = event.record.action.order_id;
        let (accepted_block, queue_sequence, sats, commitment, accepted_at) = accepted_orders
            .get(&order)
            .copied()
            .ok_or(SequencerStoreError::Corrupt(
                "lifecycle event references a non-accepted order",
            ))?;
        let action = &event.record.action;
        if action.accepted_block_sequence != accepted_block
            || action.queue_sequence != queue_sequence
            || action.sats_amount != sats
            || action.request_commitment != commitment
        {
            return Err(SequencerStoreError::Corrupt(
                "lifecycle event order binding is invalid",
            ));
        }
        let expected_actor = match action.kind {
            PoolOrderActionKind::FiatPaid => registration.record.provider_key,
            PoolOrderActionKind::Appeal => {
                let wallet_key: Vec<u8> = transaction.query_row(
                    "SELECT wallet_key FROM sequencer_intent_auth WHERE pool_id=?1 AND queue_sequence=?2",
                    params![pool_id.as_slice(), to_i64(queue_sequence)?],
                    |row| row.get(0),
                )?;
                fixed::<32>(&wallet_key, "payer key")?
            }
            PoolOrderActionKind::Release => [0; 32],
        };
        if action.actor_key != expected_actor {
            return Err(SequencerStoreError::Corrupt(
                "lifecycle event actor does not own this action",
            ));
        }
        let mut state = lifecycle_states.get_mut(&order);
        match event.record.action.kind {
            PoolOrderActionKind::FiatPaid if state.is_none() => {
                lifecycle_states.insert(order, (event.record.appended_at, false, false));
            }
            PoolOrderActionKind::Appeal
                if state.is_none()
                    && event.record.appended_at >= silent_provider_appeal_opens_at(accepted_at) =>
            {
                // Silent-provider appeal: disputed from its own append time.
                lifecycle_states.insert(order, (event.record.appended_at, true, false));
            }
            PoolOrderActionKind::Appeal
                if state.as_ref().is_some_and(|(paid_at, appealed, released)| {
                    !*appealed
                        && !*released
                        && event.record.appended_at >= *paid_at
                        && event.record.appended_at
                            <= paid_at.saturating_add(PAID_APPEAL_WINDOW_SECONDS)
                }) =>
            {
                let value = state.as_mut().expect("checked above");
                value.1 = true;
            }
            PoolOrderActionKind::Release
                if state.as_ref().is_some_and(|(paid_at, appealed, released)| {
                    !*appealed
                        && !*released
                        && event.record.appended_at
                            >= paid_at.saturating_add(PAID_APPEAL_WINDOW_SECONDS)
                }) =>
            {
                let value = state.as_mut().expect("checked above");
                value.2 = true;
            }
            _ => {
                return Err(SequencerStoreError::Corrupt(
                    "invalid lifecycle event transition",
                ));
            }
        }
    }
    drop(event_statement);
    for reservation in &mut reservations {
        if let Some((_, appealed, released)) = lifecycle_states.get(&reservation.order_id) {
            reservation.state = if *released {
                OrderState::Closed
            } else if *appealed {
                OrderState::Disputed
            } else {
                OrderState::ClaimWindow
            };
        }
    }
    Ok((reservations, revision))
}

fn lifecycle_state_conn(
    connection: &Connection,
    pool_id: PoolId,
    order_id: [u8; 32],
    sequencer_key: &[u8; 32],
) -> Result<Option<(u64, bool, bool)>, SequencerStoreError> {
    let mut statement = connection.prepare(
        "SELECT encoded_event FROM sequencer_order_events WHERE pool_id=?1 ORDER BY event_sequence",
    )?;
    let rows = statement.query_map(params![pool_id.as_slice()], |row| row.get::<_, Vec<u8>>(0))?;
    let silent_opens_at = accepted_block_committed_at(connection, pool_id, order_id)?
        .map(silent_provider_appeal_opens_at);
    let mut sequence = 1_u64;
    let mut previous_hash = [0_u8; 32];
    let mut state: Option<(u64, bool, bool)> = None;
    let dismissed = appeal_may_close(connection, pool_id, order_id)?;
    let adopted = carry::adoption(connection, pool_id)?;
    for row in rows {
        let event = SignedPoolLifecycleEventV1::decode(
            &row?,
            &carry::event_signer(adopted, sequence, sequencer_key),
        )?;
        if event.record.event_sequence != sequence
            || event.record.previous_event_hash != previous_hash
            || event.record.action.pool_id != pool_id
        {
            return Err(SequencerStoreError::Corrupt(
                "lifecycle event chain is inconsistent",
            ));
        }
        sequence = sequence
            .checked_add(1)
            .ok_or(SequencerStoreError::IntegerRange)?;
        previous_hash = event.event_hash()?;
        if event.record.action.order_id != order_id {
            continue;
        }
        match event.record.action.kind {
            PoolOrderActionKind::Release
                if dismissed
                    && state.is_some_and(|(_, appealed, released)| appealed && !released) =>
            {
                let (paid, appealed, _) = state.expect("checked above");
                state = Some((paid, appealed, true));
            }
            PoolOrderActionKind::FiatPaid if state.is_none() => {
                state = Some((event.record.appended_at, false, false))
            }
            PoolOrderActionKind::Appeal
                if state.is_none()
                    && silent_opens_at.is_some_and(|opens| event.record.appended_at >= opens) =>
            {
                state = Some((event.record.appended_at, true, false));
            }
            PoolOrderActionKind::Appeal
                if state.is_some_and(|(paid_at, appealed, released)| {
                    !appealed
                        && !released
                        && event.record.appended_at >= paid_at
                        && event.record.appended_at
                            <= paid_at.saturating_add(PAID_APPEAL_WINDOW_SECONDS)
                }) =>
            {
                let (paid, _, released) = state.expect("checked above");
                state = Some((paid, true, released));
            }
            PoolOrderActionKind::Release
                if state.is_some_and(|(paid_at, appealed, released)| {
                    !appealed
                        && !released
                        && event.record.appended_at
                            >= paid_at.saturating_add(PAID_APPEAL_WINDOW_SECONDS)
                }) =>
            {
                let (paid, appealed, _) = state.expect("checked above");
                state = Some((paid, appealed, true));
            }
            _ => {
                return Err(SequencerStoreError::Corrupt(
                    "invalid lifecycle event transition",
                ));
            }
        }
    }
    Ok(state)
}

fn lifecycle_state_tx(
    transaction: &Transaction<'_>,
    pool_id: PoolId,
    order_id: [u8; 32],
    sequencer_key: &[u8; 32],
) -> Result<Option<(u64, bool, bool)>, SequencerStoreError> {
    let mut statement = transaction.prepare(
        "SELECT encoded_event FROM sequencer_order_events WHERE pool_id=?1 ORDER BY event_sequence",
    )?;
    let rows = statement.query_map(params![pool_id.as_slice()], |row| row.get::<_, Vec<u8>>(0))?;
    let silent_opens_at = accepted_block_committed_at(transaction, pool_id, order_id)?
        .map(silent_provider_appeal_opens_at);
    let mut sequence = 1_u64;
    let mut previous_hash = [0_u8; 32];
    let mut state: Option<(u64, bool, bool)> = None;
    let dismissed = appeal_may_close(transaction, pool_id, order_id)?;
    let adopted = carry::adoption(transaction, pool_id)?;
    for row in rows {
        let event = SignedPoolLifecycleEventV1::decode(
            &row?,
            &carry::event_signer(adopted, sequence, sequencer_key),
        )?;
        if event.record.event_sequence != sequence
            || event.record.previous_event_hash != previous_hash
            || event.record.action.pool_id != pool_id
        {
            return Err(SequencerStoreError::Corrupt(
                "lifecycle event chain is inconsistent",
            ));
        }
        sequence = sequence
            .checked_add(1)
            .ok_or(SequencerStoreError::IntegerRange)?;
        previous_hash = event.event_hash()?;
        if event.record.action.order_id != order_id {
            continue;
        }
        match event.record.action.kind {
            PoolOrderActionKind::Release
                if dismissed
                    && state.is_some_and(|(_, appealed, released)| appealed && !released) =>
            {
                let (paid, appealed, _) = state.expect("checked above");
                state = Some((paid, appealed, true));
            }
            PoolOrderActionKind::FiatPaid if state.is_none() => {
                state = Some((event.record.appended_at, false, false))
            }
            PoolOrderActionKind::Appeal
                if state.is_none()
                    && silent_opens_at.is_some_and(|opens| event.record.appended_at >= opens) =>
            {
                state = Some((event.record.appended_at, true, false));
            }
            PoolOrderActionKind::Appeal
                if state.is_some_and(|(paid_at, appealed, released)| {
                    !appealed
                        && !released
                        && event.record.appended_at >= paid_at
                        && event.record.appended_at
                            <= paid_at.saturating_add(PAID_APPEAL_WINDOW_SECONDS)
                }) =>
            {
                let (paid, _, released) = state.expect("checked above");
                state = Some((paid, true, released));
            }
            PoolOrderActionKind::Release
                if state.is_some_and(|(paid_at, appealed, released)| {
                    !appealed
                        && !released
                        && event.record.appended_at
                            >= paid_at.saturating_add(PAID_APPEAL_WINDOW_SECONDS)
                }) =>
            {
                let (paid, appealed, _) = state.expect("checked above");
                state = Some((paid, appealed, true));
            }
            _ => {
                return Err(SequencerStoreError::Corrupt(
                    "invalid lifecycle event transition",
                ));
            }
        }
    }
    Ok(state)
}

fn load_block(
    transaction: &Transaction<'_>,
    pool_id: PoolId,
    sequence: u64,
) -> Result<Option<SignedPoolBlockV1>, SequencerStoreError> {
    let bytes: Option<Vec<u8>> = transaction
        .query_row(
            "SELECT encoded_block FROM sequencer_blocks WHERE pool_id = ?1 AND sequence = ?2",
            params![pool_id.as_slice(), to_i64(sequence)?],
            |row| row.get(0),
        )
        .optional()?;
    bytes
        .map(|bytes| SignedPoolBlockV1::decode(&bytes).map_err(Into::into))
        .transpose()
}

fn fixed<const N: usize>(
    bytes: &[u8],
    label: &'static str,
) -> Result<[u8; N], SequencerStoreError> {
    bytes
        .try_into()
        .map_err(|_| SequencerStoreError::Corrupt(label))
}
fn positive(value: i64) -> Result<u64, SequencerStoreError> {
    u64::try_from(value)
        .ok()
        .filter(|value| *value > 0)
        .ok_or(SequencerStoreError::Corrupt("expected positive integer"))
}
fn to_i64(value: u64) -> Result<i64, SequencerStoreError> {
    i64::try_from(value).map_err(|_| SequencerStoreError::IntegerRange)
}

/// Every intent must come from a key with a current, unsuspended payer
/// registration admitted by this sequencer for the intent's chain. There is
/// one rule for every kind of payer.
fn require_active_payer(
    transaction: &Transaction<'_>,
    sequencer_key: &[u8; 32],
    signed_intent: &SignedOrderIntentV1,
    now: u64,
) -> Result<(), SequencerStoreError> {
    let row: Option<(Vec<u8>, i64)> = transaction
        .query_row(
            "SELECT registration, suspended FROM sequencer_payers WHERE payer_key = ?1",
            params![signed_intent.wallet_key.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let (bytes, suspended) = row.ok_or(SequencerStoreError::PayerNotRegistered)?;
    let registration = SignedPayerRegistrationV1::decode(&bytes)?;
    registration.verify_from(sequencer_key)?;
    let record = &registration.record;
    if record.payer_key != signed_intent.wallet_key
        || record.chain_genesis_hash != signed_intent.intent.chain_genesis_hash
        || !record.is_valid_at(now)
    {
        return Err(SequencerStoreError::PayerNotRegistered);
    }
    if suspended != 0 {
        return Err(SequencerStoreError::PayerSuspended);
    }
    Ok(())
}

/// Commit time of the pool block that accepted `order_id`, if it was accepted.
fn accepted_block_committed_at(
    connection: &Connection,
    pool_id: PoolId,
    order_id: [u8; 32],
) -> Result<Option<u64>, SequencerStoreError> {
    let block_bytes: Option<Vec<u8>> = connection
        .query_row(
            "SELECT b.encoded_block FROM sequencer_queue q JOIN sequencer_blocks b ON b.pool_id=q.pool_id AND b.sequence=q.block_sequence WHERE q.pool_id=?1 AND q.order_id=?2 AND q.status=1",
            params![pool_id.as_slice(), order_id.as_slice()],
            |row| row.get(0),
        )
        .optional()?;
    let Some(block_bytes) = block_bytes else {
        return Ok(None);
    };
    let block = SignedPoolBlockV1::decode(&block_bytes)?;
    let accepted = block.block.entries.iter().any(|entry| {
        entry.order_id == order_id
            && entry.decision == absl_protocol::pool_block::PoolBlockDecision::Accepted
    });
    Ok(accepted.then_some(block.block.committed_at))
}

mod heads;
pub use heads::WitnessedHead;
mod payment;
pub use payment::PaymentProof;
mod rails;
pub use rails::OrderRail;
mod notes;
pub use notes::{PoolNotes, PresignedRefund};
mod exit;
pub use exit::{EXIT_APPEAL_WINDOW_SECONDS, ExitRelease, ExitStatus};
mod renewal;
mod fee_bump;
mod pool_move;
pub use pool_move::{MoveTarget, PoolMove};
pub use fee_bump::{ReplacedSpend, replacement_feerate};
pub use renewal::{
    NOTE_NO_ORDERS_AFTER_BLOCKS, NOTE_RENEW_AFTER_BLOCKS, NoteAge, NoteAges, NoteRenewal,
};
mod evidence;
pub use evidence::{
    EVIDENCE_WINDOW_SECONDS, EvidenceFiling, EvidenceStatus, MAX_SEALED_STATEMENT_BYTES,
    STATEMENT_DELAY_EXTENSION_SECONDS,
};
mod faults;
pub use faults::{FrozenKey, HandoverRecord};
mod takeover;

mod carry;
pub use carry::CarrySnapshot;

mod cosign;
pub use cosign::{BlockProposal, WaitingOrder};
pub use takeover::TakeoverRecord;
mod top_up;
pub use top_up::{TOP_UP_SIGNING_WINDOW_SECONDS, TopUpFunding, TopUpSigning};

#[cfg(test)]
mod tests {
    use super::*;

    /// A pool opens at its stage's full size, keeps running when refunds
    /// leave it short, and stops taking new orders below half.
    #[test]
    fn a_short_pool_keeps_running_until_it_falls_below_half_its_stage_size() {
        let store = SqliteSequencerStore::in_memory([9; 32]).unwrap();
        let connection = store.connection.lock().unwrap();
        let pool = |pool_id: u8, key_holders: i64, collateral_sats: u64| {
            connection
                .execute(
                    "INSERT INTO collateral_pool_committees(genesis_hash, pool_id, key_holders) VALUES(?1, ?2, ?3)",
                    params![[1_u8; 32].as_slice(), [pool_id; 32].as_slice(), key_holders],
                )
                .unwrap();
            PoolRegistrationV1 {
                chain_genesis_hash: [1; 32],
                pool_id: [pool_id; 32],
                provider_key: [2; 32],
                collateral_policy_hash: [3; 32],
                outpoint_set_commitment: [4; 32],
                collateral_verification_ref: [5; 32],
                collateral_sats,
                fee_reserve_sats: 0,
                aggregate_cap_sats: 0,
                sequencer_key: [9; 32],
                registry_sequence: 1,
                previous_registration_hash: [0; 32],
            }
        };
        let state = |record: &PoolRegistrationV1| {
            (
                pool_below_stage_size(&connection, record).unwrap(),
                pool_below_floor(&connection, record).unwrap(),
            )
        };
        // Stage one: 1,000,000 to open, 500,000 to keep running.
        assert_eq!(state(&pool(10, 3, 1_000_000)), (false, false));
        assert_eq!(state(&pool(11, 3, 949_446)), (true, false));
        assert_eq!(state(&pool(12, 3, 500_000)), (true, false));
        assert_eq!(state(&pool(13, 3, 499_999)), (true, true));
        // Stages two and three: 2,000,000 to open, 1,000,000 to keep running.
        assert_eq!(state(&pool(14, 5, 1_000_000)), (true, false));
        assert_eq!(state(&pool(15, 5, 999_999)), (true, true));
        assert_eq!(state(&pool(16, 9, 5_000_000)), (false, false));
        assert_eq!(state(&pool(17, 9, 999_999)), (true, true));
        // A pool with no staged committee has no floor.
        let mut legacy = pool(18, 3, 10);
        legacy.pool_id = [99; 32];
        assert_eq!(state(&legacy), (false, false));
    }
}
