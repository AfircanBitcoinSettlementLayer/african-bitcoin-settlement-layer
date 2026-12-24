//! Collecting the signatures for a provider's top-up.
//!
//! A top-up moves a pool's collateral and the provider's own coins into one
//! new output of the stage's full size, under the same committee script. The
//! collateral input is spent by the committee's signing threshold; the
//! provider signs its own inputs, which is also how it consents. Nothing in
//! the ledger changes here: once the transaction is confirmed, the new
//! output is registered as the successor pool like any other move.
//!
//! A top-up is the provider's choice. It is never forced, and a refund
//! always goes first: a top-up that is not yet broadcast is dropped when a
//! refund needs the same collateral.

use miniscript::bitcoin::{
    Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid, Witness,
    consensus::{deserialize, encode::serialize},
    hashes::Hash,
};

use absl_protocol::pool_registration::PoolOutPointV1;

use super::*;
use crate::{
    bitcoin::CollateralState,
    bitcoin_descriptor::{CompiledTaprootLeaf, build_block7_state_descriptors_v1},
    bitcoin_tx::{
        StageUpError, StageUpRequestV1, TopUpInputV1, build_top_up_transaction_v1,
        check_top_up_transaction_v1, committee_spend_witness, script_spend_sighash,
    },
};

/// How long the key holders and the provider have to sign a top-up. Nobody
/// is held if it runs out: the top-up just closes and can be asked for again.
pub const TOP_UP_SIGNING_WINDOW_SECONDS: u64 = 12 * 60 * 60;

/// One output of the provider's that it adds to the pool.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TopUpFunding {
    pub outpoint: PoolOutPointV1,
    pub value_sats: u64,
    /// The script the output is locked to, as both Bitcoin nodes report it.
    pub script_pubkey: Vec<u8>,
}

/// A top-up transaction that is out for signing, or was.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TopUpSigning {
    pub pool_id: PoolId,
    pub txid: [u8; 32],
    /// The unsigned transaction, consensus-serialized. Input 0 is the pool's
    /// collateral; the provider's inputs follow.
    pub raw_transaction: Vec<u8>,
    /// The message each committee key signs for input 0.
    pub sighash: [u8; 32],
    pub collateral_sats: u64,
    pub new_collateral_sats: u64,
    pub miner_fee_sats: u64,
    /// How many inputs after the first are the provider's to sign.
    pub provider_inputs: usize,
    pub signatures_needed: usize,
    pub opened_at: u64,
    pub deadline: u64,
    pub signatures: Vec<([u8; 32], [u8; 64])>,
    /// Indexes of the provider's inputs whose witness is held.
    pub witnesses_held: Vec<u32>,
    /// What every input spends, in input order, as (sats, script): what the
    /// signature hash commits to, so a signer can recompute it.
    pub prevouts: Vec<(u64, Vec<u8>)>,
    /// Once every signature is held: the transaction ready to broadcast.
    pub signed_transaction: Option<Vec<u8>>,
    pub broadcast_at: Option<u64>,
    /// True once it is finished with: confirmed and succeeded, run out of
    /// time unsigned, or dropped for a refund.
    pub closed: bool,
}

impl SqliteSequencerStore {
    /// Put a top-up of the pool described by `request` out for signing.
    ///
    /// `funding` are the provider's outputs to add, with the value and
    /// script both Bitcoin nodes report for each; the caller must have
    /// looked them up. The new collateral is `new_collateral_sats`, which
    /// the stage rules must allow. The miner fee comes from the provider's
    /// outputs and what is left goes to `change_script_pubkey`.
    #[allow(clippy::too_many_arguments)]
    pub fn open_top_up(
        &self,
        request: &crate::bitcoin::PoolCollateralRequest,
        funding: &[TopUpFunding],
        new_collateral_sats: u64,
        change_script_pubkey: Option<Vec<u8>>,
        miner_fee_sats: u64,
        minimum_output_sats: u64,
        now: u64,
    ) -> Result<TopUpSigning, SequencerStoreError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        super::faults::refuse_if_handed_over(&transaction, request.pool_id, &self.sequencer_key)?;
        if super::carry::adopted_here(&transaction, request.pool_id)? {
            return Err(SequencerStoreError::PoolHandedOver);
        }
        let pool_id = request.pool_id;
        let registration: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT registration FROM sequencer_pools WHERE pool_id=?1",
                params![pool_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        let registration = SignedPoolRegistrationV1::decode(
            &registration.ok_or(SequencerStoreError::UnknownPool)?,
        )?
        .record;
        // Only the pool that holds the collateral now can be topped up.
        if pool_succession(&transaction, pool_id)?.is_some() {
            return Err(SequencerStoreError::PoolRetired);
        }
        // A pool held as notes tops up one short note back to full size.
        if let Some(pool) = super::notes::pool_notes(&transaction, pool_id)? {
            let opened = open_note_top_up(
                &transaction,
                pool_id,
                registration.collateral_sats,
                &pool,
                &self.sequencer_key,
                funding,
                change_script_pubkey,
                miner_fee_sats,
                minimum_output_sats,
                now,
            )?;
            transaction.commit()?;
            return Ok(opened);
        }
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
            || descriptors.c.descriptor_hash != registration.collateral_policy_hash
            || PoolRegistrationV1::outpoint_set_commitment(&request.outpoints).ok()
                != Some(registration.outpoint_set_commitment)
        {
            return Err(SequencerStoreError::CollateralRequestMismatch);
        }
        let source = request.outpoints[0];
        // A refund has first call on the collateral.
        if refund_spends_output(&transaction, &source)? || refund_waits_on(&transaction, pool_id)? {
            return Err(SequencerStoreError::TopUpWaitsForRefund);
        }
        if open_top_up_row(&transaction, pool_id)?.is_some() {
            return Err(SequencerStoreError::TopUpAlreadyOpen);
        }
        if funding.is_empty()
            || funding.iter().any(|input| {
                !ScriptBuf::from_bytes(input.script_pubkey.clone()).is_witness_program()
            })
        {
            return Err(SequencerStoreError::TopUpTransaction(
                StageUpError::InvalidRequest,
            ));
        }
        let key_holders = request.key_profile.committee_keys.len();
        let stage = CommitteeStage::for_key_holders(key_holders)
            .ok_or(SequencerStoreError::CommitteeStageUnknown)?;
        let collateral_script = ScriptBuf::from_bytes(
            decode_hex_bytes(&descriptors.c.script_pubkey_hex)
                .ok_or(SequencerStoreError::CollateralRequestMismatch)?,
        );
        let outpoint = |point: &PoolOutPointV1| OutPoint {
            txid: Txid::from_byte_array(point.txid),
            vout: point.vout,
        };
        let build = StageUpRequestV1 {
            collateral_outpoint: outpoint(&source),
            collateral_value_sats: registration.collateral_sats,
            from_key_holders: key_holders,
            to_key_holders: key_holders,
            new_collateral_script_pubkey: collateral_script.clone(),
            new_collateral_sats,
            top_up_inputs: funding
                .iter()
                .map(|input| TopUpInputV1 {
                    outpoint: outpoint(&input.outpoint),
                    value_sats: input.value_sats,
                })
                .collect(),
            change_script_pubkey: change_script_pubkey.map(ScriptBuf::from_bytes),
            miner_fee_sats,
            minimum_output_sats,
        };
        let unsigned =
            build_top_up_transaction_v1(&build).map_err(SequencerStoreError::TopUpTransaction)?;
        check_top_up_transaction_v1(&unsigned, &build)
            .map_err(SequencerStoreError::TopUpTransaction)?;
        // What each input spends, in the transaction's input order.
        let prevouts: Vec<TxOut> = unsigned
            .input
            .iter()
            .map(|input| {
                if input.previous_output == build.collateral_outpoint {
                    return Some(TxOut {
                        value: Amount::from_sat(registration.collateral_sats),
                        script_pubkey: collateral_script.clone(),
                    });
                }
                funding
                    .iter()
                    .find(|candidate| outpoint(&candidate.outpoint) == input.previous_output)
                    .map(|found| TxOut {
                        value: Amount::from_sat(found.value_sats),
                        script_pubkey: ScriptBuf::from_bytes(found.script_pubkey.clone()),
                    })
            })
            .collect::<Option<_>>()
            .ok_or(SequencerStoreError::CollateralRequestMismatch)?;
        // Leaf 0 of the C tree is the committee-only path. The provider
        // consents by signing its own inputs of the same transaction.
        let leaf = descriptors
            .c
            .leaves
            .first()
            .ok_or(SequencerStoreError::CollateralRequestMismatch)?;
        let sighash = script_spend_sighash(&unsigned, &prevouts, leaf)
            .ok_or(SequencerStoreError::CollateralRequestMismatch)?;
        let deadline = now
            .checked_add(TOP_UP_SIGNING_WINDOW_SECONDS)
            .ok_or(SequencerStoreError::IntegerRange)?;
        let txid = unsigned.compute_txid().to_byte_array();
        transaction.execute(
            "INSERT INTO sequencer_top_ups(txid, pool_id, raw_transaction, sighash, leaf_script_hex, control_block_hex, collateral_sats, new_collateral_sats, miner_fee_sats, provider_inputs, signatures_needed, opened_at, deadline) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                txid.as_slice(),
                pool_id.as_slice(),
                serialize(&unsigned).as_slice(),
                sighash.as_slice(),
                leaf.script_hex.as_str(),
                leaf.control_block_hex.as_str(),
                to_i64(registration.collateral_sats)?,
                to_i64(new_collateral_sats)?,
                to_i64(miner_fee_sats)?,
                funding.len() as i64,
                stage.rules().threshold as i64,
                to_i64(now)?,
                to_i64(deadline)?
            ],
        )?;
        record_top_up_prevouts(&transaction, &unsigned, &prevouts)?;
        let opened =
            latest_top_up(&transaction, pool_id)?.ok_or(SequencerStoreError::TopUpNotOpen)?;
        transaction.commit()?;
        Ok(opened)
    }

    /// The pool's latest top-up, open or finished.
    pub fn top_up(&self, pool_id: PoolId) -> Result<Option<TopUpSigning>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        latest_top_up(&connection, pool_id)
    }

    /// Record one key holder's signature on the pool's open top-up. It must
    /// be a valid BIP340 signature by one of the pool's committee keys over
    /// the transaction's signature hash.
    pub fn submit_top_up_signature(
        &self,
        pool_id: PoolId,
        committee_key: [u8; 32],
        signature: [u8; 64],
    ) -> Result<TopUpSigning, SequencerStoreError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let open =
            open_top_up_row(&transaction, pool_id)?.ok_or(SequencerStoreError::TopUpNotOpen)?;
        let seated: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM sequencer_committee_seats WHERE pool_id=?1 AND committee_key=?2)",
            params![pool_id.as_slice(), committee_key.as_slice()],
            |row| row.get(0),
        )?;
        // The provider signs the collateral input too: the pool cannot be
        // spent by the key holders alone.
        let provider = pool_provider_key(&transaction, pool_id)?;
        let valid = (seated || committee_key == provider)
            && XOnlyPublicKey::from_slice(&committee_key)
                .ok()
                .zip(secp256k1::schnorr::Signature::from_slice(&signature).ok())
                .is_some_and(|(key, signature)| {
                    secp256k1::Secp256k1::verification_only()
                        .verify_schnorr(
                            &signature,
                            &secp256k1::Message::from_digest(open.sighash),
                            &key,
                        )
                        .is_ok()
                });
        if !valid {
            return Err(SequencerStoreError::InvalidTopUpSignature);
        }
        transaction.execute(
            "INSERT INTO sequencer_top_up_signatures(txid, committee_key, signature) VALUES(?1, ?2, ?3) ON CONFLICT(txid, committee_key) DO NOTHING",
            params![open.txid.as_slice(), committee_key.as_slice(), signature.as_slice()],
        )?;
        let updated = finish_top_up_if_signed(&transaction, pool_id)?;
        transaction.commit()?;
        Ok(updated)
    }

    /// Record the provider's witness for one of its own inputs of the pool's
    /// open top-up. `input_index` counts the transaction's inputs from zero,
    /// so the provider's are 1 and up. The witness is not checked here: the
    /// Bitcoin nodes reject the transaction if any of it is wrong, and until
    /// it is broadcast a witness can be sent again.
    pub fn submit_top_up_witness(
        &self,
        pool_id: PoolId,
        input_index: u32,
        witness: &[Vec<u8>],
    ) -> Result<TopUpSigning, SequencerStoreError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let open =
            open_top_up_row(&transaction, pool_id)?.ok_or(SequencerStoreError::TopUpNotOpen)?;
        let index = usize::try_from(input_index).unwrap_or(usize::MAX);
        if open.broadcast_at.is_some()
            || index == 0
            || index > open.provider_inputs
            || witness.is_empty()
            || witness.len() > 16
            || witness.iter().any(|item| item.len() > 520)
        {
            return Err(SequencerStoreError::InvalidTopUpWitness);
        }
        let encoded = serialize(&Witness::from_slice(witness));
        transaction.execute(
            "INSERT INTO sequencer_top_up_witnesses(txid, input_index, witness) VALUES(?1, ?2, ?3) ON CONFLICT(txid, input_index) DO UPDATE SET witness=excluded.witness",
            params![open.txid.as_slice(), i64::from(input_index), encoded.as_slice()],
        )?;
        let updated = finish_top_up_if_signed(&transaction, pool_id)?;
        transaction.commit()?;
        Ok(updated)
    }

    /// Fully signed top-ups that have not been handed to the Bitcoin nodes
    /// yet, as (pool, signed transaction).
    pub fn top_ups_to_broadcast(&self) -> Result<Vec<(PoolId, Vec<u8>)>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let mut statement = connection.prepare(
            "SELECT pool_id, signed_transaction FROM sequencer_top_ups WHERE closed=0 AND broadcast_at IS NULL AND signed_transaction IS NOT NULL ORDER BY opened_at",
        )?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(statement);
        let mut ready = Vec::new();
        for (pool, signed) in rows {
            let pool_id = fixed::<32>(&pool, "top-up pool")?;
            // A refund that is waiting on this collateral goes first: the
            // top-up is dropped instead of being broadcast.
            if refund_waits_on(&connection, pool_id)? {
                refund_must_wait_for_top_up(&connection, pool_id)?;
                continue;
            }
            ready.push((pool_id, signed));
        }
        Ok(ready)
    }

    /// Note that the pool's signed top-up was handed to the Bitcoin nodes.
    pub fn record_top_up_broadcast(
        &self,
        pool_id: PoolId,
        now: u64,
    ) -> Result<(), SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        connection.execute(
            "UPDATE sequencer_top_ups SET broadcast_at=?2 WHERE pool_id=?1 AND closed=0 AND signed_transaction IS NOT NULL AND broadcast_at IS NULL",
            params![pool_id.as_slice(), to_i64(now)?],
        )?;
        Ok(())
    }

    /// The Bitcoin nodes refused the pool's signed top-up. The provider's
    /// witnesses are dropped so that it can send correct ones; the key
    /// holders' signatures were verified when they arrived and are kept.
    pub fn reopen_refused_top_up(&self, pool_id: PoolId) -> Result<(), SequencerStoreError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(open) = open_top_up_row(&transaction, pool_id)? {
            if open.broadcast_at.is_none() {
                transaction.execute(
                    "DELETE FROM sequencer_top_up_witnesses WHERE txid=?1",
                    params![open.txid.as_slice()],
                )?;
                transaction.execute(
                    "UPDATE sequencer_top_ups SET signed_transaction=NULL WHERE txid=?1",
                    params![open.txid.as_slice()],
                )?;
            }
        }
        transaction.commit()?;
        Ok(())
    }

    /// Close top-ups that are finished with: those whose pool has since been
    /// succeeded, and those that ran out of time before being broadcast.
    /// Returns how many were closed.
    pub fn close_finished_top_ups(&self, now: u64) -> Result<usize, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let closed = connection.execute(
            "UPDATE sequencer_top_ups SET closed=1 WHERE closed=0 AND (
                 (broadcast_at IS NULL AND deadline < ?1)
                 OR EXISTS(SELECT 1 FROM sequencer_pool_successions WHERE predecessor_pool_id = sequencer_top_ups.pool_id)
             )",
            params![to_i64(now)?],
        )?;
        Ok(closed)
    }

    /// The feerate, in sat/vB, this sequencer pays for a collateral
    /// transaction now: twice the last reading, never below 1 or above the
    /// ceiling, and the ceiling when there is no reading.
    pub fn payout_feerate_sat_per_vb(
        &self,
        chain_genesis_hash: [u8; 32],
    ) -> Result<u64, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let observed: Option<i64> = connection
            .query_row(
                "SELECT feerate_sat_per_vb FROM chain_fee_observations WHERE genesis_hash = ?1",
                params![chain_genesis_hash.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(observed
            .map(positive)
            .transpose()?
            .map_or(FEE_CEILING_SAT_PER_VB, |rate| rate.saturating_mul(2))
            .clamp(1, FEE_CEILING_SAT_PER_VB))
    }
}

/// A refund needs the collateral this pool's top-up would move. A top-up
/// that is already with the Bitcoin nodes cannot be taken back, so the
/// refund waits for the successor pool; one that is not is dropped.
/// Returns true when the refund must wait.
pub(super) fn refund_must_wait_for_top_up(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<bool, SequencerStoreError> {
    if super::renewal::refund_must_wait_for_renewal(connection, pool_id)? {
        return Ok(true);
    }
    let Some(open) = open_top_up_row(connection, pool_id)? else {
        return Ok(false);
    };
    if open.broadcast_at.is_some() {
        return Ok(true);
    }
    connection.execute(
        "UPDATE sequencer_top_ups SET closed=1 WHERE txid=?1",
        params![open.txid.as_slice()],
    )?;
    Ok(false)
}

/// Put a top-up of a note-held pool out for signing: its smallest short
/// note that no live order holds, back to a full note, with the provider's
/// outputs paying the difference and the fee.
#[allow(clippy::too_many_arguments)]
fn open_note_top_up(
    transaction: &Connection,
    pool_id: PoolId,
    collateral_sats: u64,
    pool: &super::notes::PoolNotes,
    sequencer_key: &[u8; 32],
    funding: &[TopUpFunding],
    change_script_pubkey: Option<Vec<u8>>,
    miner_fee_sats: u64,
    minimum_output_sats: u64,
    now: u64,
) -> Result<TopUpSigning, SequencerStoreError> {
    use crate::note_refund::{ProviderInput, build_note_top_up};
    // A refund goes first: one move of the pool's collateral at a time.
    if refund_waits_on(transaction, pool_id)?
        || super::notes::unpaid_refund_on(transaction, pool_id)?
    {
        return Err(SequencerStoreError::TopUpWaitsForRefund);
    }
    if open_top_up_row(transaction, pool_id)?.is_some() {
        return Err(SequencerStoreError::TopUpAlreadyOpen);
    }
    if super::renewal::renewal_is_open(transaction, pool_id)? {
        return Err(SequencerStoreError::RenewalOpen);
    }
    if funding.is_empty()
        || funding
            .iter()
            .any(|input| !ScriptBuf::from_bytes(input.script_pubkey.clone()).is_witness_program())
    {
        return Err(SequencerStoreError::TopUpTransaction(
            StageUpError::InvalidRequest,
        ));
    }
    let free = super::notes::free_notes(transaction, pool, sequencer_key)?;
    let note = free
        .iter()
        .filter(|note| note.value_sats < pool.full_note_sats)
        .min_by_key(|note| (note.value_sats, note.outpoint))
        .copied()
        .ok_or(SequencerStoreError::TopUpTransaction(
            StageUpError::NothingAdded,
        ))?;
    let outpoint = |point: &PoolOutPointV1| OutPoint {
        txid: Txid::from_byte_array(point.txid),
        vout: point.vout,
    };
    let collateral_script = ScriptBuf::from_bytes(pool.script_pubkey.clone());
    // New full notes for those the pool lost to refunds, so that it holds
    // twenty again.
    let extra = absl_engine::committee::NOTES_PER_POOL.saturating_sub(pool.notes.len());
    let unsigned = build_note_top_up(
        note,
        extra,
        &funding
            .iter()
            .map(|input| ProviderInput {
                outpoint: outpoint(&input.outpoint),
                value_sats: input.value_sats,
            })
            .collect::<Vec<_>>(),
        pool.full_note_sats,
        &collateral_script,
        change_script_pubkey.map(ScriptBuf::from_bytes).as_ref(),
        miner_fee_sats,
        minimum_output_sats,
    )
    .map_err(|_| SequencerStoreError::TopUpTransaction(StageUpError::InsufficientFunds))?;
    let prevouts: Vec<TxOut> = unsigned
        .input
        .iter()
        .map(|input| {
            if input.previous_output == note.outpoint {
                return Some(TxOut {
                    value: Amount::from_sat(note.value_sats),
                    script_pubkey: collateral_script.clone(),
                });
            }
            funding
                .iter()
                .find(|candidate| outpoint(&candidate.outpoint) == input.previous_output)
                .map(|found| TxOut {
                    value: Amount::from_sat(found.value_sats),
                    script_pubkey: ScriptBuf::from_bytes(found.script_pubkey.clone()),
                })
        })
        .collect::<Option<_>>()
        .ok_or(SequencerStoreError::CollateralRequestMismatch)?;
    let sighash = script_spend_sighash(&unsigned, &prevouts, &pool.leaf)
        .ok_or(SequencerStoreError::CollateralRequestMismatch)?;
    let deadline = now
        .checked_add(TOP_UP_SIGNING_WINDOW_SECONDS)
        .ok_or(SequencerStoreError::IntegerRange)?;
    // The same top-up asked for again after it was dropped for a refund
    // replaces the dropped one: it never reached the Bitcoin nodes.
    let txid = unsigned.compute_txid().to_byte_array();
    let dropped: bool = transaction.query_row(
        "SELECT EXISTS(SELECT 1 FROM sequencer_top_ups WHERE txid=?1 AND closed=1 AND broadcast_at IS NULL)",
        params![txid.as_slice()],
        |row| row.get(0),
    )?;
    if dropped {
        for table in [
            "sequencer_top_up_signatures",
            "sequencer_top_up_witnesses",
            "sequencer_top_up_prevouts",
            "sequencer_top_ups",
        ] {
            transaction.execute(
                &format!("DELETE FROM {table} WHERE txid=?1"),
                params![txid.as_slice()],
            )?;
        }
    }
    let new_collateral_sats = (collateral_sats - note.value_sats)
        .checked_add(pool.full_note_sats * (1 + extra as u64))
        .ok_or(SequencerStoreError::IntegerRange)?;
    transaction.execute(
        "INSERT INTO sequencer_top_ups(txid, pool_id, raw_transaction, sighash, leaf_script_hex, control_block_hex, collateral_sats, new_collateral_sats, miner_fee_sats, provider_inputs, signatures_needed, opened_at, deadline) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            unsigned.compute_txid().to_byte_array().as_slice(),
            pool_id.as_slice(),
            serialize(&unsigned).as_slice(),
            sighash.as_slice(),
            pool.leaf.script_hex.as_str(),
            pool.leaf.control_block_hex.as_str(),
            to_i64(collateral_sats)?,
            to_i64(new_collateral_sats)?,
            to_i64(miner_fee_sats)?,
            funding.len() as i64,
            pool.threshold as i64,
            to_i64(now)?,
            to_i64(deadline)?
        ],
    )?;
    record_top_up_prevouts(transaction, &unsigned, &prevouts)?;
    latest_top_up(transaction, pool_id)?.ok_or(SequencerStoreError::TopUpNotOpen)
}

/// True when the pool has a top-up in progress.
pub(super) fn top_up_is_open(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<bool, SequencerStoreError> {
    Ok(open_top_up_row(connection, pool_id)?.is_some())
}

/// The pool's top-up that is still in progress, if any.
fn open_top_up_row(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<Option<TopUpSigning>, SequencerStoreError> {
    Ok(latest_top_up(connection, pool_id)?.filter(|top_up| !top_up.closed))
}

fn latest_top_up(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<Option<TopUpSigning>, SequencerStoreError> {
    type Row = (
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
        i64,
        i64,
        i64,
        i64,
        i64,
        i64,
        i64,
        Option<Vec<u8>>,
        Option<i64>,
        i64,
    );
    let row: Option<Row> = connection
        .query_row(
            "SELECT txid, raw_transaction, sighash, collateral_sats, new_collateral_sats, miner_fee_sats, provider_inputs, signatures_needed, opened_at, deadline, signed_transaction, broadcast_at, closed FROM sequencer_top_ups WHERE pool_id=?1 ORDER BY opened_at DESC, rowid DESC LIMIT 1",
            params![pool_id.as_slice()],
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
        txid,
        raw_transaction,
        sighash,
        collateral,
        new_collateral,
        fee,
        provider_inputs,
        needed,
        opened_at,
        deadline,
        signed_transaction,
        broadcast_at,
        closed,
    )) = row
    else {
        return Ok(None);
    };
    let txid = fixed::<32>(&txid, "top-up txid")?;
    let mut statement = connection.prepare(
        "SELECT committee_key, signature FROM sequencer_top_up_signatures WHERE txid=?1 ORDER BY committee_key",
    )?;
    let signatures = statement
        .query_map(params![txid.as_slice()], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .map(|(key, signature)| {
            Ok((
                fixed::<32>(&key, "top-up committee key")?,
                fixed::<64>(&signature, "top-up signature")?,
            ))
        })
        .collect::<Result<Vec<_>, SequencerStoreError>>()?;
    let mut statement = connection.prepare(
        "SELECT input_index FROM sequencer_top_up_witnesses WHERE txid=?1 ORDER BY input_index",
    )?;
    let witnesses_held = statement
        .query_map(params![txid.as_slice()], |row| row.get::<_, i64>(0))?
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .map(|index| u32::try_from(index).map_err(|_| SequencerStoreError::IntegerRange))
        .collect::<Result<Vec<_>, _>>()?;
    let mut statement = connection.prepare(
        "SELECT value_sats, script_pubkey FROM sequencer_top_up_prevouts WHERE txid=?1 ORDER BY input_index",
    )?;
    let prevouts = statement
        .query_map(params![txid.as_slice()], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .map(|(value, script)| Ok((positive(value)?, script)))
        .collect::<Result<Vec<_>, SequencerStoreError>>()?;
    Ok(Some(TopUpSigning {
        prevouts,
        pool_id,
        txid,
        raw_transaction,
        sighash: fixed::<32>(&sighash, "top-up sighash")?,
        collateral_sats: positive(collateral)?,
        new_collateral_sats: positive(new_collateral)?,
        miner_fee_sats: positive(fee)?,
        provider_inputs: usize::try_from(provider_inputs)
            .map_err(|_| SequencerStoreError::IntegerRange)?,
        signatures_needed: usize::try_from(needed)
            .map_err(|_| SequencerStoreError::IntegerRange)?,
        opened_at: positive(opened_at)?,
        deadline: positive(deadline)?,
        signatures,
        witnesses_held,
        signed_transaction,
        broadcast_at: broadcast_at.map(positive).transpose()?,
        closed: closed != 0,
    }))
}

/// Assemble the transaction once the committee's threshold and every one of
/// the provider's witnesses are held.
fn finish_top_up_if_signed(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<TopUpSigning, SequencerStoreError> {
    let open = open_top_up_row(connection, pool_id)?.ok_or(SequencerStoreError::TopUpNotOpen)?;
    let provider = pool_provider_key(connection, pool_id)?;
    let provider_signature = open
        .signatures
        .iter()
        .find(|(key, _)| *key == provider)
        .copied();
    let holders: Vec<_> = open
        .signatures
        .iter()
        .filter(|(key, _)| *key != provider)
        .take(open.signatures_needed)
        .copied()
        .collect();
    let Some(provider_signature) = provider_signature else {
        return Ok(open);
    };
    if open.signed_transaction.is_some()
        || holders.len() < open.signatures_needed
        || open.witnesses_held.len() != open.provider_inputs
    {
        return Ok(open);
    }
    let (leaf_script_hex, control_block_hex): (String, String) = connection.query_row(
        "SELECT leaf_script_hex, control_block_hex FROM sequencer_top_ups WHERE txid=?1",
        params![open.txid.as_slice()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let mut signed: Transaction = deserialize(&open.raw_transaction)
        .map_err(|_| SequencerStoreError::Corrupt("top-up transaction"))?;
    // The provider's signature and exactly the threshold of key holders.
    let mut used = vec![provider_signature];
    used.extend(holders);
    signed.input[0].witness = committee_spend_witness(
        &CompiledTaprootLeaf {
            depth: 0,
            script_hex: leaf_script_hex,
            tapleaf_hash: String::new(),
            control_block_hex,
        },
        &used,
    )
    .ok_or(SequencerStoreError::Corrupt("top-up leaf"))?;
    for index in 1..signed.input.len() {
        let encoded: Vec<u8> = connection.query_row(
            "SELECT witness FROM sequencer_top_up_witnesses WHERE txid=?1 AND input_index=?2",
            params![open.txid.as_slice(), index as i64],
            |row| row.get(0),
        )?;
        signed.input[index].witness =
            deserialize(&encoded).map_err(|_| SequencerStoreError::Corrupt("top-up witness"))?;
    }
    connection.execute(
        "UPDATE sequencer_top_ups SET signed_transaction=?2 WHERE txid=?1",
        params![open.txid.as_slice(), serialize(&signed).as_slice()],
    )?;
    open_top_up_row(connection, pool_id)?.ok_or(SequencerStoreError::TopUpNotOpen)
}

/// Keep what each input of a top-up spends, so signers can recompute its
/// signature hash.
fn record_top_up_prevouts(
    connection: &Connection,
    unsigned: &Transaction,
    prevouts: &[TxOut],
) -> Result<(), SequencerStoreError> {
    let txid = unsigned.compute_txid().to_byte_array();
    for (index, prevout) in prevouts.iter().enumerate() {
        connection.execute(
            "INSERT INTO sequencer_top_up_prevouts(txid, input_index, value_sats, script_pubkey) VALUES(?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING",
            params![
                txid.as_slice(),
                index as i64,
                to_i64(prevout.value.to_sat())?,
                prevout.script_pubkey.as_bytes()
            ],
        )?;
    }
    Ok(())
}
