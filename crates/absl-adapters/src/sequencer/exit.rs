//! A provider leaving the network.
//!
//! The provider asks to exit. From then on its pool takes no new orders. For
//! three weeks any payer with a problem can still appeal. When the window
//! has passed and nothing is open (no order paid or appealed, no refund
//! waiting or unpaid, no top-up out), the provider and the key holders sign
//! one transaction that sends every note of the pool to the provider.
//!
//! If the key holders refuse, the provider does not need them: each note has
//! a path for the provider alone about six months after it was made (see
//! `bitcoin_script::C_PROVIDER_RECOVERY_CSV_DELAY_BLOCKS`).

use miniscript::bitcoin::{
    Amount, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    absolute::LockTime,
    consensus::{deserialize, encode::serialize},
    hashes::Hash,
    transaction::Version,
};

use super::*;
use crate::note_refund::{Note, assemble_note_refund, note_refund_sighashes, note_refund_vbytes};

/// How long payers can still appeal after a provider asks to exit: three
/// weeks.
pub const EXIT_APPEAL_WINDOW_SECONDS: u64 = 21 * 24 * 60 * 60;

/// Where a provider's exit stands.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExitStatus {
    /// The pool that holds the provider's notes now.
    pub pool_id: PoolId,
    pub requested_at: u64,
    /// Not before this can the notes be released.
    pub release_after: u64,
    /// The release, once put out for signing.
    pub release: Option<ExitRelease>,
}

/// The transaction that sends the pool's notes back to the provider.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExitRelease {
    pub raw_transaction: Vec<u8>,
    pub txid: [u8; 32],
    /// One message per input: every note of the pool.
    pub sighashes: Vec<[u8; 32]>,
    pub released_sats: u64,
    pub miner_fee_sats: u64,
    pub signatures_needed: usize,
    pub provider_signed: bool,
    /// Keys that have signed every input.
    pub signers: Vec<[u8; 32]>,
    pub complete: bool,
    pub signed_transaction: Option<Vec<u8>>,
    pub broadcast_at: Option<u64>,
    pub released_at: Option<u64>,
}

/// The exit of the pool chain `pool_id` belongs to, if one was asked for.
pub(super) fn exit_of(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<Option<ExitStatus>, SequencerStoreError> {
    let head = collateral_head(connection, pool_id)?;
    #[allow(clippy::type_complexity)]
    let row: Option<(i64, i64, Option<Vec<u8>>, Option<Vec<u8>>, Option<i64>, Option<i64>, Option<i64>, Option<i64>, Option<i64>)> = connection
        .query_row(
            "SELECT requested_at, release_after, raw_transaction, sighashes, released_sats, miner_fee_sats, signatures_needed, broadcast_at, released_at FROM sequencer_pool_exits WHERE pool_id=?1",
            params![head.as_slice()],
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
    let Some((
        requested_at,
        release_after,
        raw,
        sighashes,
        released,
        fee,
        needed,
        broadcast_at,
        released_at,
    )) = row
    else {
        return Ok(None);
    };
    let release = match (raw, sighashes, released, fee, needed) {
        (Some(raw), Some(sighashes), Some(released), Some(fee), Some(needed)) => {
            let transaction: Transaction =
                deserialize(&raw).map_err(|_| SequencerStoreError::Corrupt("exit release"))?;
            let txid = transaction.compute_txid().to_byte_array();
            let sighashes: Vec<[u8; 32]> = sighashes
                .chunks(32)
                .map(|chunk| fixed::<32>(chunk, "exit sighash"))
                .collect::<Result<_, _>>()?;
            let mut statement = connection.prepare(
                "SELECT signer_key, signatures FROM sequencer_exit_signatures WHERE txid=?1 ORDER BY signer_key",
            )?;
            let signed: Vec<([u8; 32], Vec<[u8; 64]>)> = statement
                .query_map(params![txid.as_slice()], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                })?
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .map(|(key, signatures)| {
                    Ok((
                        fixed::<32>(&key, "signer key")?,
                        signatures
                            .chunks(64)
                            .map(|chunk| fixed::<64>(chunk, "exit signature"))
                            .collect::<Result<Vec<_>, _>>()?,
                    ))
                })
                .collect::<Result<_, SequencerStoreError>>()?;
            let provider = pool_provider_key(connection, head)?;
            let needed = usize::try_from(needed).map_err(|_| SequencerStoreError::IntegerRange)?;
            let provider_signed = signed.iter().any(|(key, _)| *key == provider);
            let holders: Vec<&([u8; 32], Vec<[u8; 64]>)> = signed
                .iter()
                .filter(|(key, _)| *key != provider)
                .take(needed)
                .collect();
            let complete = provider_signed && holders.len() >= needed;
            let signed_transaction = if complete {
                let pool = notes::pool_notes(connection, head)?
                    .ok_or(SequencerStoreError::PoolNotHeldAsNotes)?;
                let signers: Vec<&([u8; 32], Vec<[u8; 64]>)> = signed
                    .iter()
                    .filter(|(key, _)| *key == provider)
                    .chain(holders.iter().copied())
                    .collect();
                let per_input: Vec<Vec<([u8; 32], [u8; 64])>> = (0..sighashes.len())
                    .map(|index| {
                        signers
                            .iter()
                            .filter_map(|(key, signatures)| Some((*key, *signatures.get(index)?)))
                            .collect()
                    })
                    .collect();
                match super::pool_move::move_of(connection, head)?
                    .filter(|found| found.txid == txid)
                {
                    // A move: the notes' witnesses, then the provider's own
                    // for its coins, once it has sent them all.
                    Some(found) => super::pool_move::move_witnesses(connection, &found)?
                        .and_then(|witnesses| {
                            let mut signed = transaction.clone();
                            for (input, signatures) in signed.input.iter_mut().zip(&per_input) {
                                input.witness =
                                    crate::bitcoin_tx::committee_spend_witness(&pool.leaf, signatures)?;
                            }
                            for (index, witness) in witnesses {
                                signed.input.get_mut(index)?.witness = witness;
                            }
                            Some(serialize(&signed))
                        }),
                    None => assemble_note_refund(&transaction, &pool.leaf, &per_input)
                        .map(|tx| serialize(&tx)),
                }
            } else {
                None
            };
            Some(ExitRelease {
                txid,
                sighashes,
                released_sats: positive(released)?,
                miner_fee_sats: positive(fee)?,
                signatures_needed: needed,
                provider_signed,
                signers: signed.iter().map(|(key, _)| *key).collect(),
                complete,
                signed_transaction,
                broadcast_at: broadcast_at.map(positive).transpose()?,
                released_at: released_at.map(positive).transpose()?,
                raw_transaction: raw,
            })
        }
        _ => None,
    };
    Ok(Some(ExitStatus {
        pool_id: head,
        requested_at: positive(requested_at)?,
        release_after: positive(release_after)?,
        release,
    }))
}

/// True when anything in the pool chain still needs the collateral: an
/// order paid, appealed, or open with an invoice shown to its payer; a
/// refund decided and not yet paid; or a top-up out for signing.
pub(super) fn anything_open(
    connection: &Connection,
    head: PoolId,
    sequencer_key: &[u8; 32],
) -> Result<bool, SequencerStoreError> {
    let mut pool = Some(head);
    let mut steps = 0;
    while let Some(current) = pool {
        for (summary, order_id) in pool_order_summaries(connection, current, sequencer_key)?
            .into_iter()
            .zip(order_ids(connection, current)?)
        {
            let live = match summary.phase {
                OrderPhase::Paid | OrderPhase::Appealed => true,
                // An accepted order whose payer was never shown an invoice
                // was never paid, so it holds nothing.
                OrderPhase::Open => connection.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sequencer_order_relay WHERE pool_id=?1 AND order_id=?2 AND delivered_at IS NOT NULL)",
                    params![current.as_slice(), order_id.as_slice()],
                    |row| row.get(0),
                )?,
                _ => false,
            };
            if live {
                return Ok(true);
            }
        }
        let earlier: Option<Vec<u8>> = connection
            .query_row(
                "SELECT predecessor_pool_id FROM sequencer_pool_successions WHERE successor_pool_id=?1",
                params![current.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        pool = earlier
            .map(|bytes| fixed::<32>(&bytes, "pool id"))
            .transpose()?;
        steps += 1;
        if steps > 10_000 {
            return Err(SequencerStoreError::Corrupt("pool succession chain"));
        }
    }
    Ok(refund_waits_on(connection, head)?
        || notes::unpaid_refund_on(connection, head)?
        || super::top_up::top_up_is_open(connection, head)?
        || super::renewal::renewal_is_open(connection, head)?)
}

impl SqliteSequencerStore {
    /// The provider asks to leave. From now on the pool takes no new orders;
    /// its notes can be released once `window_seconds` (three weeks:
    /// [`EXIT_APPEAL_WINDOW_SECONDS`]) have passed and nothing is open.
    /// Asking again changes nothing.
    pub fn request_exit(
        &self,
        pool_id: PoolId,
        window_seconds: u64,
        now: u64,
    ) -> Result<ExitStatus, SequencerStoreError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        super::faults::refuse_if_handed_over(&transaction, pool_id, &self.sequencer_key)?;
        let head = collateral_head(&transaction, pool_id)?;
        if notes::pool_notes(&transaction, head)?.is_none() {
            return Err(SequencerStoreError::PoolNotHeldAsNotes);
        }
        if exit_of(&transaction, head)?.is_none() {
            let release_after = now
                .checked_add(window_seconds)
                .ok_or(SequencerStoreError::IntegerRange)?;
            transaction.execute(
                "INSERT INTO sequencer_pool_exits(pool_id, requested_at, release_after) VALUES(?1, ?2, ?3)",
                params![head.as_slice(), to_i64(now)?, to_i64(release_after)?],
            )?;
        }
        let status = exit_of(&transaction, head)?.ok_or(SequencerStoreError::Corrupt("exit"))?;
        transaction.commit()?;
        Ok(status)
    }

    /// Where the exit of the pool chain `pool_id` belongs to stands.
    pub fn exit_status(&self, pool_id: PoolId) -> Result<Option<ExitStatus>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        exit_of(&connection, pool_id)
    }

    /// Put out for signing the transaction that sends every note of the
    /// exiting pool to `payout_script`, the miner fee at `feerate` coming out
    /// of the notes. Refused before the window has passed or while anything
    /// is open. Asking again returns the same transaction.
    pub fn open_exit_release(
        &self,
        pool_id: PoolId,
        payout_script: &[u8],
        feerate: u64,
        now: u64,
    ) -> Result<ExitStatus, SequencerStoreError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let status =
            open_exit_release_in(&transaction, &self.sequencer_key, pool_id, payout_script, feerate, now)?;
        transaction.commit()?;
        Ok(status)
    }

    /// The provider or a key holder signs every input of the release.
    pub fn submit_exit_signatures(
        &self,
        pool_id: PoolId,
        signer_key: [u8; 32],
        signatures: &[[u8; 64]],
    ) -> Result<ExitStatus, SequencerStoreError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let status =
            exit_of(&transaction, pool_id)?.ok_or(SequencerStoreError::ExitNotRequested)?;
        let release = status
            .release
            .clone()
            .ok_or(SequencerStoreError::ExitWindowOpen)?;
        let head = status.pool_id;
        let seated: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM sequencer_committee_seats WHERE pool_id=?1 AND committee_key=?2)",
            params![head.as_slice(), signer_key.as_slice()],
            |row| row.get(0),
        )?;
        let provider = pool_provider_key(&transaction, head)?;
        let key = XOnlyPublicKey::from_slice(&signer_key)
            .map_err(|_| SequencerStoreError::InvalidExitRelease)?;
        let secp = secp256k1::Secp256k1::verification_only();
        let valid = (seated || signer_key == provider)
            && signatures.len() == release.sighashes.len()
            && release
                .sighashes
                .iter()
                .zip(signatures)
                .all(|(sighash, signature)| {
                    secp256k1::schnorr::Signature::from_slice(signature)
                        .ok()
                        .is_some_and(|signature| {
                            secp.verify_schnorr(
                                &signature,
                                &secp256k1::Message::from_digest(*sighash),
                                &key,
                            )
                            .is_ok()
                        })
                });
        if !valid {
            return Err(SequencerStoreError::InvalidExitRelease);
        }
        transaction.execute(
            "INSERT INTO sequencer_exit_signatures(txid, signer_key, signatures) VALUES(?1, ?2, ?3) ON CONFLICT(txid, signer_key) DO NOTHING",
            params![
                release.txid.as_slice(),
                signer_key.as_slice(),
                signatures.concat().as_slice()
            ],
        )?;
        let status = exit_of(&transaction, head)?.ok_or(SequencerStoreError::Corrupt("exit"))?;
        transaction.commit()?;
        Ok(status)
    }

    /// Fully signed releases not yet with the nodes, as (pool, transaction).
    pub fn exit_releases_to_broadcast(
        &self,
    ) -> Result<Vec<(PoolId, Vec<u8>)>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let mut statement = connection
            .prepare("SELECT pool_id FROM sequencer_pool_exits WHERE raw_transaction IS NOT NULL AND released_at IS NULL")?;
        let pools = statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(statement);
        let mut ready = Vec::new();
        for pool in pools {
            let pool = fixed::<32>(&pool, "pool id")?;
            if let Some(ExitStatus {
                release:
                    Some(ExitRelease {
                        signed_transaction: Some(signed),
                        ..
                    }),
                ..
            }) = exit_of(&connection, pool)?
            {
                ready.push((pool, signed));
            }
        }
        Ok(ready)
    }

    /// Record that the release is with the nodes, and once it is deep
    /// enough, that the provider has left: the pool is halted for good.
    pub fn record_exit_release(
        &self,
        pool_id: PoolId,
        confirmations: u32,
        needed: u32,
        now: u64,
    ) -> Result<bool, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let head = collateral_head(&connection, pool_id)?;
        connection.execute(
            "UPDATE sequencer_pool_exits SET broadcast_at=?2 WHERE pool_id=?1 AND broadcast_at IS NULL",
            params![head.as_slice(), to_i64(now)?],
        )?;
        if confirmations < needed {
            return Ok(false);
        }
        let changed = connection.execute(
            "UPDATE sequencer_pool_exits SET released_at=?2 WHERE pool_id=?1 AND released_at IS NULL",
            params![head.as_slice(), to_i64(now)?],
        )?;
        Ok(changed > 0)
    }
}

/// [`SqliteSequencerStore::open_exit_release`] inside a database
/// transaction the caller commits.
pub(super) fn open_exit_release_in(
    transaction: &rusqlite::Transaction<'_>,
    sequencer_key: &[u8; 32],
    pool_id: PoolId,
    payout_script: &[u8],
    feerate: u64,
    now: u64,
) -> Result<ExitStatus, SequencerStoreError> {
    super::faults::refuse_if_handed_over(&transaction, pool_id, sequencer_key)?;
    let status =
        exit_of(&transaction, pool_id)?.ok_or(SequencerStoreError::ExitNotRequested)?;
    if status.release.is_some() {
        return Ok(status);
    }
    if now < status.release_after {
        return Err(SequencerStoreError::ExitWindowOpen);
    }
    let head = status.pool_id;
    if anything_open(&transaction, head, sequencer_key)? {
        return Err(SequencerStoreError::ExitBlockedByOpenItems);
    }
    let pool = notes::pool_notes(&transaction, head)?
        .ok_or(SequencerStoreError::PoolNotHeldAsNotes)?;
    if payout_script.is_empty() || payout_script.len() > 34 || feerate == 0 {
        return Err(SequencerStoreError::InvalidExitRelease);
    }
    let mut notes: Vec<Note> = pool.notes.clone();
    notes.sort();
    let total: u64 = notes.iter().map(|note| note.value_sats).sum();
    let fee = note_refund_vbytes(
        pool.key_holders,
        pool.threshold,
        notes.len(),
        payout_script.len(),
    )
    .checked_mul(feerate)
    .ok_or(SequencerStoreError::IntegerRange)?;
    let released = total
        .checked_sub(fee)
        .filter(|value| *value >= crate::note_refund::NOTE_DUST_SATS)
        .ok_or(SequencerStoreError::InvalidExitRelease)?;
    let unsigned = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: notes
            .iter()
            .map(|note| TxIn {
                previous_output: note.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![TxOut {
            value: Amount::from_sat(released),
            script_pubkey: ScriptBuf::from_bytes(payout_script.to_vec()),
        }],
    };
    let sighashes = note_refund_sighashes(
        &unsigned,
        &notes,
        &ScriptBuf::from_bytes(pool.script_pubkey.clone()),
        &pool.leaf,
    )
    .map_err(|_| SequencerStoreError::InvalidExitRelease)?;
    transaction.execute(
        "UPDATE sequencer_pool_exits SET raw_transaction=?2, sighashes=?3, released_sats=?4, miner_fee_sats=?5, signatures_needed=?6, opened_at=?7 WHERE pool_id=?1",
        params![
            head.as_slice(),
            serialize(&unsigned).as_slice(),
            sighashes.concat().as_slice(),
            to_i64(released)?,
            to_i64(fee)?,
            pool.threshold as i64,
            to_i64(now)?
        ],
    )?;
    let status = exit_of(&transaction, head)?.ok_or(SequencerStoreError::Corrupt("exit"))?;
    Ok(status)
}
