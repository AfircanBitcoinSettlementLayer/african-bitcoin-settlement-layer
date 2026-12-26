//! Renewing a pool's notes.
//!
//! Each note has a door: about six months after it was made, the provider
//! (or its backup key) can take it alone (see
//! `bitcoin_script::C_PROVIDER_RECOVERY_CSV_DELAY_BLOCKS`). That door exists
//! for a provider whose key holders refuse to release its notes; it must
//! never open on a pool that is still running. So a running pool's notes are
//! renewed: about every four months ([`NOTE_RENEW_AFTER_BLOCKS`]) the
//! provider and the key holders sign one transaction that spends every free
//! note and makes the same notes again at the pool's script, which starts
//! each note's six months over. The miner fee comes out of the last note,
//! which comes back that much short; the provider may top it up.
//!
//! A note held by a live order is not renewed: its refund was signed in
//! advance and spends exactly that note. It is renewed once the order
//! closes. And a note older than about five months
//! ([`NOTE_NO_ORDERS_AFTER_BLOCKS`]) is not given to a new order, so no open
//! order can be backed by a note whose door is about to open.

use miniscript::bitcoin::{
    Amount, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    absolute::LockTime,
    consensus::{deserialize, encode::serialize},
    hashes::Hash,
    transaction::Version,
};

use super::*;
use crate::bitcoin_script::C_PROVIDER_RECOVERY_CSV_DELAY_BLOCKS;
use crate::note_refund::{
    NOTE_DUST_SATS, Note, assemble_note_refund, note_refund_sighashes, note_refund_vbytes,
};

/// A note is due for renewal about four months after it was made.
pub const NOTE_RENEW_AFTER_BLOCKS: u32 = 17_520;
/// A note about five months old is no longer given to new orders.
pub const NOTE_NO_ORDERS_AFTER_BLOCKS: u32 = 21_900;
/// Each extra note output adds this many vbytes to the transaction.
const NOTE_OUTPUT_VBYTES: u64 = 43;

/// One note of a pool and how old it is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NoteAge {
    pub note: Note,
    /// The block the note was confirmed in, where known.
    pub made_at_height: Option<u32>,
    /// A live order holds it: it cannot be renewed now.
    pub held: bool,
}

/// How old a pool's notes are, against the chain tip the daemon last read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NoteAges {
    pub pool_id: PoolId,
    pub tip_height: Option<u32>,
    pub notes: Vec<NoteAge>,
}

impl NoteAges {
    /// The block of the oldest note, where known.
    #[must_use]
    pub fn oldest_height(&self) -> Option<u32> {
        self.notes.iter().filter_map(|age| age.made_at_height).min()
    }

    /// The height from which the oldest note is due for renewal.
    #[must_use]
    pub fn renew_from_height(&self) -> Option<u32> {
        self.oldest_height()
            .map(|height| height.saturating_add(NOTE_RENEW_AFTER_BLOCKS))
    }

    /// The height from which the oldest note backs no new order.
    #[must_use]
    pub fn no_orders_from_height(&self) -> Option<u32> {
        self.oldest_height()
            .map(|height| height.saturating_add(NOTE_NO_ORDERS_AFTER_BLOCKS))
    }

    /// The height at which the provider alone could take the oldest note.
    #[must_use]
    pub fn door_opens_height(&self) -> Option<u32> {
        self.oldest_height()
            .map(|height| height.saturating_add(u32::from(C_PROVIDER_RECOVERY_CSV_DELAY_BLOCKS)))
    }

    /// True once the oldest note is due for renewal.
    #[must_use]
    pub fn due(&self) -> bool {
        matches!((self.tip_height, self.renew_from_height()), (Some(tip), Some(from)) if tip >= from)
    }
}

/// The renewal transaction of a pool, out for signing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NoteRenewal {
    pub pool_id: PoolId,
    pub raw_transaction: Vec<u8>,
    pub txid: [u8; 32],
    /// One message per input: every note being renewed.
    pub sighashes: Vec<[u8; 32]>,
    pub renewed_notes: usize,
    pub renewed_sats: u64,
    pub miner_fee_sats: u64,
    pub signatures_needed: usize,
    pub provider_signed: bool,
    pub signers: Vec<[u8; 32]>,
    pub complete: bool,
    pub signed_transaction: Option<Vec<u8>>,
    pub broadcast_at: Option<u64>,
}

/// Record the block each of `outpoints` was confirmed in. A note already
/// recorded keeps its height. Where the verifier gave no per-note heights,
/// `fallback` is used.
pub(super) fn record_note_heights(
    connection: &Connection,
    outpoints: &[absl_protocol::pool_registration::PoolOutPointV1],
    heights: &[u32],
    fallback: u32,
) -> Result<(), SequencerStoreError> {
    for (index, outpoint) in outpoints.iter().enumerate() {
        let height = heights.get(index).copied().unwrap_or(fallback);
        connection.execute(
            "INSERT INTO sequencer_note_heights(txid, vout, height) VALUES(?1, ?2, ?3) ON CONFLICT DO NOTHING",
            params![
                outpoint.txid.as_slice(),
                i64::from(outpoint.vout),
                i64::from(height)
            ],
        )?;
    }
    Ok(())
}

fn note_height(connection: &Connection, note: &Note) -> Result<Option<u32>, SequencerStoreError> {
    connection
        .query_row(
            "SELECT height FROM sequencer_note_heights WHERE txid=?1 AND vout=?2",
            params![
                note.outpoint.txid.to_byte_array().as_slice(),
                i64::from(note.outpoint.vout)
            ],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
        .map(|height| u32::try_from(height).map_err(|_| SequencerStoreError::IntegerRange))
        .transpose()
}

pub(super) fn chain_tip(connection: &Connection) -> Result<Option<u32>, SequencerStoreError> {
    connection
        .query_row(
            "SELECT height FROM sequencer_chain_tip WHERE id=1",
            [],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
        .map(|height| u32::try_from(height).map_err(|_| SequencerStoreError::IntegerRange))
        .transpose()
}

/// Drop from `free` every note too old to back a new order.
pub(super) fn keep_young_notes(
    connection: &Connection,
    free: &mut Vec<Note>,
) -> Result<(), SequencerStoreError> {
    let Some(tip) = chain_tip(connection)? else {
        return Ok(());
    };
    let mut kept = Vec::with_capacity(free.len());
    for note in free.drain(..) {
        let young = note_height(connection, &note)?
            .is_none_or(|height| tip < height.saturating_add(NOTE_NO_ORDERS_AFTER_BLOCKS));
        if young {
            kept.push(note);
        }
    }
    *free = kept;
    Ok(())
}

/// The renewal of the pool that holds the collateral of `pool_id`, if one
/// is out and its pool has not been succeeded yet.
pub(super) fn renewal_of(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<Option<NoteRenewal>, SequencerStoreError> {
    let head = collateral_head(connection, pool_id)?;
    #[allow(clippy::type_complexity)]
    let row: Option<(Vec<u8>, Vec<u8>, i64, i64, i64, Option<i64>)> = connection
        .query_row(
            "SELECT raw_transaction, sighashes, renewed_sats, miner_fee_sats, signatures_needed, broadcast_at FROM sequencer_note_renewals WHERE pool_id=?1",
            params![head.as_slice()],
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
    let Some((raw, sighashes, renewed, fee, needed, broadcast_at)) = row else {
        return Ok(None);
    };
    let transaction: Transaction =
        deserialize(&raw).map_err(|_| SequencerStoreError::Corrupt("note renewal"))?;
    let txid = transaction.compute_txid().to_byte_array();
    let sighashes: Vec<[u8; 32]> = sighashes
        .chunks(32)
        .map(|chunk| fixed::<32>(chunk, "renewal sighash"))
        .collect::<Result<_, _>>()?;
    // Signatures are kept by transaction, in the same table as an exit's.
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
                    .map(|chunk| fixed::<64>(chunk, "renewal signature"))
                    .collect::<Result<Vec<_>, _>>()?,
            ))
        })
        .collect::<Result<_, SequencerStoreError>>()?;
    drop(statement);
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
        let pool =
            notes::pool_notes(connection, head)?.ok_or(SequencerStoreError::PoolNotHeldAsNotes)?;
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
        assemble_note_refund(&transaction, &pool.leaf, &per_input).map(|tx| serialize(&tx))
    } else {
        None
    };
    Ok(Some(NoteRenewal {
        pool_id: head,
        txid,
        renewed_notes: transaction.input.len(),
        sighashes,
        renewed_sats: positive(renewed)?,
        miner_fee_sats: positive(fee)?,
        signatures_needed: needed,
        provider_signed,
        signers: signed.iter().map(|(key, _)| *key).collect(),
        complete,
        signed_transaction,
        broadcast_at: broadcast_at.map(positive).transpose()?,
        raw_transaction: raw,
    }))
}

pub(super) fn renewal_is_open(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<bool, SequencerStoreError> {
    Ok(renewal_of(connection, pool_id)?.is_some())
}

/// A refund goes before a renewal: a renewal not yet with the nodes is
/// dropped (the provider can ask again later); one already with the nodes
/// makes the refund wait until its successor is registered.
pub(super) fn refund_must_wait_for_renewal(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<bool, SequencerStoreError> {
    let Some(renewal) = renewal_of(connection, pool_id)? else {
        return Ok(false);
    };
    if renewal.broadcast_at.is_some() {
        return Ok(true);
    }
    connection.execute(
        "DELETE FROM sequencer_note_renewals WHERE pool_id=?1",
        params![renewal.pool_id.as_slice()],
    )?;
    Ok(false)
}

impl SqliteSequencerStore {
    /// The daemon records the chain tip both nodes agree on, so the store
    /// knows how old each note is.
    pub fn record_chain_tip(&self, height: u32) -> Result<(), SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        connection.execute(
            "INSERT INTO sequencer_chain_tip(id, height) VALUES(1, ?1) ON CONFLICT(id) DO UPDATE SET height=excluded.height WHERE excluded.height > height",
            params![i64::from(height)],
        )?;
        Ok(())
    }

    /// How old the notes of the pool holding `pool_id`'s collateral are.
    pub fn note_ages(&self, pool_id: PoolId) -> Result<Option<NoteAges>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let head = collateral_head(&connection, pool_id)?;
        let Some(pool) = notes::pool_notes(&connection, head)? else {
            return Ok(None);
        };
        let free = notes::free_notes(&connection, &pool, &self.sequencer_key)?;
        let notes = pool
            .notes
            .iter()
            .map(|note| {
                Ok(NoteAge {
                    note: *note,
                    made_at_height: note_height(&connection, note)?,
                    held: !free.contains(note),
                })
            })
            .collect::<Result<_, SequencerStoreError>>()?;
        Ok(Some(NoteAges {
            pool_id: head,
            tip_height: chain_tip(&connection)?,
            notes,
        }))
    }

    /// The renewal out for signing, if any.
    pub fn note_renewal(
        &self,
        pool_id: PoolId,
    ) -> Result<Option<NoteRenewal>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        renewal_of(&connection, pool_id)
    }

    /// Put out for signing the transaction that renews every free note of
    /// the pool: the same notes again at the pool's script, the miner fee at
    /// `feerate` taken from the last one. Refused while a refund is decided
    /// or unpaid, a top-up is open, or the provider is leaving. Asking again
    /// returns the same transaction.
    pub fn open_note_renewal(
        &self,
        pool_id: PoolId,
        feerate: u64,
        now: u64,
    ) -> Result<NoteRenewal, SequencerStoreError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let renewal = open_note_renewal_in(&transaction, &self.sequencer_key, pool_id, feerate, now)?;
        transaction.commit()?;
        Ok(renewal)
    }

    /// The provider or a key holder signs every input of the renewal.
    pub fn submit_renewal_signatures(
        &self,
        pool_id: PoolId,
        signer_key: [u8; 32],
        signatures: &[[u8; 64]],
    ) -> Result<NoteRenewal, SequencerStoreError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let renewal =
            renewal_of(&transaction, pool_id)?.ok_or(SequencerStoreError::RenewalNotOpen)?;
        let head = renewal.pool_id;
        let seated: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM sequencer_committee_seats WHERE pool_id=?1 AND committee_key=?2)",
            params![head.as_slice(), signer_key.as_slice()],
            |row| row.get(0),
        )?;
        let provider = pool_provider_key(&transaction, head)?;
        let key = XOnlyPublicKey::from_slice(&signer_key)
            .map_err(|_| SequencerStoreError::InvalidRenewal)?;
        let secp = secp256k1::Secp256k1::verification_only();
        let valid = (seated || signer_key == provider)
            && signatures.len() == renewal.sighashes.len()
            && renewal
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
            return Err(SequencerStoreError::InvalidRenewal);
        }
        transaction.execute(
            "INSERT INTO sequencer_exit_signatures(txid, signer_key, signatures) VALUES(?1, ?2, ?3) ON CONFLICT(txid, signer_key) DO NOTHING",
            params![
                renewal.txid.as_slice(),
                signer_key.as_slice(),
                signatures.concat().as_slice()
            ],
        )?;
        let renewal =
            renewal_of(&transaction, head)?.ok_or(SequencerStoreError::Corrupt("renewal"))?;
        transaction.commit()?;
        Ok(renewal)
    }

    /// Fully signed renewals whose pool has not been succeeded yet, as
    /// (pool, transaction).
    pub fn renewals_to_broadcast(&self) -> Result<Vec<(PoolId, Vec<u8>)>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let mut statement = connection.prepare(
            "SELECT pool_id FROM sequencer_note_renewals WHERE pool_id NOT IN (SELECT predecessor_pool_id FROM sequencer_pool_successions)",
        )?;
        let pools = statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(statement);
        let mut ready = Vec::new();
        for pool in pools {
            let pool = fixed::<32>(&pool, "pool id")?;
            // A refund decided on this collateral goes first: a renewal not
            // yet with the nodes is dropped.
            if refund_waits_on(&connection, pool)? {
                refund_must_wait_for_renewal(&connection, pool)?;
                continue;
            }
            if let Some(NoteRenewal {
                signed_transaction: Some(signed),
                ..
            }) = renewal_of(&connection, pool)?
            {
                ready.push((pool, signed));
            }
        }
        Ok(ready)
    }

    /// Record that the renewal is with the nodes.
    pub fn record_renewal_broadcast(
        &self,
        pool_id: PoolId,
        now: u64,
    ) -> Result<(), SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        connection.execute(
            "UPDATE sequencer_note_renewals SET broadcast_at=?2 WHERE pool_id=?1 AND broadcast_at IS NULL",
            params![pool_id.as_slice(), to_i64(now)?],
        )?;
        Ok(())
    }
}

/// [`SqliteSequencerStore::open_note_renewal`] inside a database
/// transaction the caller commits.
pub(super) fn open_note_renewal_in(
    transaction: &rusqlite::Transaction<'_>,
    sequencer_key: &[u8; 32],
    pool_id: PoolId,
    feerate: u64,
    now: u64,
) -> Result<NoteRenewal, SequencerStoreError> {
    super::faults::refuse_if_handed_over(&transaction, pool_id, sequencer_key)?;
    if super::carry::adopted_here(&transaction, pool_id)? {
        return Err(SequencerStoreError::PoolHandedOver);
    }
    if let Some(open) = renewal_of(transaction, pool_id)? {
        return Ok(open);
    }
    let head = collateral_head(&transaction, pool_id)?;
    let pool = notes::pool_notes(&transaction, head)?
        .ok_or(SequencerStoreError::PoolNotHeldAsNotes)?;
    if exit::exit_of(&transaction, head)?.is_some()
        || refund_waits_on(&transaction, head)?
        || notes::unpaid_refund_on(&transaction, head)?
        || top_up::top_up_is_open(&transaction, head)?
    {
        return Err(SequencerStoreError::RenewalBlocked);
    }
    if feerate == 0 {
        return Err(SequencerStoreError::InvalidRenewal);
    }
    let mut renewing = notes::free_notes(&transaction, &pool, sequencer_key)?;
    renewing.sort();
    if renewing.is_empty() {
        return Err(SequencerStoreError::InvalidRenewal);
    }
    let vbytes = note_refund_vbytes(pool.key_holders, pool.threshold, renewing.len(), 34)
        .checked_add(NOTE_OUTPUT_VBYTES * (renewing.len() as u64 - 1))
        .ok_or(SequencerStoreError::IntegerRange)?;
    let fee = vbytes
        .checked_mul(feerate)
        .ok_or(SequencerStoreError::IntegerRange)?;
    let last = renewing.last().map_or(0, |note| note.value_sats);
    let last_after_fee = last
        .checked_sub(fee)
        .filter(|value| *value >= NOTE_DUST_SATS)
        .ok_or(SequencerStoreError::InvalidRenewal)?;
    let script = ScriptBuf::from_bytes(pool.script_pubkey.clone());
    let count = renewing.len();
    let unsigned = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: renewing
            .iter()
            .map(|note| TxIn {
                previous_output: note.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: renewing
            .iter()
            .enumerate()
            .map(|(index, note)| TxOut {
                value: Amount::from_sat(if index + 1 == count {
                    last_after_fee
                } else {
                    note.value_sats
                }),
                script_pubkey: script.clone(),
            })
            .collect(),
    };
    let renewed: u64 = renewing.iter().map(|note| note.value_sats).sum::<u64>() - fee;
    let sighashes = note_refund_sighashes(&unsigned, &renewing, &script, &pool.leaf)
        .map_err(|_| SequencerStoreError::InvalidRenewal)?;
    transaction.execute(
        "INSERT INTO sequencer_note_renewals(pool_id, txid, raw_transaction, sighashes, renewed_sats, miner_fee_sats, signatures_needed, opened_at) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            head.as_slice(),
            unsigned.compute_txid().to_byte_array().as_slice(),
            serialize(&unsigned).as_slice(),
            sighashes.concat().as_slice(),
            to_i64(renewed)?,
            to_i64(fee)?,
            pool.threshold as i64,
            to_i64(now)?
        ],
    )?;
    let renewal =
        renewal_of(&transaction, head)?.ok_or(SequencerStoreError::Corrupt("renewal"))?;
    Ok(renewal)
}
