//! Blocks the pool's key holders sign together (ABSL-BLOCKSIGN/1).
//!
//! For a pool with key holders, the service no longer stores a block on its
//! own. It proposes the next block, signed by its key, and keeps the plan:
//! which queued orders it answers and which notes each accepted order gets.
//! Key holders fetch the proposal, check it and sign it. When as many have
//! signed as the pool's collateral needs, the block is stored as if the
//! service had made it alone, and the key holders' signatures with it. A
//! proposal nobody completes is made again after
//! [`PROPOSAL_RETRY_SECONDS`], with the orders waiting then.

use absl_protocol::block_signature::{
    PROPOSAL_RETRY_SECONDS, SIGNED_BLOCK_SIGNATURE_V1_LEN, SignedBlockSignatureV1,
};
use serde_json::{Value as Json, json};

use super::*;

/// The key holders of `pool_id` and how many must sign, from the pool's own
/// seats or, for a successor, from the first pool of its chain that has them.
pub(super) fn pool_committee(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<Option<(Vec<[u8; 32]>, usize)>, SequencerStoreError> {
    let mut current = pool_id;
    for _ in 0..10_000 {
        let seats = faults::seats_of(connection, current)?;
        if !seats.is_empty() {
            return faults::committee_keys_and_threshold(&seats).map(Some);
        }
        let earlier: Option<Vec<u8>> = connection
            .query_row(
                "SELECT predecessor_pool_id FROM sequencer_pool_successions WHERE successor_pool_id=?1",
                params![current.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        match earlier {
            Some(bytes) => current = fixed::<32>(&bytes, "pool id")?,
            None => return Ok(None),
        }
    }
    Err(SequencerStoreError::Corrupt("pool succession chain"))
}

/// How many order events `pool_id` has and the hash of the last one.
pub(super) fn event_position(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<(u64, [u8; 32]), SequencerStoreError> {
    let last: Option<(i64, Vec<u8>)> = connection
        .query_row(
            "SELECT event_sequence, event_hash FROM sequencer_order_events WHERE pool_id=?1 ORDER BY event_sequence DESC LIMIT 1",
            params![pool_id.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    match last {
        Some((sequence, hash)) => Ok((positive(sequence)?, fixed::<32>(&hash, "event hash")?)),
        None => Ok((0, [0; 32])),
    }
}

fn pinned_events(connection: &Connection, pool_id: PoolId) -> Result<u64, SequencerStoreError> {
    let pinned: Option<i64> = connection
        .query_row(
            "SELECT event_count FROM sequencer_pinned_events WHERE pool_id=?1",
            params![pool_id.as_slice()],
            |row| row.get(0),
        )
        .optional()?;
    pinned.map_or(Ok(0), |count| {
        u64::try_from(count).map_err(|_| SequencerStoreError::IntegerRange)
    })
}

fn notes_json(notes: &[([u8; 32], Vec<crate::note_refund::Note>)]) -> Json {
    use miniscript::bitcoin::hashes::Hash;
    Json::Array(
        notes
            .iter()
            .map(|(order, chosen)| {
                json!({
                    "order_id": hex(order),
                    "notes": chosen.iter().map(|note| json!({
                        "txid": hex(&note.outpoint.txid.to_byte_array()),
                        "vout": note.outpoint.vout,
                        "value_sats": note.value_sats,
                    })).collect::<Vec<_>>(),
                })
            })
            .collect(),
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A proposal waiting for the key holders' signatures.
#[derive(Clone, Debug)]
pub struct BlockProposal {
    pub block: SignedPoolBlockV1,
    pub proposed_at: u64,
    /// The pool's order events up to the block, which the key holders pin
    /// with it.
    pub event_count: u64,
    pub event_hash: [u8; 32],
    pub signatures: Vec<SignedBlockSignatureV1>,
    pub needed: usize,
}

impl SqliteSequencerStore {
    /// Whether blocks of `pool_id` need its key holders' signatures: every
    /// pool with key holders does.
    pub fn blocks_need_key_holders(&self, pool_id: PoolId) -> Result<bool, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        Ok(pool_committee(&connection, pool_id)?.is_some())
    }

    /// Propose the pool's next block for its key holders to sign. A proposal
    /// younger than [`PROPOSAL_RETRY_SECONDS`] is kept; an older one is made
    /// again from the orders waiting now, and the signatures on it lapse.
    /// `None` when no order waits.
    pub fn propose_block(
        &self,
        pool_id: PoolId,
        window_start: u64,
        now: u64,
        key: &SecretKey,
    ) -> Result<Option<BlockProposal>, SequencerStoreError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some((_, needed)) = pool_committee(&transaction, pool_id)? else {
            return Err(SequencerStoreError::InvalidBlockSignature);
        };
        let next: Option<i64> = transaction
            .query_row(
                "SELECT next_block_sequence FROM sequencer_pools WHERE pool_id=?1",
                params![pool_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        let next = positive(next.ok_or(SequencerStoreError::UnknownPool)?)?;
        if let Some(existing) = read_proposal(&transaction, pool_id, needed)? {
            if existing.block.block.sequence == next
                && now < existing.proposed_at.saturating_add(PROPOSAL_RETRY_SECONDS)
            {
                transaction.commit()?;
                return Ok(Some(existing));
            }
        }
        transaction.execute(
            "DELETE FROM sequencer_block_proposals WHERE pool_id=?1",
            params![pool_id.as_slice()],
        )?;
        // A block is made for waiting orders, and also, empty, when order
        // events happened since the last block, so the key holders pin them.
        let (event_count, event_hash) = event_position(&transaction, pool_id)?;
        let events_moved = event_count > pinned_events(&transaction, pool_id)?;
        let Some(built) =
            self.build_block(&transaction, pool_id, window_start, now, events_moved)?
        else {
            transaction.commit()?;
            return Ok(None);
        };
        let signed = SignedPoolBlockV1::sign(built.block.clone(), key)?;
        transaction.execute(
            "INSERT INTO sequencer_block_proposals(pool_id, sequence, block_hash, encoded_block, answered, notes, proposed_at, event_count, event_hash) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                pool_id.as_slice(),
                to_i64(signed.block.sequence)?,
                signed.block.block_hash()?.as_slice(),
                signed.encode()?,
                serde_json::to_string(&built.answered).map_err(|_| SequencerStoreError::Corrupt("proposal"))?,
                notes_json(&built.notes).to_string(),
                to_i64(now)?,
                to_i64(event_count)?,
                event_hash.as_slice()
            ],
        )?;
        transaction.commit()?;
        Ok(Some(BlockProposal {
            block: signed,
            proposed_at: now,
            event_count,
            event_hash,
            signatures: Vec::new(),
            needed,
        }))
    }

    /// The proposal waiting for `pool_id`'s key holders, if any.
    pub fn block_proposal(&self, pool_id: PoolId) -> Result<Option<BlockProposal>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let Some((_, needed)) = pool_committee(&connection, pool_id)? else {
            return Ok(None);
        };
        read_proposal(&connection, pool_id, needed)
    }

    /// Add a key holder's signature on the pool's proposal. When enough have
    /// signed, the block is stored and returned.
    pub fn add_block_signature(
        &self,
        signature: &SignedBlockSignatureV1,
    ) -> Result<Option<SignedPoolBlockV1>, SequencerStoreError> {
        signature
            .verify()
            .map_err(|_| SequencerStoreError::InvalidBlockSignature)?;
        let record = &signature.record;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (keys, needed) = pool_committee(&transaction, record.pool_id)?
            .ok_or(SequencerStoreError::InvalidBlockSignature)?;
        if !keys.contains(&record.committee_key) {
            return Err(SequencerStoreError::InvalidBlockSignature);
        }
        let Some(proposal) = read_proposal(&transaction, record.pool_id, needed)? else {
            return Err(SequencerStoreError::InvalidBlockSignature);
        };
        if proposal.block.block.sequence != record.block_sequence
            || proposal.block.block.block_hash()? != record.block_hash
            || proposal.block.block.chain_genesis_hash != record.chain_genesis_hash
            || proposal.event_count != record.event_count
            || proposal.event_hash != record.event_hash
        {
            return Err(SequencerStoreError::InvalidBlockSignature);
        }
        transaction.execute(
            "INSERT OR REPLACE INTO sequencer_block_signatures(pool_id, sequence, committee_key, block_hash, encoded) VALUES(?1, ?2, ?3, ?4, ?5)",
            params![
                record.pool_id.as_slice(),
                to_i64(record.block_sequence)?,
                record.committee_key.as_slice(),
                record.block_hash.as_slice(),
                signature.encode()?.as_slice()
            ],
        )?;
        let signed: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM sequencer_block_signatures WHERE pool_id=?1 AND sequence=?2 AND block_hash=?3",
            params![
                record.pool_id.as_slice(),
                to_i64(record.block_sequence)?,
                record.block_hash.as_slice()
            ],
            |row| row.get(0),
        )?;
        if usize::try_from(signed).unwrap_or(0) < needed {
            transaction.commit()?;
            return Ok(None);
        }
        // Enough: store the block as proposed, if nothing it relies on moved.
        let (answered, notes_text): (String, String) = transaction.query_row(
            "SELECT answered, notes FROM sequencer_block_proposals WHERE pool_id=?1",
            params![record.pool_id.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let answered: Vec<u64> = serde_json::from_str(&answered)
            .map_err(|_| SequencerStoreError::Corrupt("proposal answers"))?;
        let planned: Json = serde_json::from_str(&notes_text)
            .map_err(|_| SequencerStoreError::Corrupt("proposal notes"))?;
        let (next, head): (i64, Vec<u8>) = transaction.query_row(
            "SELECT next_block_sequence, head_hash FROM sequencer_pools WHERE pool_id=?1",
            params![record.pool_id.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let block = &proposal.block.block;
        let mut notes_for = Vec::new();
        let stale = positive(next)? != block.sequence
            || head != block.previous_block_hash.to_vec()
            || {
                // Each planned note must still be free.
                let free = match notes::pool_notes(&transaction, record.pool_id)? {
                    Some(pool) => notes::free_notes(&transaction, &pool, &self.sequencer_key)?,
                    None => Vec::new(),
                };
                let mut missing = false;
                for order in planned.as_array().into_iter().flatten() {
                    let order_id = order["order_id"]
                        .as_str()
                        .and_then(unhex32)
                        .ok_or(SequencerStoreError::Corrupt("proposal notes"))?;
                    let mut chosen = Vec::new();
                    for note in order["notes"].as_array().into_iter().flatten() {
                        let txid = note["txid"].as_str().and_then(unhex32);
                        let vout = note["vout"].as_u64();
                        match free.iter().find(|free| {
                            use miniscript::bitcoin::hashes::Hash;
                            Some(free.outpoint.txid.to_byte_array()) == txid
                                && Some(u64::from(free.outpoint.vout)) == vout
                        }) {
                            Some(found) => chosen.push(*found),
                            None => missing = true,
                        }
                    }
                    notes_for.push((order_id, chosen));
                }
                missing
            };
        if stale {
            // The proposal no longer fits: the service proposes again.
            transaction.execute(
                "DELETE FROM sequencer_block_proposals WHERE pool_id=?1",
                params![record.pool_id.as_slice()],
            )?;
            transaction.commit()?;
            return Ok(None);
        }
        let built = BuiltBlock {
            block: block.clone(),
            answered,
            notes: notes_for,
        };
        apply_block(&transaction, &proposal.block, &built)?;
        transaction.execute(
            "INSERT INTO sequencer_pinned_events(pool_id, event_count, block_sequence) VALUES(?1, ?2, ?3) ON CONFLICT(pool_id) DO UPDATE SET event_count=excluded.event_count, block_sequence=excluded.block_sequence",
            params![
                record.pool_id.as_slice(),
                to_i64(proposal.event_count)?,
                to_i64(record.block_sequence)?
            ],
        )?;
        transaction.execute(
            "DELETE FROM sequencer_block_signatures WHERE pool_id=?1 AND sequence=?2 AND block_hash<>?3",
            params![
                record.pool_id.as_slice(),
                to_i64(record.block_sequence)?,
                record.block_hash.as_slice()
            ],
        )?;
        transaction.execute(
            "DELETE FROM sequencer_block_proposals WHERE pool_id=?1",
            params![record.pool_id.as_slice()],
        )?;
        transaction.commit()?;
        Ok(Some(proposal.block))
    }

    /// The key holders' signatures on a stored block.
    pub fn block_signatures(
        &self,
        pool_id: PoolId,
        sequence: u64,
    ) -> Result<Vec<SignedBlockSignatureV1>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let hash: Option<Vec<u8>> = connection
            .query_row(
                "SELECT block_hash FROM sequencer_blocks WHERE pool_id=?1 AND sequence=?2",
                params![pool_id.as_slice(), to_i64(sequence)?],
                |row| row.get(0),
            )
            .optional()?;
        let Some(hash) = hash else {
            return Ok(Vec::new());
        };
        signatures_for(&connection, pool_id, sequence, &hash)
    }

    /// Orders queued for `pool_id` that no block has answered yet: queue
    /// sequence, order id, amount, request commitment, when the service
    /// received it and when the wallet's signature on it expires.
    pub fn waiting_orders(
        &self,
        pool_id: PoolId,
    ) -> Result<Vec<WaitingOrder>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let mut statement = connection.prepare(
            "SELECT q.queue_sequence, q.order_id, q.sats_amount, q.request_commitment, a.received_at, a.expires_at FROM sequencer_queue q JOIN sequencer_intent_auth a USING(pool_id, queue_sequence) WHERE q.pool_id=?1 AND q.status=0 ORDER BY q.queue_sequence LIMIT 10000",
        )?;
        let rows = statement
            .query_map(params![pool_id.as_slice()], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|(sequence, order, sats, commitment, received, expires)| {
                Ok(WaitingOrder {
                    queue_sequence: positive(sequence)?,
                    order_id: fixed::<32>(&order, "order id")?,
                    sats_amount: positive(sats)?,
                    request_commitment: fixed::<32>(&commitment, "request commitment")?,
                    received_at: positive(received)?,
                    expires_at: positive(expires)?,
                })
            })
            .collect()
    }
}

/// An order no block has answered yet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WaitingOrder {
    pub queue_sequence: u64,
    pub order_id: [u8; 32],
    pub sats_amount: u64,
    pub request_commitment: [u8; 32],
    pub received_at: u64,
    pub expires_at: u64,
}

fn unhex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..64)
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok())
        .collect();
    bytes?.try_into().ok()
}

fn signatures_for(
    connection: &Connection,
    pool_id: PoolId,
    sequence: u64,
    hash: &[u8],
) -> Result<Vec<SignedBlockSignatureV1>, SequencerStoreError> {
    let mut statement = connection.prepare(
        "SELECT encoded FROM sequencer_block_signatures WHERE pool_id=?1 AND sequence=?2 AND block_hash=?3 ORDER BY committee_key",
    )?;
    let rows = statement
        .query_map(params![pool_id.as_slice(), to_i64(sequence)?, hash], |row| {
            row.get::<_, Vec<u8>>(0)
        })?
        .collect::<Result<Vec<_>, _>>()?;
    rows.iter()
        .map(|bytes| {
            if bytes.len() != SIGNED_BLOCK_SIGNATURE_V1_LEN {
                return Err(SequencerStoreError::Corrupt("block signature"));
            }
            SignedBlockSignatureV1::decode(bytes).map_err(Into::into)
        })
        .collect()
}

fn read_proposal(
    connection: &Connection,
    pool_id: PoolId,
    needed: usize,
) -> Result<Option<BlockProposal>, SequencerStoreError> {
    let row: Option<(Vec<u8>, i64, i64, Vec<u8>)> = connection
        .query_row(
            "SELECT encoded_block, proposed_at, event_count, event_hash FROM sequencer_block_proposals WHERE pool_id=?1",
            params![pool_id.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    let Some((bytes, proposed_at, event_count, event_hash)) = row else {
        return Ok(None);
    };
    let block = SignedPoolBlockV1::decode(&bytes)?;
    let hash = block.block.block_hash()?;
    let signatures = signatures_for(connection, pool_id, block.block.sequence, &hash)?;
    Ok(Some(BlockProposal {
        block,
        proposed_at: positive(proposed_at)?,
        event_count: u64::try_from(event_count).map_err(|_| SequencerStoreError::IntegerRange)?,
        event_hash: fixed::<32>(&event_hash, "event hash")?,
        signatures,
        needed,
    }))
}
