//! Orders still open when a standby takes a pool over.
//!
//! While the active service runs, each standby keeps a copy of what it would
//! need to finish the pool's open orders safely: the public record (blocks,
//! order events, heads), the notes each order holds, the refunds signed in
//! advance and where they pay, the appeal and judging state, and the payer's
//! wallet key so that only the payer can appeal. It gets no invoice, no
//! Terms, no offer and no relay data: nothing that tells it who the payer
//! is.
//!
//! When the key holders confirm a takeover, the standby checks that its copy
//! ends at the head the key holders named, and adopts the old pool to finish
//! its open orders only. The old pool takes no new orders there. Order
//! events up to that head stay signed by the old key; every event after is
//! signed by the standby's key. The pool's free notes go to the standby's new
//! pool as before and leave the adopted pool.

use std::collections::BTreeSet;

use absl_protocol::ledger_head::SignedLedgerHeadV1;
use rusqlite::types::Value;
use serde_json::{Map, Value as Json, json};

use super::*;

/// Tables copied for every pool in the chain, keyed by `pool_id`. Relay
/// data, payment proofs and anything about renewals, top-ups and exits in
/// flight stay with the active service. The collateral checks are the
/// standby's own: it checks the notes on its own nodes.
const POOL_TABLES: &[&str] = &[
    "sequencer_pools",
    "sequencer_pool_scripts",
    "sequencer_pool_notes",
    "sequencer_committee_seats",
    "sequencer_queue",
    "sequencer_intent_auth",
    "sequencer_blocks",
    "sequencer_block_signatures",
    "sequencer_order_events",
    "sequencer_ledger_heads",
    "sequencer_head_countersignatures",
    "sequencer_order_notes",
    "sequencer_presigned_refunds",
    "sequencer_refund_destinations",
    "sequencer_refund_signing",
    "sequencer_refund_replaced",
    "sequencer_judge_draws",
    "sequencer_judge_draw_members",
    "sequencer_judge_candidates",
    "sequencer_judging_pending",
    "sequencer_judge_votes",
    "sequencer_judge_decisions",
    "sequencer_key_holder_holds",
    "sequencer_evidence",
    "sequencer_order_rails",
    "sequencer_statement_delays",
    "sequencer_payer_blocks",
];

/// Rows of a copied table that are left out.
fn kept_columns(table: &str) -> Option<&'static str> {
    match table {
        // Only queued orders that made it into a block are carried.
        "sequencer_queue" => Some("status=1"),
        _ => None,
    }
}

/// A key change in an adopted pool's order events.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Adoption {
    pub old_key: [u8; 32],
    pub new_key: [u8; 32],
    /// Events up to this sequence are the old key's.
    pub carried_events: u64,
}

impl Adoption {
    pub(super) fn signer(&self, event_sequence: u64) -> [u8; 32] {
        if event_sequence <= self.carried_events {
            self.old_key
        } else {
            self.new_key
        }
    }
}

pub(super) fn adoption(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<Option<Adoption>, SequencerStoreError> {
    let row: Option<(Vec<u8>, Vec<u8>, i64)> = connection
        .query_row(
            "SELECT old_sequencer_key, new_sequencer_key, carried_events FROM sequencer_adopted_pools WHERE pool_id=?1",
            params![pool_id.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    row.map(|(old, new, events)| {
        Ok(Adoption {
            old_key: fixed::<32>(&old, "old key")?,
            new_key: fixed::<32>(&new, "new key")?,
            carried_events: u64::try_from(events).map_err(|_| SequencerStoreError::IntegerRange)?,
        })
    })
    .transpose()
}

/// The key that signed event `event_sequence` of `pool_id`, given the key
/// the caller would otherwise expect.
pub(super) fn event_signer(
    adopted: Option<Adoption>,
    event_sequence: u64,
    otherwise: &[u8; 32],
) -> [u8; 32] {
    adopted.map_or(*otherwise, |adoption| adoption.signer(event_sequence))
}

/// True when this service finishes `pool_id`'s open orders for another key:
/// the pool takes no new orders, blocks or renewals here.
pub(super) fn adopted_here(
    connection: &Connection,
    pool_id: PoolId,
) -> Result<bool, SequencerStoreError> {
    Ok(connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sequencer_adopted_pools WHERE pool_id=?1)",
        params![pool_id.as_slice()],
        |row| row.get(0),
    )?)
}

fn chain_of(connection: &Connection, head: PoolId) -> Result<Vec<PoolId>, SequencerStoreError> {
    let mut chain = vec![head];
    let mut current = head;
    for _ in 0..10_000 {
        let earlier: Option<Vec<u8>> = connection
            .query_row(
                "SELECT predecessor_pool_id FROM sequencer_pool_successions WHERE successor_pool_id=?1",
                params![current.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        match earlier {
            Some(bytes) => {
                current = fixed::<32>(&bytes, "pool id")?;
                chain.push(current);
            }
            None => return Ok(chain),
        }
    }
    Err(SequencerStoreError::Corrupt("pool succession chain"))
}

fn to_json(value: Value) -> Json {
    match value {
        Value::Null => Json::Null,
        Value::Integer(number) => json!(number),
        Value::Real(number) => json!(number),
        Value::Text(text) => json!({ "t": text }),
        Value::Blob(bytes) => json!({ "x": hex(&bytes) }),
    }
}

fn from_json(value: &Json) -> Result<Value, SequencerStoreError> {
    let bad = SequencerStoreError::InvalidCarry;
    Ok(match value {
        Json::Null => Value::Null,
        Json::Number(number) => Value::Integer(number.as_i64().ok_or(bad)?),
        Json::Object(object) => match (object.get("t"), object.get("x")) {
            (Some(Json::String(text)), None) => Value::Text(text.clone()),
            (None, Some(Json::String(hex_text))) => {
                Value::Blob(unhex(hex_text).ok_or(SequencerStoreError::InvalidCarry)?)
            }
            _ => return Err(bad),
        },
        _ => return Err(bad),
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

fn dump(
    connection: &Connection,
    table: &str,
    filter: &str,
    values: &[Value],
) -> Result<Json, SequencerStoreError> {
    let mut statement = connection.prepare(&format!("SELECT * FROM {table} WHERE {filter}"))?;
    let columns: Vec<String> = statement
        .column_names()
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    let width = columns.len();
    let rows = statement
        .query_map(rusqlite::params_from_iter(values.iter()), |row| {
            (0..width)
                .map(|index| row.get::<_, Value>(index).map(to_json))
                .collect::<Result<Vec<_>, _>>()
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({ "columns": columns, "rows": rows }))
}

/// One standby's copy of a pool's open orders.
#[derive(Clone, Debug)]
pub struct CarrySnapshot {
    /// The pool the copy is for: the chain's latest pool.
    pub pool_id: PoolId,
    /// The pool's latest signed head in the copy.
    pub head_hash: [u8; 32],
    pub tables: Json,
}

impl CarrySnapshot {
    pub fn to_json(&self) -> Json {
        json!({
            "pool_id": hex(&self.pool_id),
            "head_hash": hex(&self.head_hash),
            "tables": self.tables,
        })
    }

    pub fn from_json(value: &Json) -> Result<Self, SequencerStoreError> {
        let field = |name: &str| -> Result<[u8; 32], SequencerStoreError> {
            let bytes = value
                .get(name)
                .and_then(Json::as_str)
                .and_then(unhex)
                .ok_or(SequencerStoreError::InvalidCarry)?;
            bytes.try_into().map_err(|_| SequencerStoreError::InvalidCarry)
        };
        let tables = value
            .get("tables")
            .filter(|tables| tables.is_object())
            .ok_or(SequencerStoreError::InvalidCarry)?
            .clone();
        Ok(Self {
            pool_id: field("pool_id")?,
            head_hash: field("head_hash")?,
            tables,
        })
    }
}

impl SqliteSequencerStore {
    /// What a standby needs to finish `pool_id`'s open orders, as this
    /// service holds it now. `pool_id` may be any pool of the chain; the copy
    /// covers the whole chain up to its latest pool.
    pub fn carry_snapshot(&self, pool_id: PoolId) -> Result<CarrySnapshot, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let head = collateral_head(&connection, pool_id)?;
        let latest: Vec<u8> = connection
            .query_row(
                "SELECT encoded FROM sequencer_ledger_heads WHERE pool_id=?1 ORDER BY number DESC LIMIT 1",
                params![head.as_slice()],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(SequencerStoreError::InvalidCarry)?;
        let head_hash = SignedLedgerHeadV1::decode(&latest)?.head_hash()?;
        let chain = chain_of(&connection, head)?;
        let placeholders = vec!["?"; chain.len()].join(",");
        let pools: Vec<Value> = chain.iter().map(|pool| Value::Blob(pool.to_vec())).collect();
        let mut tables = Map::new();
        for table in POOL_TABLES {
            let mut filter = format!("pool_id IN ({placeholders})");
            if let Some(extra) = kept_columns(table) {
                filter = format!("{filter} AND {extra}");
            }
            tables.insert((*table).to_owned(), dump(&connection, table, &filter, &pools)?);
        }
        // Only that the payer accepted the provider's offer, and when: not
        // the offer, the invoice or the Terms.
        let mut accepted = connection.prepare(&format!(
            "SELECT pool_id, order_id, accepted_at FROM sequencer_order_relay WHERE accepted_offer IS NOT NULL AND accepted_at IS NOT NULL AND pool_id IN ({placeholders})"
        ))?;
        let rows = accepted
            .query_map(rusqlite::params_from_iter(pools.iter()), |row| {
                Ok(vec![
                    to_json(row.get::<_, Value>(0)?),
                    to_json(row.get::<_, Value>(1)?),
                    to_json(row.get::<_, Value>(2)?),
                ])
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(accepted);
        tables.insert(
            "sequencer_carried_acceptances".to_owned(),
            json!({"columns": ["pool_id", "order_id", "accepted_at"], "rows": rows}),
        );
        tables.insert(
            "sequencer_pool_successions".to_owned(),
            dump(
                &connection,
                "sequencer_pool_successions",
                &format!("successor_pool_id IN ({placeholders})"),
                &pools,
            )?,
        );
        tables.insert(
            "sequencer_refund_tx_signatures".to_owned(),
            dump(
                &connection,
                "sequencer_refund_tx_signatures",
                &format!("txid IN (SELECT txid FROM sequencer_refund_signing WHERE pool_id IN ({placeholders}))"),
                &pools,
            )?,
        );
        tables.insert(
            "sequencer_note_heights".to_owned(),
            dump(
                &connection,
                "sequencer_note_heights",
                &format!("EXISTS(SELECT 1 FROM sequencer_pool_notes n WHERE n.txid=sequencer_note_heights.txid AND n.vout=sequencer_note_heights.vout AND n.pool_id IN ({placeholders}))"),
                &pools,
            )?,
        );
        tables.insert(
            "sequencer_refund_rounds".to_owned(),
            dump(
                &connection,
                "sequencer_refund_rounds",
                &format!("collateral_pool_id IN ({placeholders})"),
                &pools,
            )?,
        );
        // Payers who may act on these orders: the wallets that placed them
        // and the payers who may be drawn to judge them.
        let payers = format!(
            "payer_key IN (SELECT wallet_key FROM sequencer_intent_auth WHERE pool_id IN ({placeholders}) UNION SELECT payer_key FROM sequencer_judge_candidates WHERE pool_id IN ({placeholders}) UNION SELECT judge_key FROM sequencer_judge_draw_members WHERE pool_id IN ({placeholders}))"
        );
        let thrice: Vec<Value> = pools.iter().chain(&pools).chain(&pools).cloned().collect();
        tables.insert(
            "sequencer_payers".to_owned(),
            dump(&connection, "sequencer_payers", &payers, &thrice)?,
        );
        tables.insert(
            "sequencer_judging_duty".to_owned(),
            dump(&connection, "sequencer_judging_duty", &payers, &thrice)?,
        );
        let registration: Vec<u8> = connection.query_row(
            "SELECT registration FROM sequencer_pools WHERE pool_id=?1",
            params![head.as_slice()],
            |row| row.get(0),
        )?;
        let provider = SignedPoolRegistrationV1::decode(&registration)?
            .record
            .provider_key;
        let provider = vec![Value::Blob(provider.to_vec())];
        for table in ["sequencer_providers", "sequencer_provider_rails"] {
            tables.insert(
                table.to_owned(),
                dump(&connection, table, "provider_key=?1", &provider)?,
            );
        }
        Ok(CarrySnapshot {
            pool_id: head,
            head_hash,
            tables: Json::Object(tables),
        })
    }

    /// Keep the latest copy fetched from the active service for `pool_id`.
    pub fn store_carry_snapshot(
        &self,
        snapshot: &CarrySnapshot,
        now: u64,
    ) -> Result<(), SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        connection.execute(
            "INSERT INTO sequencer_carry_snapshots(pool_id, head_hash, snapshot, fetched_at) VALUES(?1, ?2, ?3, ?4) ON CONFLICT(pool_id) DO UPDATE SET head_hash=excluded.head_hash, snapshot=excluded.snapshot, fetched_at=excluded.fetched_at",
            params![
                snapshot.pool_id.as_slice(),
                snapshot.head_hash.as_slice(),
                snapshot.to_json().to_string(),
                to_i64(now)?
            ],
        )?;
        Ok(())
    }

    /// The copy this standby holds for `pool_id`, if any.
    pub fn carry_snapshot_held(
        &self,
        pool_id: PoolId,
    ) -> Result<Option<CarrySnapshot>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let text: Option<String> = connection
            .query_row(
                "SELECT snapshot FROM sequencer_carry_snapshots WHERE pool_id=?1",
                params![pool_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        text.map(|text| {
            let value: Json =
                serde_json::from_str(&text).map_err(|_| SequencerStoreError::InvalidCarry)?;
            CarrySnapshot::from_json(&value)
        })
        .transpose()
    }

    /// After a takeover of `old_pool_id`, adopt its open orders from the
    /// copy held here. The copy must end at the head the key holders named.
    /// Notes that went to the standby's new pool leave the adopted pool.
    /// Returns the ids of the orders now finished here.
    pub fn adopt_carried_orders(
        &self,
        old_pool_id: PoolId,
        now: u64,
    ) -> Result<Vec<[u8; 32]>, SequencerStoreError> {
        let takeover = self
            .takeover(old_pool_id)?
            .ok_or(SequencerStoreError::InvalidCarry)?;
        if takeover.approved.new_sequencer_key != self.sequencer_key {
            return Err(SequencerStoreError::InvalidCarry);
        }
        let new_pool_id = takeover.new_pool_id.ok_or(SequencerStoreError::InvalidCarry)?;
        let snapshot = self
            .carry_snapshot_held(old_pool_id)?
            .ok_or(SequencerStoreError::InvalidCarry)?;
        if snapshot.pool_id != old_pool_id || snapshot.head_hash != takeover.approved.last_head_hash
        {
            return Err(SequencerStoreError::InvalidCarry);
        }
        let tables = snapshot
            .tables
            .as_object()
            .ok_or(SequencerStoreError::InvalidCarry)?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if adopted_here(&transaction, old_pool_id)? {
            return Err(SequencerStoreError::InvalidCarry);
        }
        let mut order: Vec<&str> = vec!["sequencer_pool_successions"];
        order.extend_from_slice(POOL_TABLES);
        order.extend_from_slice(&[
            "sequencer_refund_tx_signatures",
            "sequencer_note_heights",
            "sequencer_refund_rounds",
            "sequencer_payers",
            "sequencer_judging_duty",
            "sequencer_providers",
            "sequencer_provider_rails",
            "sequencer_carried_acceptances",
        ]);
        // Successions name pools that are not here yet; check them after.
        transaction.execute_batch("PRAGMA defer_foreign_keys = ON;")?;
        for table in order {
            let Some(dumped) = tables.get(table) else {
                continue;
            };
            let columns: Vec<&str> = dumped
                .get("columns")
                .and_then(Json::as_array)
                .ok_or(SequencerStoreError::InvalidCarry)?
                .iter()
                .map(|column| column.as_str().ok_or(SequencerStoreError::InvalidCarry))
                .collect::<Result<_, _>>()?;
            if columns.is_empty()
                || columns.iter().any(|column| {
                    !column
                        .chars()
                        .all(|character| character.is_ascii_lowercase() || character == '_')
                })
            {
                return Err(SequencerStoreError::InvalidCarry);
            }
            let rows = dumped
                .get("rows")
                .and_then(Json::as_array)
                .ok_or(SequencerStoreError::InvalidCarry)?;
            let statement = format!(
                "INSERT OR IGNORE INTO {table}({}) VALUES({})",
                columns.join(","),
                vec!["?"; columns.len()].join(",")
            );
            let mut statement = transaction.prepare(&statement)?;
            for row in rows {
                let values: Vec<Value> = row
                    .as_array()
                    .filter(|values| values.len() == columns.len())
                    .ok_or(SequencerStoreError::InvalidCarry)?
                    .iter()
                    .map(from_json)
                    .collect::<Result<_, _>>()?;
                statement.execute(rusqlite::params_from_iter(values.iter()))?;
            }
        }
        let chain = chain_of(&transaction, old_pool_id)?;
        if chain.is_empty() {
            return Err(SequencerStoreError::InvalidCarry);
        }
        // The copy must replay: every block and event of every pool of the
        // chain signed by the old key, and the head named by the key holders
        // must be the copy's latest head and match the record.
        for pool in &chain {
            let (registration, head_hash): (Vec<u8>, Vec<u8>) = transaction
                .query_row(
                    "SELECT registration, head_hash FROM sequencer_pools WHERE pool_id=?1",
                    params![pool.as_slice()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?
                .ok_or(SequencerStoreError::InvalidCarry)?;
            let registration = SignedPoolRegistrationV1::decode(&registration)?;
            registration
                .verify()
                .map_err(|_| SequencerStoreError::InvalidCarry)?;
            if registration.record.sequencer_key != takeover.approved.old_sequencer_key
                || registration.record.pool_id != *pool
            {
                return Err(SequencerStoreError::InvalidCarry);
            }
            let next_block: i64 = transaction.query_row(
                "SELECT next_block_sequence FROM sequencer_pools WHERE pool_id=?1",
                params![pool.as_slice()],
                |row| row.get(0),
            )?;
            load_accepted_reservations(
                &transaction,
                *pool,
                &registration,
                &fixed::<32>(&head_hash, "head hash")?,
                positive(next_block)?,
            )
            .map_err(|_| SequencerStoreError::InvalidCarry)?;
        }
        let latest: Vec<u8> = transaction
            .query_row(
                "SELECT encoded FROM sequencer_ledger_heads WHERE pool_id=?1 ORDER BY number DESC LIMIT 1",
                params![old_pool_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(SequencerStoreError::InvalidCarry)?;
        let head = SignedLedgerHeadV1::decode(&latest)?;
        head.verify()
            .map_err(|_| SequencerStoreError::InvalidCarry)?;
        let (events, event_hash): (i64, Option<Vec<u8>>) = transaction.query_row(
            "SELECT COUNT(*), (SELECT event_hash FROM sequencer_order_events WHERE pool_id=?1 ORDER BY event_sequence DESC LIMIT 1) FROM sequencer_order_events WHERE pool_id=?1",
            params![old_pool_id.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let events = u64::try_from(events).map_err(|_| SequencerStoreError::IntegerRange)?;
        let event_hash = event_hash
            .map(|hash| fixed::<32>(&hash, "event hash"))
            .transpose()?
            .unwrap_or([0; 32]);
        let next_block: i64 = transaction.query_row(
            "SELECT next_block_sequence FROM sequencer_pools WHERE pool_id=?1",
            params![old_pool_id.as_slice()],
            |row| row.get(0),
        )?;
        if head.head_hash()? != takeover.approved.last_head_hash
            || head.record.sequencer_key != takeover.approved.old_sequencer_key
            || head.record.pool_id != old_pool_id
            || head.record.event_count != events
            || head.record.event_hash != event_hash
            || head.record.block_sequence != positive(next_block)?.saturating_sub(1)
        {
            return Err(SequencerStoreError::InvalidCarry);
        }
        // The free notes now back the standby's own pool.
        transaction.execute(
            "DELETE FROM sequencer_pool_notes WHERE pool_id=?1 AND EXISTS(SELECT 1 FROM sequencer_pool_notes n WHERE n.pool_id=?2 AND n.txid=sequencer_pool_notes.txid AND n.vout=sequencer_pool_notes.vout)",
            params![old_pool_id.as_slice(), new_pool_id.as_slice()],
        )?;
        for pool in &chain {
            let pool_events: i64 = transaction.query_row(
                "SELECT COUNT(*) FROM sequencer_order_events WHERE pool_id=?1",
                params![pool.as_slice()],
                |row| row.get(0),
            )?;
            transaction.execute(
                "INSERT INTO sequencer_adopted_pools(pool_id, old_sequencer_key, new_sequencer_key, carried_events, adopted_at) VALUES(?1, ?2, ?3, ?4, ?5)",
                params![
                    pool.as_slice(),
                    takeover.approved.old_sequencer_key.as_slice(),
                    self.sequencer_key.as_slice(),
                    pool_events,
                    to_i64(now)?
                ],
            )?;
        }
        let mut carried = BTreeSet::new();
        for pool in &chain {
            for summary in pool_order_summaries(&transaction, *pool, &takeover.approved.old_sequencer_key)? {
                if matches!(
                    summary.phase,
                    OrderPhase::Open | OrderPhase::Paid | OrderPhase::Appealed
                ) {
                    carried.insert(summary.order_id);
                }
            }
        }
        transaction.commit()?;
        Ok(carried.into_iter().collect())
    }

    /// Pools whose open orders this service finishes for a silent one.
    pub fn adopted_pools(&self) -> Result<Vec<PoolId>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let mut statement =
            connection.prepare("SELECT pool_id FROM sequencer_adopted_pools ORDER BY pool_id")?;
        let rows = statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        rows.iter()
            .map(|pool| fixed::<32>(pool, "pool id"))
            .collect()
    }

    /// How many of `pool_id`'s order events the silent service signed, when
    /// this service finishes the pool's open orders for it.
    pub fn carried_events(&self, pool_id: PoolId) -> Result<Option<u64>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        Ok(adoption(&connection, pool_id)?.map(|adopted| adopted.carried_events))
    }
}
