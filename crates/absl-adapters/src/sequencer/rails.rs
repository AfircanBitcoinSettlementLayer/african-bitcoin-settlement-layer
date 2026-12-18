//! Providers' published delivery rails.
//!
//! A provider signs the list of rails it pays out on, each with the proof it
//! will show the judges. The service keeps the newest list per provider and
//! refuses an order package whose offer names a rail that is not on it, or
//! names it in another currency. Each accepted order keeps the rail and proof
//! it was made under, so a later list cannot change what was promised.

use absl_protocol::provider_rails::{RailProof, SignedProviderRailsV1};

use super::*;

/// How far ahead of the service's clock a list may be dated.
const RAILS_CLOCK_SKEW_SECONDS: u64 = 120;

/// The rail and proof an accepted order was made under.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrderRail {
    pub rail_name: String,
    pub rail_id: [u8; 32],
    pub proof: RailProof,
    /// Sequence of the provider's list the order was checked against.
    pub rails_sequence: u64,
}

impl SqliteSequencerStore {
    /// Record a provider's signed rails list. The provider must hold a
    /// current admission on the list's chain. A list replaces the stored one
    /// only if its sequence is higher; the same list again changes nothing.
    /// Returns `true` when the list was stored.
    pub fn publish_provider_rails(
        &self,
        list: &SignedProviderRailsV1,
        now: u64,
    ) -> Result<bool, SequencerStoreError> {
        list.verify()
            .map_err(|_| SequencerStoreError::InvalidProviderRails)?;
        let record = &list.record;
        if record.issued_at > now.saturating_add(RAILS_CLOCK_SKEW_SECONDS) {
            return Err(SequencerStoreError::InvalidProviderRails);
        }
        let encoded = list.encode()?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let admitted: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM sequencer_providers WHERE provider_key=?1 AND chain_genesis_hash=?2 AND registered_at<=?3 AND valid_until>?3)",
            params![
                record.provider_key.as_slice(),
                record.chain_genesis_hash.as_slice(),
                to_i64(now)?
            ],
            |row| row.get(0),
        )?;
        if !admitted {
            return Err(SequencerStoreError::ProviderNotAdmitted);
        }
        let stored: Option<(i64, Vec<u8>)> = transaction
            .query_row(
                "SELECT sequence, encoded FROM sequencer_provider_rails WHERE provider_key=?1",
                params![record.provider_key.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((sequence, bytes)) = stored {
            if bytes == encoded {
                return Ok(false);
            }
            if record.sequence <= positive(sequence)? {
                return Err(SequencerStoreError::StaleProviderRails);
            }
        }
        transaction.execute(
            "INSERT INTO sequencer_provider_rails(provider_key, sequence, encoded, received_at) VALUES(?1, ?2, ?3, ?4) ON CONFLICT(provider_key) DO UPDATE SET sequence=excluded.sequence, encoded=excluded.encoded, received_at=excluded.received_at",
            params![
                record.provider_key.as_slice(),
                to_i64(record.sequence)?,
                encoded.as_slice(),
                to_i64(now)?
            ],
        )?;
        transaction.commit()?;
        Ok(true)
    }

    /// A provider's current rails list, if it has published one.
    pub fn provider_rails(
        &self,
        provider_key: [u8; 32],
    ) -> Result<Option<SignedProviderRailsV1>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        current_rails(&connection, provider_key)
    }

    /// The rail and proof an order was accepted under, once its package is
    /// in.
    pub fn order_rail(
        &self,
        pool_id: PoolId,
        order_id: [u8; 32],
    ) -> Result<Option<OrderRail>, SequencerStoreError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| SequencerStoreError::LockPoisoned)?;
        order_rail(&connection, pool_id, order_id)
    }
}

pub(super) fn current_rails(
    connection: &Connection,
    provider_key: [u8; 32],
) -> Result<Option<SignedProviderRailsV1>, SequencerStoreError> {
    let encoded: Option<Vec<u8>> = connection
        .query_row(
            "SELECT encoded FROM sequencer_provider_rails WHERE provider_key=?1",
            params![provider_key.as_slice()],
            |row| row.get(0),
        )
        .optional()?;
    encoded
        .map(|bytes| SignedProviderRailsV1::decode(&bytes).map_err(SequencerStoreError::from))
        .transpose()
}

pub(super) fn order_rail(
    connection: &Connection,
    pool_id: PoolId,
    order_id: [u8; 32],
) -> Result<Option<OrderRail>, SequencerStoreError> {
    let row: Option<(String, Vec<u8>, i64, i64)> = connection
        .query_row(
            "SELECT rail_name, rail_id, proof, rails_sequence FROM sequencer_order_rails WHERE pool_id=?1 AND order_id=?2",
            params![pool_id.as_slice(), order_id.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    row.map(|(rail_name, rail_id, proof, sequence)| {
        Ok(OrderRail {
            rail_name,
            rail_id: fixed::<32>(&rail_id, "rail id")?,
            proof: u8::try_from(proof)
                .ok()
                .and_then(RailProof::from_byte)
                .ok_or(SequencerStoreError::IntegerRange)?,
            rails_sequence: positive(sequence)?,
        })
    })
    .transpose()
}

/// Check an offer's rail against the provider's current list and record
/// what the order was accepted under. Called inside the package delivery's
/// transaction, before the package is stored.
pub(super) fn bind_order_rail(
    connection: &Connection,
    pool_id: PoolId,
    order_id: [u8; 32],
    provider_key: [u8; 32],
    offer_rail_id: [u8; 32],
    offer_currency: [u8; 3],
) -> Result<(), SequencerStoreError> {
    let list =
        current_rails(connection, provider_key)?.ok_or(SequencerStoreError::RailNotListed)?;
    let rail = list
        .record
        .rail(&offer_rail_id)
        .filter(|rail| rail.currency == offer_currency)
        .ok_or(SequencerStoreError::RailNotListed)?;
    connection.execute(
        "INSERT OR REPLACE INTO sequencer_order_rails(pool_id, order_id, rail_name, rail_id, proof, rails_sequence) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            pool_id.as_slice(),
            order_id.as_slice(),
            rail.name,
            offer_rail_id.as_slice(),
            i64::from(rail.proof as u8),
            to_i64(list.record.sequence)?
        ],
    )?;
    Ok(())
}
