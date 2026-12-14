//! Provider-signed reservation receipt for wallet-side authenticity checks.
//!
//! A valid signature proves that the holder of the provider key signed these
//! exact bytes. It does not independently prove collateral ownership, capacity,
//! Lightning settlement, or that the provider has not signed another branch.

use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use sha2::{Digest, Sha256};

use crate::errors::ProtocolError;

pub const RESERVATION_V1_TAG: &[u8; 14] = b"ABSL-RESERVE/1";
pub const RESERVATION_V1_LEN: usize = 190;
pub const SIGNED_RESERVATION_V1_LEN: usize = RESERVATION_V1_LEN + 64;
const SIGNING_DOMAIN: &[u8] = b"ABSL/RESERVE/1/sign\0";
const RECORD_HASH_DOMAIN: &[u8] = b"ABSL/RESERVE/1/hash\0";

/// The provider's canonical, signed statement that an order reserves capacity.
/// Integers are unsigned big-endian; hashes and keys are fixed-width raw bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReservationRecordV1 {
    pub chain_genesis_hash: [u8; 32],
    pub provider_key: [u8; 32],
    pub order_id: [u8; 32],
    /// Digest of the exact TermsV2 record for this order and invoice.
    pub terms_digest: [u8; 32],
    pub sats_amount: u64,
    pub sequence: u64,
    pub previous_record_hash: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedReservationV1 {
    pub record: ReservationRecordV1,
    pub signature: [u8; 64],
}

impl ReservationRecordV1 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.sats_amount == 0 {
            return Err(ProtocolError::ZeroAmount);
        }
        if self.chain_genesis_hash.iter().all(|byte| *byte == 0)
            || self.order_id.iter().all(|byte| *byte == 0)
            || self.terms_digest.iter().all(|byte| *byte == 0)
        {
            return Err(ProtocolError::ZeroIdentifier);
        }
        let parent_is_zero = self.previous_record_hash.iter().all(|byte| *byte == 0);
        if self.sequence == 0
            || (self.sequence == 1 && !parent_is_zero)
            || (self.sequence > 1 && parent_is_zero)
        {
            return Err(ProtocolError::InvalidRecordChain);
        }
        XOnlyPublicKey::from_slice(&self.provider_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; RESERVATION_V1_LEN], ProtocolError> {
        self.validate()?;
        let mut bytes = [0; RESERVATION_V1_LEN];
        let mut cursor = 0;
        append(&mut bytes, &mut cursor, RESERVATION_V1_TAG);
        append(&mut bytes, &mut cursor, &self.chain_genesis_hash);
        append(&mut bytes, &mut cursor, &self.provider_key);
        append(&mut bytes, &mut cursor, &self.order_id);
        append(&mut bytes, &mut cursor, &self.terms_digest);
        append(&mut bytes, &mut cursor, &self.sats_amount.to_be_bytes());
        append(&mut bytes, &mut cursor, &self.sequence.to_be_bytes());
        append(&mut bytes, &mut cursor, &self.previous_record_hash);
        debug_assert_eq!(cursor, RESERVATION_V1_LEN);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != RESERVATION_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let mut cursor = 0;
        if take::<14>(bytes, &mut cursor) != *RESERVATION_V1_TAG {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let record = Self {
            chain_genesis_hash: take(bytes, &mut cursor),
            provider_key: take(bytes, &mut cursor),
            order_id: take(bytes, &mut cursor),
            terms_digest: take(bytes, &mut cursor),
            sats_amount: u64::from_be_bytes(take(bytes, &mut cursor)),
            sequence: u64::from_be_bytes(take(bytes, &mut cursor)),
            previous_record_hash: take(bytes, &mut cursor),
        };
        record.validate()?;
        Ok(record)
    }

    pub fn digest(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(SIGNING_DOMAIN);
        hash.update(self.encode()?);
        Ok(hash.finalize().into())
    }

    /// Stable identifier linked from the next reservation record.
    pub fn record_hash(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(RECORD_HASH_DOMAIN);
        hash.update(self.encode()?);
        Ok(hash.finalize().into())
    }

    /// Verify that this record extends the previous signed log entry.
    pub fn verify_successor_of(&self, previous: &Self) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash != previous.chain_genesis_hash
            || self.provider_key != previous.provider_key
            || previous.sequence.checked_add(1) != Some(self.sequence)
            || previous.record_hash()? != self.previous_record_hash
        {
            return Err(ProtocolError::InvalidRecordChain);
        }
        Ok(())
    }
}

impl SignedReservationV1 {
    pub fn provider_key_for(secret_key: &SecretKey) -> [u8; 32] {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, secret_key);
        XOnlyPublicKey::from_keypair(&keypair).0.serialize()
    }

    /// Build and sign a reservation using the provider key derived from the
    /// supplied secret. Sequence and parent hash must come from the durable log.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        chain_genesis_hash: [u8; 32],
        order_id: [u8; 32],
        terms_digest: [u8; 32],
        sats_amount: u64,
        sequence: u64,
        previous_record_hash: [u8; 32],
        secret_key: &SecretKey,
    ) -> Result<Self, ProtocolError> {
        let record = ReservationRecordV1 {
            chain_genesis_hash,
            provider_key: Self::provider_key_for(secret_key),
            order_id,
            terms_digest,
            sats_amount,
            sequence,
            previous_record_hash,
        };
        Self::sign(record, secret_key)
    }

    /// Sign using the provider's ABSL log key. Secret-key custody is the
    /// caller's responsibility; the key is never serialized by this module.
    pub fn sign(
        record: ReservationRecordV1,
        secret_key: &SecretKey,
    ) -> Result<Self, ProtocolError> {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, secret_key);
        let (public_key, _) = XOnlyPublicKey::from_keypair(&keypair);
        if record.provider_key != public_key.serialize() {
            return Err(ProtocolError::InvalidXOnlyPublicKey);
        }
        let message = Message::from_digest(record.digest()?);
        let signature = secp
            .sign_schnorr_no_aux_rand(&message, &keypair)
            .serialize();
        Ok(Self { record, signature })
    }

    pub fn verify(&self) -> Result<(), ProtocolError> {
        let secp = Secp256k1::verification_only();
        let public_key = XOnlyPublicKey::from_slice(&self.record.provider_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        let signature = schnorr::Signature::from_slice(&self.signature)
            .map_err(|_| ProtocolError::InvalidSchnorrSignature)?;
        let message = Message::from_digest(self.record.digest()?);
        secp.verify_schnorr(&signature, &message, &public_key)
            .map_err(|_| ProtocolError::InvalidSchnorrSignature)
    }

    /// Verify both the signature and its binding to the provider identity the
    /// wallet already selected (for example, from a provider profile).
    pub fn verify_from(&self, expected_provider_key: &[u8; 32]) -> Result<(), ProtocolError> {
        if &self.record.provider_key != expected_provider_key {
            return Err(ProtocolError::ProviderIdentityMismatch);
        }
        self.verify()
    }

    /// Verify this entry and its immediate predecessor as a signed chain link.
    pub fn verify_successor_of(&self, previous: &Self) -> Result<(), ProtocolError> {
        self.verify()?;
        previous.verify()?;
        self.record.verify_successor_of(&previous.record)
    }

    pub fn encode(&self) -> Result<[u8; SIGNED_RESERVATION_V1_LEN], ProtocolError> {
        self.verify()?;
        let record = self.record.encode()?;
        let mut bytes = [0; SIGNED_RESERVATION_V1_LEN];
        bytes[..RESERVATION_V1_LEN].copy_from_slice(&record);
        bytes[RESERVATION_V1_LEN..].copy_from_slice(&self.signature);
        Ok(bytes)
    }

    /// Decode and verify before returning a signed reservation to a wallet.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SIGNED_RESERVATION_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let record = ReservationRecordV1::decode(&bytes[..RESERVATION_V1_LEN])?;
        let signature = bytes[RESERVATION_V1_LEN..]
            .try_into()
            .expect("signature slice has a fixed checked length");
        let signed = Self { record, signature };
        signed.verify()?;
        Ok(signed)
    }
}

fn append<const N: usize>(out: &mut [u8; RESERVATION_V1_LEN], cursor: &mut usize, value: &[u8; N]) {
    out[*cursor..*cursor + N].copy_from_slice(value);
    *cursor += N;
}

fn take<const N: usize>(bytes: &[u8], cursor: &mut usize) -> [u8; N] {
    let value = bytes[*cursor..*cursor + N]
        .try_into()
        .expect("fixed-width fields are bounded by the checked record length");
    *cursor += N;
    value
}
