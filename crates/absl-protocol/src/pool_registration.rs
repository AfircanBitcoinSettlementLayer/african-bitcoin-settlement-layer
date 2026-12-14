//! Sequencer-signed registration of one provider's exclusive collateral pool.
//!
//! This record commits to the collateral identity and admission parameters.
//! Its signature is not itself a Bitcoin proof; the service must obtain and
//! retain a successful result from its configured UTXO/script verifier before
//! it signs a registration.

use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use sha2::{Digest, Sha256};

use crate::errors::ProtocolError;

pub const POOL_REGISTRATION_V1_TAG: &[u8; 16] = b"ABSL-POOLREG/1\0\0";
pub const POOL_REGISTRATION_V1_LEN: usize = 304;
pub const SIGNED_POOL_REGISTRATION_V1_LEN: usize = POOL_REGISTRATION_V1_LEN + 64;
const POOL_ID_DOMAIN: &[u8] = b"ABSL/POOL-ID/1\0";
const OUTPOINT_SET_DOMAIN: &[u8] = b"ABSL/OUTPOINT-SET/1\0";
const SIGN_DOMAIN: &[u8] = b"ABSL/POOLREG/1/sign\0";
const HASH_DOMAIN: &[u8] = b"ABSL/POOLREG/1/hash\0";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoolRegistrationV1 {
    pub chain_genesis_hash: [u8; 32],
    pub pool_id: [u8; 32],
    pub provider_key: [u8; 32],
    pub collateral_policy_hash: [u8; 32],
    /// Commitment to the sorted, unique Bitcoin outpoints assigned exclusively to this pool.
    pub outpoint_set_commitment: [u8; 32],
    /// Hash/identifier of the verifier report retained by the sequencer.
    pub collateral_verification_ref: [u8; 32],
    pub collateral_sats: u64,
    pub fee_reserve_sats: u64,
    pub aggregate_cap_sats: u64,
    pub sequencer_key: [u8; 32],
    pub registry_sequence: u64,
    pub previous_registration_hash: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedPoolRegistrationV1 {
    pub record: PoolRegistrationV1,
    pub signature: [u8; 64],
}

/// Bitcoin outpoint as encoded in the pool-registration commitment. `txid` is
/// the 32-byte transaction hash in wire/internal byte order; `vout` is big-endian.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PoolOutPointV1 {
    pub txid: [u8; 32],
    pub vout: u32,
}

impl PoolRegistrationV1 {
    /// Hash a sorted, unique set of outpoints. Empty sets and duplicates are
    /// rejected so one UTXO cannot be counted twice in a pool commitment.
    pub fn outpoint_set_commitment(
        outpoints: &[PoolOutPointV1],
    ) -> Result<[u8; 32], ProtocolError> {
        if outpoints.is_empty() || outpoints.len() > u32::MAX as usize {
            return Err(ProtocolError::InvalidPoolRegistration);
        }
        let mut sorted = outpoints.to_vec();
        sorted.sort_unstable();
        if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(ProtocolError::InvalidPoolRegistration);
        }
        let mut hash = Sha256::new();
        hash.update(OUTPOINT_SET_DOMAIN);
        hash.update((sorted.len() as u32).to_be_bytes());
        for outpoint in sorted {
            hash.update(outpoint.txid);
            hash.update(outpoint.vout.to_be_bytes());
        }
        Ok(hash.finalize().into())
    }

    pub fn derive_pool_id(
        chain_genesis_hash: &[u8; 32],
        provider_key: &[u8; 32],
        collateral_policy_hash: &[u8; 32],
        outpoint_set_commitment: &[u8; 32],
    ) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(POOL_ID_DOMAIN);
        hash.update(chain_genesis_hash);
        hash.update(provider_key);
        hash.update(collateral_policy_hash);
        hash.update(outpoint_set_commitment);
        hash.finalize().into()
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash == [0; 32]
            || self.provider_key == [0; 32]
            || self.collateral_policy_hash == [0; 32]
            || self.outpoint_set_commitment == [0; 32]
            || self.collateral_verification_ref == [0; 32]
            || self.collateral_sats == 0
            || self.fee_reserve_sats >= self.collateral_sats
            || self.aggregate_cap_sats > self.net_base_sats() / 2
            || self.pool_id
                != Self::derive_pool_id(
                    &self.chain_genesis_hash,
                    &self.provider_key,
                    &self.collateral_policy_hash,
                    &self.outpoint_set_commitment,
                )
            || self.registry_sequence == 0
            || (self.registry_sequence == 1) != (self.previous_registration_hash == [0; 32])
        {
            return Err(ProtocolError::InvalidPoolRegistration);
        }
        XOnlyPublicKey::from_slice(&self.provider_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        XOnlyPublicKey::from_slice(&self.sequencer_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        Ok(())
    }

    pub fn net_base_sats(&self) -> u64 {
        self.collateral_sats.saturating_sub(self.fee_reserve_sats)
    }

    pub fn encode(&self) -> Result<[u8; POOL_REGISTRATION_V1_LEN], ProtocolError> {
        self.validate()?;
        let mut out = [0; POOL_REGISTRATION_V1_LEN];
        let mut cursor = 0;
        append(&mut out, &mut cursor, POOL_REGISTRATION_V1_TAG);
        append(&mut out, &mut cursor, &self.chain_genesis_hash);
        append(&mut out, &mut cursor, &self.pool_id);
        append(&mut out, &mut cursor, &self.provider_key);
        append(&mut out, &mut cursor, &self.collateral_policy_hash);
        append(&mut out, &mut cursor, &self.outpoint_set_commitment);
        append(&mut out, &mut cursor, &self.collateral_verification_ref);
        append(&mut out, &mut cursor, &self.collateral_sats.to_be_bytes());
        append(&mut out, &mut cursor, &self.fee_reserve_sats.to_be_bytes());
        append(
            &mut out,
            &mut cursor,
            &self.aggregate_cap_sats.to_be_bytes(),
        );
        append(&mut out, &mut cursor, &self.sequencer_key);
        append(&mut out, &mut cursor, &self.registry_sequence.to_be_bytes());
        append(&mut out, &mut cursor, &self.previous_registration_hash);
        debug_assert_eq!(cursor, POOL_REGISTRATION_V1_LEN);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != POOL_REGISTRATION_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let mut cursor = 0;
        if take::<16>(bytes, &mut cursor) != *POOL_REGISTRATION_V1_TAG {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let record = Self {
            chain_genesis_hash: take(bytes, &mut cursor),
            pool_id: take(bytes, &mut cursor),
            provider_key: take(bytes, &mut cursor),
            collateral_policy_hash: take(bytes, &mut cursor),
            outpoint_set_commitment: take(bytes, &mut cursor),
            collateral_verification_ref: take(bytes, &mut cursor),
            collateral_sats: u64::from_be_bytes(take(bytes, &mut cursor)),
            fee_reserve_sats: u64::from_be_bytes(take(bytes, &mut cursor)),
            aggregate_cap_sats: u64::from_be_bytes(take(bytes, &mut cursor)),
            sequencer_key: take(bytes, &mut cursor),
            registry_sequence: u64::from_be_bytes(take(bytes, &mut cursor)),
            previous_registration_hash: take(bytes, &mut cursor),
        };
        record.validate()?;
        Ok(record)
    }

    pub fn digest(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(SIGN_DOMAIN);
        hash.update(self.encode()?);
        Ok(hash.finalize().into())
    }

    pub fn record_hash(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(HASH_DOMAIN);
        hash.update(self.encode()?);
        Ok(hash.finalize().into())
    }
}

impl SignedPoolRegistrationV1 {
    pub fn sign(record: PoolRegistrationV1, secret_key: &SecretKey) -> Result<Self, ProtocolError> {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, secret_key);
        if XOnlyPublicKey::from_keypair(&keypair).0.serialize() != record.sequencer_key {
            return Err(ProtocolError::SequencerIdentityMismatch);
        }
        let message = Message::from_digest(record.digest()?);
        let signature = secp
            .sign_schnorr_no_aux_rand(&message, &keypair)
            .serialize();
        Ok(Self { record, signature })
    }

    pub fn verify(&self) -> Result<(), ProtocolError> {
        let secp = Secp256k1::verification_only();
        let key = XOnlyPublicKey::from_slice(&self.record.sequencer_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        let signature = schnorr::Signature::from_slice(&self.signature)
            .map_err(|_| ProtocolError::InvalidSchnorrSignature)?;
        secp.verify_schnorr(
            &signature,
            &Message::from_digest(self.record.digest()?),
            &key,
        )
        .map_err(|_| ProtocolError::InvalidSchnorrSignature)
    }

    pub fn encode(&self) -> Result<[u8; SIGNED_POOL_REGISTRATION_V1_LEN], ProtocolError> {
        self.verify()?;
        let mut out = [0; SIGNED_POOL_REGISTRATION_V1_LEN];
        out[..POOL_REGISTRATION_V1_LEN].copy_from_slice(&self.record.encode()?);
        out[POOL_REGISTRATION_V1_LEN..].copy_from_slice(&self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SIGNED_POOL_REGISTRATION_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let record = PoolRegistrationV1::decode(&bytes[..POOL_REGISTRATION_V1_LEN])?;
        let signature = bytes[POOL_REGISTRATION_V1_LEN..]
            .try_into()
            .expect("checked fixed-width signature");
        let signed = Self { record, signature };
        signed.verify()?;
        Ok(signed)
    }
}

fn append<const N: usize>(
    out: &mut [u8; POOL_REGISTRATION_V1_LEN],
    cursor: &mut usize,
    value: &[u8; N],
) {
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
