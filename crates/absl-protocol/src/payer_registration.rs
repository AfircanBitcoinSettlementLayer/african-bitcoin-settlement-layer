//! Draft ABSL-PAYER/1 payer registration.
//!
//! A payer is any business that sends sats to a provider and asks it to
//! deliver local money or a service: a Bitcoin wallet, an NGO, a betting
//! company, a payroll platform, or another provider. There is one payer role
//! and one order path for all of them. This record does not carry a "kind"
//! field on purpose, so no service can branch on what sort of business the
//! payer is.
//!
//! The record proves two things only: the payer controls `payer_key`, and the
//! named registrar admitted that key for a bounded period. It does not prove
//! the payer's legal identity, honesty, or solvency. Identity material stays
//! private behind `identity_commitment`.

use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use sha2::{Digest, Sha256};

use crate::errors::ProtocolError;

pub const PAYER_REGISTRATION_V1_TAG: &[u8; 16] = b"ABSL-PAYER/1\0\0\0\0";
pub const PAYER_REGISTRATION_V1_LEN: usize = 16 + 32 * 5 + 8 + 8;
pub const SIGNED_PAYER_REGISTRATION_V1_LEN: usize = PAYER_REGISTRATION_V1_LEN + 64 + 64;
/// A registration may not outlive one working epoch (about 90 days). The
/// payer renews with a fresh record.
pub const PAYER_REGISTRATION_V1_MAX_VALIDITY_SECONDS: u64 = 90 * 24 * 60 * 60;
const PAYER_SIGN_DOMAIN: &[u8] = b"ABSL/PAYER/1/payer-sign\0";
const REGISTRAR_SIGN_DOMAIN: &[u8] = b"ABSL/PAYER/1/registrar-sign\0";
const HASH_DOMAIN: &[u8] = b"ABSL/PAYER/1/hash\0";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PayerRegistrationV1 {
    pub chain_genesis_hash: [u8; 32],
    /// x-only key that signs this payer's order intents and appeals.
    pub payer_key: [u8; 32],
    /// x-only key of the authority that admits payers. In the prototype this
    /// is the shared sequencer key; the governing rule is still open.
    pub registrar_key: [u8; 32],
    /// Salted commitment to the payer's private identity dossier. The
    /// registrar gives every key of one business the same commitment: the
    /// per-payer limit is counted per commitment, not per key.
    pub identity_commitment: [u8; 32],
    /// Provider identity this payer belongs to, or all zero for none. A
    /// provider that buys from another provider registers a payer key and
    /// names itself here, so panels can exclude it from that provider's cases.
    pub affiliated_provider_key: [u8; 32],
    pub registered_at: u64,
    pub valid_until: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedPayerRegistrationV1 {
    pub record: PayerRegistrationV1,
    pub payer_signature: [u8; 64],
    pub registrar_signature: [u8; 64],
}

impl PayerRegistrationV1 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash == [0; 32] || self.identity_commitment == [0; 32] {
            return Err(ProtocolError::InvalidPayerRegistration);
        }
        XOnlyPublicKey::from_slice(&self.payer_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        XOnlyPublicKey::from_slice(&self.registrar_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        if self.affiliated_provider_key != [0; 32] {
            XOnlyPublicKey::from_slice(&self.affiliated_provider_key)
                .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        }
        // A payer may not admit itself, and its order-signing key must be
        // separate from any provider identity key it is affiliated with.
        if self.payer_key == self.registrar_key || self.payer_key == self.affiliated_provider_key {
            return Err(ProtocolError::InvalidPayerRegistration);
        }
        if self.registered_at == 0
            || self.valid_until <= self.registered_at
            || self.valid_until - self.registered_at > PAYER_REGISTRATION_V1_MAX_VALIDITY_SECONDS
        {
            return Err(ProtocolError::InvalidPayerRegistration);
        }
        Ok(())
    }

    pub fn has_affiliated_provider(&self) -> bool {
        self.affiliated_provider_key != [0; 32]
    }

    /// True when `now` falls inside the admitted period. This says nothing
    /// about suspension, which is service state and not part of the record.
    pub fn is_valid_at(&self, now: u64) -> bool {
        now >= self.registered_at && now <= self.valid_until
    }

    pub fn encode(&self) -> Result<[u8; PAYER_REGISTRATION_V1_LEN], ProtocolError> {
        self.validate()?;
        let mut out = [0; PAYER_REGISTRATION_V1_LEN];
        let mut cursor = 0;
        append(&mut out, &mut cursor, PAYER_REGISTRATION_V1_TAG);
        append(&mut out, &mut cursor, &self.chain_genesis_hash);
        append(&mut out, &mut cursor, &self.payer_key);
        append(&mut out, &mut cursor, &self.registrar_key);
        append(&mut out, &mut cursor, &self.identity_commitment);
        append(&mut out, &mut cursor, &self.affiliated_provider_key);
        append(&mut out, &mut cursor, &self.registered_at.to_be_bytes());
        append(&mut out, &mut cursor, &self.valid_until.to_be_bytes());
        debug_assert_eq!(cursor, PAYER_REGISTRATION_V1_LEN);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != PAYER_REGISTRATION_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let mut cursor = 0;
        if take::<16>(bytes, &mut cursor) != *PAYER_REGISTRATION_V1_TAG {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let record = Self {
            chain_genesis_hash: take(bytes, &mut cursor),
            payer_key: take(bytes, &mut cursor),
            registrar_key: take(bytes, &mut cursor),
            identity_commitment: take(bytes, &mut cursor),
            affiliated_provider_key: take(bytes, &mut cursor),
            registered_at: u64::from_be_bytes(take(bytes, &mut cursor)),
            valid_until: u64::from_be_bytes(take(bytes, &mut cursor)),
        };
        record.validate()?;
        Ok(record)
    }

    fn payer_digest(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(PAYER_SIGN_DOMAIN);
        hash.update(self.encode()?);
        Ok(hash.finalize().into())
    }

    fn registrar_digest(&self, payer_signature: &[u8; 64]) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(REGISTRAR_SIGN_DOMAIN);
        hash.update(self.encode()?);
        hash.update(payer_signature);
        Ok(hash.finalize().into())
    }

    pub fn record_hash(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(HASH_DOMAIN);
        hash.update(self.encode()?);
        Ok(hash.finalize().into())
    }
}

impl SignedPayerRegistrationV1 {
    /// The payer signs first to prove control of `payer_key`; the registrar
    /// then signs the record together with that signature to admit it.
    pub fn sign(
        record: PayerRegistrationV1,
        payer_secret: &SecretKey,
        registrar_secret: &SecretKey,
    ) -> Result<Self, ProtocolError> {
        let secp = Secp256k1::new();
        let payer_pair = Keypair::from_secret_key(&secp, payer_secret);
        let registrar_pair = Keypair::from_secret_key(&secp, registrar_secret);
        if XOnlyPublicKey::from_keypair(&payer_pair).0.serialize() != record.payer_key {
            return Err(ProtocolError::PayerIdentityMismatch);
        }
        if XOnlyPublicKey::from_keypair(&registrar_pair).0.serialize() != record.registrar_key {
            return Err(ProtocolError::RegistrarIdentityMismatch);
        }
        let payer_signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(record.payer_digest()?), &payer_pair)
            .serialize();
        let registrar_signature = secp
            .sign_schnorr_no_aux_rand(
                &Message::from_digest(record.registrar_digest(&payer_signature)?),
                &registrar_pair,
            )
            .serialize();
        Ok(Self {
            record,
            payer_signature,
            registrar_signature,
        })
    }

    pub fn verify(&self) -> Result<(), ProtocolError> {
        let secp = Secp256k1::verification_only();
        verify_one(
            &secp,
            &self.record.payer_key,
            &self.payer_signature,
            self.record.payer_digest()?,
        )?;
        verify_one(
            &secp,
            &self.record.registrar_key,
            &self.registrar_signature,
            self.record.registrar_digest(&self.payer_signature)?,
        )
    }

    /// Verify both signatures and that the admitting registrar is the one the
    /// caller trusts.
    pub fn verify_from(&self, expected_registrar_key: &[u8; 32]) -> Result<(), ProtocolError> {
        self.verify()?;
        if &self.record.registrar_key != expected_registrar_key {
            return Err(ProtocolError::RegistrarIdentityMismatch);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; SIGNED_PAYER_REGISTRATION_V1_LEN], ProtocolError> {
        self.verify()?;
        let mut out = [0; SIGNED_PAYER_REGISTRATION_V1_LEN];
        out[..PAYER_REGISTRATION_V1_LEN].copy_from_slice(&self.record.encode()?);
        out[PAYER_REGISTRATION_V1_LEN..PAYER_REGISTRATION_V1_LEN + 64]
            .copy_from_slice(&self.payer_signature);
        out[PAYER_REGISTRATION_V1_LEN + 64..].copy_from_slice(&self.registrar_signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SIGNED_PAYER_REGISTRATION_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let record = PayerRegistrationV1::decode(&bytes[..PAYER_REGISTRATION_V1_LEN])?;
        let payer_signature = bytes[PAYER_REGISTRATION_V1_LEN..PAYER_REGISTRATION_V1_LEN + 64]
            .try_into()
            .expect("checked fixed-width signature");
        let registrar_signature = bytes[PAYER_REGISTRATION_V1_LEN + 64..]
            .try_into()
            .expect("checked fixed-width signature");
        let signed = Self {
            record,
            payer_signature,
            registrar_signature,
        };
        signed.verify()?;
        Ok(signed)
    }
}

fn verify_one(
    secp: &Secp256k1<secp256k1::VerifyOnly>,
    key: &[u8; 32],
    signature: &[u8; 64],
    digest: [u8; 32],
) -> Result<(), ProtocolError> {
    let key = XOnlyPublicKey::from_slice(key).map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
    let signature = schnorr::Signature::from_slice(signature)
        .map_err(|_| ProtocolError::InvalidSchnorrSignature)?;
    secp.verify_schnorr(&signature, &Message::from_digest(digest), &key)
        .map_err(|_| ProtocolError::InvalidSchnorrSignature)
}

fn append<const N: usize>(
    out: &mut [u8; PAYER_REGISTRATION_V1_LEN],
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
