//! Draft ABSL-PROVIDER/1 provider admission and ABSL-SEAT/1 committee seat.
//!
//! A pool's collateral is guarded by committee keys. A bare key says nothing
//! about who holds it, so the rules on committee membership (one seat per
//! operator, none for the pool's own provider, a limited number of wallet
//! seats, a minimum number of providers in the network) need two records.
//!
//! `ABSL-PROVIDER/1` admits a provider to the network for a bounded period. It
//! proves the provider controls `provider_key` and that the named registrar
//! admitted it. It does not prove legal identity, a licence, or solvency.
//!
//! `ABSL-SEAT/1` binds one committee key to the operator that holds it, for
//! one provider's pool. It is signed by the operator's identity key and by the
//! committee key, so neither can be named without its holder's consent. It
//! does not prove the two keys are stored apart or that the operator is
//! independent of the pool's provider.

use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use sha2::{Digest, Sha256};

use crate::errors::ProtocolError;

pub const PROVIDER_ADMISSION_V1_TAG: &[u8; 16] = b"ABSL-PROVIDER/1\0";
pub const PROVIDER_ADMISSION_V1_LEN: usize = 16 + 32 * 4 + 8 + 8;
pub const SIGNED_PROVIDER_ADMISSION_V1_LEN: usize = PROVIDER_ADMISSION_V1_LEN + 64 + 64;
/// An admission may not outlive one working epoch (about 90 days).
pub const PROVIDER_ADMISSION_V1_MAX_VALIDITY_SECONDS: u64 = 90 * 24 * 60 * 60;
const PROVIDER_SIGN_DOMAIN: &[u8] = b"ABSL/PROVIDER/1/provider-sign\0";
const PROVIDER_REGISTRAR_SIGN_DOMAIN: &[u8] = b"ABSL/PROVIDER/1/registrar-sign\0";

pub const COMMITTEE_SEAT_V1_TAG: &[u8; 16] = b"ABSL-SEAT/1\0\0\0\0\0";
pub const COMMITTEE_SEAT_V1_LEN: usize = 16 + 32 * 4 + 1 + 8;
pub const SIGNED_COMMITTEE_SEAT_V1_LEN: usize = COMMITTEE_SEAT_V1_LEN + 64 + 64;
const SEAT_OPERATOR_SIGN_DOMAIN: &[u8] = b"ABSL/SEAT/1/operator-sign\0";
const SEAT_KEY_SIGN_DOMAIN: &[u8] = b"ABSL/SEAT/1/committee-key-sign\0";

fn field(bytes: &[u8], start: usize) -> [u8; 32] {
    bytes[start..start + 32]
        .try_into()
        .expect("fixed-width fields are bounded by the checked record length")
}

fn number(bytes: &[u8], start: usize) -> u64 {
    u64::from_be_bytes(
        bytes[start..start + 8]
            .try_into()
            .expect("fixed-width fields are bounded by the checked record length"),
    )
}

fn digest(domain: &[u8], record: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(record);
    hash.finalize().into()
}

fn sign_as(
    expected_key: &[u8; 32],
    secret: &SecretKey,
    digest: [u8; 32],
    error: ProtocolError,
) -> Result<[u8; 64], ProtocolError> {
    let secp = Secp256k1::new();
    let keypair = Keypair::from_secret_key(&secp, secret);
    if XOnlyPublicKey::from_keypair(&keypair).0.serialize() != *expected_key {
        return Err(error);
    }
    Ok(secp
        .sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair)
        .serialize())
}

fn verify_as(key: &[u8; 32], signature: &[u8; 64], digest: [u8; 32]) -> Result<(), ProtocolError> {
    let key = XOnlyPublicKey::from_slice(key).map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
    let signature = schnorr::Signature::from_slice(signature)
        .map_err(|_| ProtocolError::InvalidSchnorrSignature)?;
    Secp256k1::verification_only()
        .verify_schnorr(&signature, &Message::from_digest(digest), &key)
        .map_err(|_| ProtocolError::InvalidSchnorrSignature)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderAdmissionV1 {
    pub chain_genesis_hash: [u8; 32],
    /// The provider's x-only identity key, the same key its pool registers.
    pub provider_key: [u8; 32],
    /// x-only key of the authority that admits providers. In the prototype
    /// this is the shared sequencer key; the governing rule is still open.
    pub registrar_key: [u8; 32],
    /// Salted commitment to the provider's private identity dossier.
    pub identity_commitment: [u8; 32],
    pub registered_at: u64,
    pub valid_until: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedProviderAdmissionV1 {
    pub record: ProviderAdmissionV1,
    pub provider_signature: [u8; 64],
    pub registrar_signature: [u8; 64],
}

impl ProviderAdmissionV1 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash == [0; 32]
            || self.identity_commitment == [0; 32]
            || self.provider_key == self.registrar_key
            || self.registered_at == 0
            || self.valid_until <= self.registered_at
            || self.valid_until - self.registered_at > PROVIDER_ADMISSION_V1_MAX_VALIDITY_SECONDS
        {
            return Err(ProtocolError::InvalidProviderAdmission);
        }
        for key in [&self.provider_key, &self.registrar_key] {
            XOnlyPublicKey::from_slice(key).map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        }
        Ok(())
    }

    #[must_use]
    pub const fn is_valid_at(&self, now: u64) -> bool {
        now >= self.registered_at && now < self.valid_until
    }

    pub fn encode(&self) -> Result<[u8; PROVIDER_ADMISSION_V1_LEN], ProtocolError> {
        self.validate()?;
        let mut out = [0; PROVIDER_ADMISSION_V1_LEN];
        out[..16].copy_from_slice(PROVIDER_ADMISSION_V1_TAG);
        out[16..48].copy_from_slice(&self.chain_genesis_hash);
        out[48..80].copy_from_slice(&self.provider_key);
        out[80..112].copy_from_slice(&self.registrar_key);
        out[112..144].copy_from_slice(&self.identity_commitment);
        out[144..152].copy_from_slice(&self.registered_at.to_be_bytes());
        out[152..160].copy_from_slice(&self.valid_until.to_be_bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != PROVIDER_ADMISSION_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        if &bytes[..16] != PROVIDER_ADMISSION_V1_TAG {
            return Err(ProtocolError::InvalidProviderAdmission);
        }
        let record = Self {
            chain_genesis_hash: field(bytes, 16),
            provider_key: field(bytes, 48),
            registrar_key: field(bytes, 80),
            identity_commitment: field(bytes, 112),
            registered_at: number(bytes, 144),
            valid_until: number(bytes, 152),
        };
        record.validate()?;
        Ok(record)
    }
}

impl SignedProviderAdmissionV1 {
    pub fn sign(
        record: ProviderAdmissionV1,
        provider_secret: &SecretKey,
        registrar_secret: &SecretKey,
    ) -> Result<Self, ProtocolError> {
        let bytes = record.encode()?;
        let provider_signature = sign_as(
            &record.provider_key,
            provider_secret,
            digest(PROVIDER_SIGN_DOMAIN, &bytes),
            ProtocolError::InvalidProviderAdmission,
        )?;
        let registrar_signature = sign_as(
            &record.registrar_key,
            registrar_secret,
            digest(PROVIDER_REGISTRAR_SIGN_DOMAIN, &bytes),
            ProtocolError::InvalidProviderAdmission,
        )?;
        Ok(Self {
            record,
            provider_signature,
            registrar_signature,
        })
    }

    pub fn verify(&self) -> Result<(), ProtocolError> {
        let bytes = self.record.encode()?;
        verify_as(
            &self.record.provider_key,
            &self.provider_signature,
            digest(PROVIDER_SIGN_DOMAIN, &bytes),
        )?;
        verify_as(
            &self.record.registrar_key,
            &self.registrar_signature,
            digest(PROVIDER_REGISTRAR_SIGN_DOMAIN, &bytes),
        )
    }

    /// Verify both signatures and that the registrar is the trusted one.
    pub fn verify_from(&self, trusted_registrar_key: &[u8; 32]) -> Result<(), ProtocolError> {
        if &self.record.registrar_key != trusted_registrar_key {
            return Err(ProtocolError::InvalidProviderAdmission);
        }
        self.verify()
    }

    pub fn encode(&self) -> Result<[u8; SIGNED_PROVIDER_ADMISSION_V1_LEN], ProtocolError> {
        self.verify()?;
        let mut out = [0; SIGNED_PROVIDER_ADMISSION_V1_LEN];
        out[..PROVIDER_ADMISSION_V1_LEN].copy_from_slice(&self.record.encode()?);
        out[PROVIDER_ADMISSION_V1_LEN..PROVIDER_ADMISSION_V1_LEN + 64]
            .copy_from_slice(&self.provider_signature);
        out[PROVIDER_ADMISSION_V1_LEN + 64..].copy_from_slice(&self.registrar_signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SIGNED_PROVIDER_ADMISSION_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let signed = Self {
            record: ProviderAdmissionV1::decode(&bytes[..PROVIDER_ADMISSION_V1_LEN])?,
            provider_signature: bytes[PROVIDER_ADMISSION_V1_LEN..PROVIDER_ADMISSION_V1_LEN + 64]
                .try_into()
                .expect("checked fixed-width signature"),
            registrar_signature: bytes[PROVIDER_ADMISSION_V1_LEN + 64..]
                .try_into()
                .expect("checked fixed-width signature"),
        };
        signed.verify()?;
        Ok(signed)
    }
}

/// What kind of operator holds a committee seat.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SeatHolderClass {
    /// An admitted provider. Wire code 1.
    Provider,
    /// A registered payer: a wallet, an NGO, a betting company. Wire code 2.
    Wallet,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitteeSeatV1 {
    pub chain_genesis_hash: [u8; 32],
    /// Identity key of the provider whose pool this seat guards.
    pub pool_provider_key: [u8; 32],
    /// Identity key of the operator holding the seat: an admitted provider's
    /// key or a registered payer's key.
    pub operator_key: [u8; 32],
    /// The x-only key that appears in the pool's collateral script.
    pub committee_key: [u8; 32],
    pub class: SeatHolderClass,
    pub issued_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedCommitteeSeatV1 {
    pub record: CommitteeSeatV1,
    pub operator_signature: [u8; 64],
    pub committee_key_signature: [u8; 64],
}

impl CommitteeSeatV1 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        // The pool's own provider holds no seat, and the three keys are three
        // roles: identity keys never double as committee signing keys.
        if self.chain_genesis_hash == [0; 32]
            || self.issued_at == 0
            || self.operator_key == self.pool_provider_key
            || self.committee_key == self.pool_provider_key
            || self.committee_key == self.operator_key
        {
            return Err(ProtocolError::InvalidCommitteeSeat);
        }
        for key in [
            &self.pool_provider_key,
            &self.operator_key,
            &self.committee_key,
        ] {
            XOnlyPublicKey::from_slice(key).map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; COMMITTEE_SEAT_V1_LEN], ProtocolError> {
        self.validate()?;
        let mut out = [0; COMMITTEE_SEAT_V1_LEN];
        out[..16].copy_from_slice(COMMITTEE_SEAT_V1_TAG);
        out[16..48].copy_from_slice(&self.chain_genesis_hash);
        out[48..80].copy_from_slice(&self.pool_provider_key);
        out[80..112].copy_from_slice(&self.operator_key);
        out[112..144].copy_from_slice(&self.committee_key);
        out[144] = match self.class {
            SeatHolderClass::Provider => 1,
            SeatHolderClass::Wallet => 2,
        };
        out[145..153].copy_from_slice(&self.issued_at.to_be_bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != COMMITTEE_SEAT_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        if &bytes[..16] != COMMITTEE_SEAT_V1_TAG {
            return Err(ProtocolError::InvalidCommitteeSeat);
        }
        let record = Self {
            chain_genesis_hash: field(bytes, 16),
            pool_provider_key: field(bytes, 48),
            operator_key: field(bytes, 80),
            committee_key: field(bytes, 112),
            class: match bytes[144] {
                1 => SeatHolderClass::Provider,
                2 => SeatHolderClass::Wallet,
                _ => return Err(ProtocolError::InvalidCommitteeSeat),
            },
            issued_at: number(bytes, 145),
        };
        record.validate()?;
        Ok(record)
    }
}

impl SignedCommitteeSeatV1 {
    pub fn sign(
        record: CommitteeSeatV1,
        operator_secret: &SecretKey,
        committee_key_secret: &SecretKey,
    ) -> Result<Self, ProtocolError> {
        let bytes = record.encode()?;
        let operator_signature = sign_as(
            &record.operator_key,
            operator_secret,
            digest(SEAT_OPERATOR_SIGN_DOMAIN, &bytes),
            ProtocolError::InvalidCommitteeSeat,
        )?;
        let committee_key_signature = sign_as(
            &record.committee_key,
            committee_key_secret,
            digest(SEAT_KEY_SIGN_DOMAIN, &bytes),
            ProtocolError::InvalidCommitteeSeat,
        )?;
        Ok(Self {
            record,
            operator_signature,
            committee_key_signature,
        })
    }

    pub fn verify(&self) -> Result<(), ProtocolError> {
        let bytes = self.record.encode()?;
        verify_as(
            &self.record.operator_key,
            &self.operator_signature,
            digest(SEAT_OPERATOR_SIGN_DOMAIN, &bytes),
        )?;
        verify_as(
            &self.record.committee_key,
            &self.committee_key_signature,
            digest(SEAT_KEY_SIGN_DOMAIN, &bytes),
        )
    }

    pub fn encode(&self) -> Result<[u8; SIGNED_COMMITTEE_SEAT_V1_LEN], ProtocolError> {
        self.verify()?;
        let mut out = [0; SIGNED_COMMITTEE_SEAT_V1_LEN];
        out[..COMMITTEE_SEAT_V1_LEN].copy_from_slice(&self.record.encode()?);
        out[COMMITTEE_SEAT_V1_LEN..COMMITTEE_SEAT_V1_LEN + 64]
            .copy_from_slice(&self.operator_signature);
        out[COMMITTEE_SEAT_V1_LEN + 64..].copy_from_slice(&self.committee_key_signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SIGNED_COMMITTEE_SEAT_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let signed = Self {
            record: CommitteeSeatV1::decode(&bytes[..COMMITTEE_SEAT_V1_LEN])?,
            operator_signature: bytes[COMMITTEE_SEAT_V1_LEN..COMMITTEE_SEAT_V1_LEN + 64]
                .try_into()
                .expect("checked fixed-width signature"),
            committee_key_signature: bytes[COMMITTEE_SEAT_V1_LEN + 64..]
                .try_into()
                .expect("checked fixed-width signature"),
        };
        signed.verify()?;
        Ok(signed)
    }
}
