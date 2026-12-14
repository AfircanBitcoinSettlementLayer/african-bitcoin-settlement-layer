//! Draft ABSL-PBLOCK/1 provider-signed payer block.
//!
//! A provider may refuse new orders from a payer in its own pool. This record
//! is that instruction, signed by the pool's provider key. It is scoped to one
//! pool: it does not suspend the payer anywhere else, and it does not touch
//! orders that are already queued or open, which stay protected by the pool's
//! collateral. The same record with `blocked = false` lifts the block.
//!
//! What it proves: the holder of the provider key issued this instruction at
//! about `issued_at`. It says nothing about why, and it is not a finding
//! against the payer.

use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use sha2::{Digest, Sha256};

use crate::errors::ProtocolError;

pub const PAYER_BLOCK_V1_TAG: &[u8; 16] = b"ABSL-PBLOCK/1\0\0\0";
pub const PAYER_BLOCK_V1_LEN: usize = 16 + 32 + 32 + 32 + 32 + 1 + 8;
pub const SIGNED_PAYER_BLOCK_V1_LEN: usize = PAYER_BLOCK_V1_LEN + 64;
const SIGN_DOMAIN: &[u8] = b"ABSL/PBLOCK/1/sign\0";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PayerBlockV1 {
    pub chain_genesis_hash: [u8; 32],
    pub pool_id: [u8; 32],
    pub provider_key: [u8; 32],
    pub payer_key: [u8; 32],
    /// `true` refuses new orders from the payer; `false` lifts the block.
    pub blocked: bool,
    /// Unix seconds. A pool applies an instruction only if it is newer than
    /// the last one it holds for the same payer, so an old record cannot be
    /// replayed to undo a later one.
    pub issued_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedPayerBlockV1 {
    pub record: PayerBlockV1,
    pub signature: [u8; 64],
}

impl PayerBlockV1 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash == [0; 32]
            || self.pool_id == [0; 32]
            || self.issued_at == 0
            || self.provider_key == self.payer_key
        {
            return Err(ProtocolError::InvalidPayerBlock);
        }
        for key in [&self.provider_key, &self.payer_key] {
            XOnlyPublicKey::from_slice(key).map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; PAYER_BLOCK_V1_LEN], ProtocolError> {
        self.validate()?;
        let mut out = [0; PAYER_BLOCK_V1_LEN];
        out[..16].copy_from_slice(PAYER_BLOCK_V1_TAG);
        out[16..48].copy_from_slice(&self.chain_genesis_hash);
        out[48..80].copy_from_slice(&self.pool_id);
        out[80..112].copy_from_slice(&self.provider_key);
        out[112..144].copy_from_slice(&self.payer_key);
        out[144] = u8::from(self.blocked);
        out[145..153].copy_from_slice(&self.issued_at.to_be_bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != PAYER_BLOCK_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        if &bytes[..16] != PAYER_BLOCK_V1_TAG {
            return Err(ProtocolError::InvalidPayerBlock);
        }
        let field = |start: usize| -> [u8; 32] {
            bytes[start..start + 32]
                .try_into()
                .expect("fixed-width fields are bounded by the checked record length")
        };
        let blocked = match bytes[144] {
            0 => false,
            1 => true,
            _ => return Err(ProtocolError::InvalidPayerBlock),
        };
        let record = Self {
            chain_genesis_hash: field(16),
            pool_id: field(48),
            provider_key: field(80),
            payer_key: field(112),
            blocked,
            issued_at: u64::from_be_bytes(
                bytes[145..153]
                    .try_into()
                    .expect("fixed-width fields are bounded by the checked record length"),
            ),
        };
        record.validate()?;
        Ok(record)
    }

    fn sign_digest(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(SIGN_DOMAIN);
        hash.update(self.encode()?);
        Ok(hash.finalize().into())
    }
}

impl SignedPayerBlockV1 {
    pub fn sign(record: PayerBlockV1, provider_secret: &SecretKey) -> Result<Self, ProtocolError> {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, provider_secret);
        if XOnlyPublicKey::from_keypair(&keypair).0.serialize() != record.provider_key {
            return Err(ProtocolError::InvalidPayerBlock);
        }
        let signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(record.sign_digest()?), &keypair)
            .serialize();
        Ok(Self { record, signature })
    }

    pub fn verify(&self) -> Result<(), ProtocolError> {
        let secp = Secp256k1::verification_only();
        let key = XOnlyPublicKey::from_slice(&self.record.provider_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        let signature = schnorr::Signature::from_slice(&self.signature)
            .map_err(|_| ProtocolError::InvalidSchnorrSignature)?;
        secp.verify_schnorr(
            &signature,
            &Message::from_digest(self.record.sign_digest()?),
            &key,
        )
        .map_err(|_| ProtocolError::InvalidSchnorrSignature)
    }

    pub fn encode(&self) -> Result<[u8; SIGNED_PAYER_BLOCK_V1_LEN], ProtocolError> {
        self.verify()?;
        let mut out = [0; SIGNED_PAYER_BLOCK_V1_LEN];
        out[..PAYER_BLOCK_V1_LEN].copy_from_slice(&self.record.encode()?);
        out[PAYER_BLOCK_V1_LEN..].copy_from_slice(&self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SIGNED_PAYER_BLOCK_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let record = PayerBlockV1::decode(&bytes[..PAYER_BLOCK_V1_LEN])?;
        let signature = bytes[PAYER_BLOCK_V1_LEN..]
            .try_into()
            .expect("checked fixed-width signature");
        let signed = Self { record, signature };
        signed.verify()?;
        Ok(signed)
    }
}
