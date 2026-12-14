//! Publicly committed, invoice-independent order intent for pool admission.
//!
//! The intent is fixed before the provider creates a Lightning invoice. Its
//! commitment is what a pool-block entry carries; invoice secrets and refund
//! destinations are not included in the public block.

use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use sha2::{Digest, Sha256};

use crate::errors::ProtocolError;

pub const ORDER_INTENT_V1_TAG: &[u8; 16] = b"ABSL-INTENT/1\0\0\0";
pub const ORDER_INTENT_V1_LEN: usize = 16 + 32 + 32 + 32 + 8 + 32 + 32;
const COMMITMENT_DOMAIN: &[u8] = b"ABSL/INTENT/1/commit\0";
pub const SIGNED_ORDER_INTENT_V1_TAG: &[u8; 16] = b"ABSL-SINTENT/1\0\0";
pub const SIGNED_ORDER_INTENT_V1_LEN: usize = 16 + ORDER_INTENT_V1_LEN + 32 + 8 + 8 + 64;
pub const SIGNED_ORDER_INTENT_V1_MAX_LIFETIME_SECONDS: u64 = 180;
const SIGNATURE_DOMAIN: &[u8] = b"ABSL/SIGNED-INTENT/1/sign\0";
const SIGNED_COMMITMENT_DOMAIN: &[u8] = b"ABSL/SIGNED-INTENT/1/commit\0";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrderIntentV1 {
    pub chain_genesis_hash: [u8; 32],
    pub pool_id: [u8; 32],
    pub order_id: [u8; 32],
    pub sats_amount: u64,
    /// Commitment to the payer's on-chain refund script and 32-byte salt.
    pub refund_commitment: [u8; 32],
    /// Fresh wallet nonce; prevents identical requests from sharing a commitment.
    pub wallet_nonce: [u8; 32],
}

impl OrderIntentV1 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash == [0; 32]
            || self.pool_id == [0; 32]
            || self.order_id == [0; 32]
            || self.sats_amount == 0
            || self.refund_commitment == [0; 32]
            || self.wallet_nonce == [0; 32]
        {
            return Err(ProtocolError::InvalidOrderIntent);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; ORDER_INTENT_V1_LEN], ProtocolError> {
        self.validate()?;
        let mut out = [0; ORDER_INTENT_V1_LEN];
        let mut cursor = 0;
        append(&mut out, &mut cursor, ORDER_INTENT_V1_TAG);
        append(&mut out, &mut cursor, &self.chain_genesis_hash);
        append(&mut out, &mut cursor, &self.pool_id);
        append(&mut out, &mut cursor, &self.order_id);
        append(&mut out, &mut cursor, &self.sats_amount.to_be_bytes());
        append(&mut out, &mut cursor, &self.refund_commitment);
        append(&mut out, &mut cursor, &self.wallet_nonce);
        debug_assert_eq!(cursor, ORDER_INTENT_V1_LEN);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != ORDER_INTENT_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let mut cursor = 0;
        if take::<16>(bytes, &mut cursor) != *ORDER_INTENT_V1_TAG {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let intent = Self {
            chain_genesis_hash: take(bytes, &mut cursor),
            pool_id: take(bytes, &mut cursor),
            order_id: take(bytes, &mut cursor),
            sats_amount: u64::from_be_bytes(take(bytes, &mut cursor)),
            refund_commitment: take(bytes, &mut cursor),
            wallet_nonce: take(bytes, &mut cursor),
        };
        intent.validate()?;
        Ok(intent)
    }

    pub fn commitment(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(COMMITMENT_DOMAIN);
        hash.update(self.encode()?);
        Ok(hash.finalize().into())
    }
}

/// Wallet-authenticated authorization to enqueue one order intent. The
/// signature binds the request fields, wallet key, and short validity window.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedOrderIntentV1 {
    pub intent: OrderIntentV1,
    pub wallet_key: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
    pub signature: [u8; 64],
}

impl SignedOrderIntentV1 {
    pub fn sign(
        intent: OrderIntentV1,
        issued_at: u64,
        expires_at: u64,
        secret_key: &SecretKey,
    ) -> Result<Self, ProtocolError> {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, secret_key);
        let wallet_key = XOnlyPublicKey::from_keypair(&keypair).0.serialize();
        let mut signed = Self {
            intent,
            wallet_key,
            issued_at,
            expires_at,
            signature: [0; 64],
        };
        let message = Message::from_digest(signed.signature_digest()?);
        signed.signature = secp
            .sign_schnorr_no_aux_rand(&message, &keypair)
            .serialize();
        signed.validate_fields()?;
        Ok(signed)
    }

    fn validate_fields(&self) -> Result<(), ProtocolError> {
        self.intent.validate()?;
        XOnlyPublicKey::from_slice(&self.wallet_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        if self.issued_at == 0
            || self.expires_at <= self.issued_at
            || self.expires_at - self.issued_at > SIGNED_ORDER_INTENT_V1_MAX_LIFETIME_SECONDS
        {
            return Err(ProtocolError::InvalidOrderIntent);
        }
        Ok(())
    }

    /// Verify the signature and that the sequencer received the request within
    /// its signed validity interval.
    pub fn verify_at(&self, now: u64) -> Result<(), ProtocolError> {
        self.verify()?;
        if now < self.issued_at || now > self.expires_at {
            return Err(ProtocolError::InvalidOrderIntent);
        }
        Ok(())
    }

    pub fn verify(&self) -> Result<(), ProtocolError> {
        self.validate_fields()?;
        let secp = Secp256k1::verification_only();
        let key = XOnlyPublicKey::from_slice(&self.wallet_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        let signature = schnorr::Signature::from_slice(&self.signature)
            .map_err(|_| ProtocolError::InvalidSchnorrSignature)?;
        secp.verify_schnorr(
            &signature,
            &Message::from_digest(self.signature_digest()?),
            &key,
        )
        .map_err(|_| ProtocolError::InvalidSchnorrSignature)
    }

    fn unsigned_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate_fields()?;
        let mut bytes = Vec::with_capacity(SIGNED_ORDER_INTENT_V1_LEN - 64);
        bytes.extend_from_slice(SIGNED_ORDER_INTENT_V1_TAG);
        bytes.extend_from_slice(&self.intent.encode()?);
        bytes.extend_from_slice(&self.wallet_key);
        bytes.extend_from_slice(&self.issued_at.to_be_bytes());
        bytes.extend_from_slice(&self.expires_at.to_be_bytes());
        Ok(bytes)
    }

    fn signature_digest(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(SIGNATURE_DOMAIN);
        hash.update(self.unsigned_bytes()?);
        Ok(hash.finalize().into())
    }

    /// Public-block commitment to the signed request's contents. It binds the
    /// wallet key and validity window without publishing them as block fields.
    pub fn request_commitment(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(SIGNED_COMMITMENT_DOMAIN);
        hash.update(self.unsigned_bytes()?);
        Ok(hash.finalize().into())
    }

    pub fn encode(&self) -> Result<[u8; SIGNED_ORDER_INTENT_V1_LEN], ProtocolError> {
        self.verify()?;
        let unsigned = self.unsigned_bytes()?;
        let mut out = [0; SIGNED_ORDER_INTENT_V1_LEN];
        out[..unsigned.len()].copy_from_slice(&unsigned);
        out[unsigned.len()..].copy_from_slice(&self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SIGNED_ORDER_INTENT_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        if bytes[..16] != *SIGNED_ORDER_INTENT_V1_TAG {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let intent_start = 16;
        let intent_end = intent_start + ORDER_INTENT_V1_LEN;
        let intent = OrderIntentV1::decode(&bytes[intent_start..intent_end])?;
        let mut cursor = intent_end;
        let wallet_key = take(bytes, &mut cursor);
        let issued_at = u64::from_be_bytes(take(bytes, &mut cursor));
        let expires_at = u64::from_be_bytes(take(bytes, &mut cursor));
        let signature = take(bytes, &mut cursor);
        let signed = Self {
            intent,
            wallet_key,
            issued_at,
            expires_at,
            signature,
        };
        signed.verify()?;
        Ok(signed)
    }
}

fn append<const N: usize>(
    out: &mut [u8; ORDER_INTENT_V1_LEN],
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
