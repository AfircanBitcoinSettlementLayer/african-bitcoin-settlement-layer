//! Draft ABSL-RELAY/1 signed relay-access request.
//!
//! The sequencer relays an order's private package (signed intent, invoice,
//! Terms, invoice binding and fiat offer) between the payer and the provider.
//! Those records are party-only, so a read must prove which party is asking.
//! The caller signs this short-lived record with the key it already uses for
//! the order: the payer's intent key or the pool's provider key.
//!
//! What it proves: the holder of `party_key` asked for this order's private
//! package at about `issued_at`. What it does not prove: that the transport is
//! confidential. Without TLS a captured request can be replayed until it
//! lapses, so this is not a substitute for transport security.

use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use sha2::{Digest, Sha256};

use crate::errors::ProtocolError;

pub const RELAY_ACCESS_V1_TAG: &[u8; 16] = b"ABSL-RELAY/1\0\0\0\0";
pub const RELAY_ACCESS_V1_LEN: usize = 16 + 32 + 32 + 32 + 8;
pub const SIGNED_RELAY_ACCESS_V1_LEN: usize = RELAY_ACCESS_V1_LEN + 64;
/// A request is honoured only this many seconds either side of `issued_at`.
pub const RELAY_ACCESS_V1_MAX_SKEW_SECONDS: u64 = 60;
const SIGN_DOMAIN: &[u8] = b"ABSL/RELAY/1/sign\0";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayAccessV1 {
    pub pool_id: [u8; 32],
    pub order_id: [u8; 32],
    pub party_key: [u8; 32],
    pub issued_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedRelayAccessV1 {
    pub access: RelayAccessV1,
    pub signature: [u8; 64],
}

impl RelayAccessV1 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.pool_id == [0; 32] || self.order_id == [0; 32] || self.issued_at == 0 {
            return Err(ProtocolError::InvalidRelayAccess);
        }
        XOnlyPublicKey::from_slice(&self.party_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; RELAY_ACCESS_V1_LEN], ProtocolError> {
        self.validate()?;
        let mut out = [0; RELAY_ACCESS_V1_LEN];
        out[..16].copy_from_slice(RELAY_ACCESS_V1_TAG);
        out[16..48].copy_from_slice(&self.pool_id);
        out[48..80].copy_from_slice(&self.order_id);
        out[80..112].copy_from_slice(&self.party_key);
        out[112..120].copy_from_slice(&self.issued_at.to_be_bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != RELAY_ACCESS_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        if &bytes[..16] != RELAY_ACCESS_V1_TAG {
            return Err(ProtocolError::InvalidRelayAccess);
        }
        let field = |start: usize| -> [u8; 32] {
            bytes[start..start + 32]
                .try_into()
                .expect("fixed-width fields are bounded by the checked record length")
        };
        let record = Self {
            pool_id: field(16),
            order_id: field(48),
            party_key: field(80),
            issued_at: u64::from_be_bytes(
                bytes[112..120]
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

impl SignedRelayAccessV1 {
    pub fn sign(access: RelayAccessV1, party_secret: &SecretKey) -> Result<Self, ProtocolError> {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, party_secret);
        if XOnlyPublicKey::from_keypair(&keypair).0.serialize() != access.party_key {
            return Err(ProtocolError::InvalidRelayAccess);
        }
        let signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(access.sign_digest()?), &keypair)
            .serialize();
        Ok(Self { access, signature })
    }

    /// Verify the signature only. Use [`Self::verify_for`] at a relay.
    pub fn verify(&self) -> Result<(), ProtocolError> {
        let secp = Secp256k1::verification_only();
        let key = XOnlyPublicKey::from_slice(&self.access.party_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        let signature = schnorr::Signature::from_slice(&self.signature)
            .map_err(|_| ProtocolError::InvalidSchnorrSignature)?;
        secp.verify_schnorr(
            &signature,
            &Message::from_digest(self.access.sign_digest()?),
            &key,
        )
        .map_err(|_| ProtocolError::InvalidSchnorrSignature)
    }

    /// Relay-side check: valid signature, this exact pool and order, and a
    /// timestamp within the allowed skew of the relay's own clock. The caller
    /// still decides whether `party_key` is a party to the order.
    pub fn verify_for(
        &self,
        pool_id: &[u8; 32],
        order_id: &[u8; 32],
        now: u64,
    ) -> Result<(), ProtocolError> {
        self.verify()?;
        if &self.access.pool_id != pool_id
            || &self.access.order_id != order_id
            || self.access.issued_at.abs_diff(now) > RELAY_ACCESS_V1_MAX_SKEW_SECONDS
        {
            return Err(ProtocolError::InvalidRelayAccess);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; SIGNED_RELAY_ACCESS_V1_LEN], ProtocolError> {
        self.verify()?;
        let mut out = [0; SIGNED_RELAY_ACCESS_V1_LEN];
        out[..RELAY_ACCESS_V1_LEN].copy_from_slice(&self.access.encode()?);
        out[RELAY_ACCESS_V1_LEN..].copy_from_slice(&self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SIGNED_RELAY_ACCESS_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let access = RelayAccessV1::decode(&bytes[..RELAY_ACCESS_V1_LEN])?;
        let signature = bytes[RELAY_ACCESS_V1_LEN..]
            .try_into()
            .expect("checked fixed-width signature");
        let signed = Self { access, signature };
        signed.verify()?;
        Ok(signed)
    }
}
