//! Draft ABSL-BLOCKSIGN/1: a pool's key holders sign each block.
//!
//! A pool's sequencer proposes a block every minute. The block counts only
//! when as many of the pool's key holders as its collateral needs have signed
//! it: two of three at stage one, four of five at stage two, six of nine at
//! stage three. Until then no order in it is accepted and no next block is
//! made.
//!
//! Each signature also pins the pool's order events up to the block: how
//! many there are and the hash of the last. So when the provider reported
//! the fiat paid, when a payer appealed, and when collateral was freed are
//! fixed by the key holders too, not by the sequencer alone. A key holder
//! signs only if every new event's time is no earlier than it could be, and
//! if no appeal it holds is missing or overridden by a release.
//!
//! Each key holder checks the proposal before it signs: that it follows the
//! last block it signed, and that it leaves out no order the key holder has
//! seen waiting for longer than [`MAX_ORDER_WAIT_SECONDS`]. A key holder sees
//! waiting orders in the service's public queue, and from payers whose wallet
//! sends it an order that no block has answered after that long. So one
//! sequencer cannot quietly delay or drop an order: every order is answered
//! in a block, accepted or refused with a reason.

use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use sha2::{Digest, Sha256};

use crate::errors::ProtocolError;

/// How long an order may wait for a block before a key holder refuses to
/// sign blocks that leave it out.
pub const MAX_ORDER_WAIT_SECONDS: u64 = 120;

/// How long the sequencer waits for the key holders to sign a proposal
/// before it proposes the block again with the orders waiting then.
pub const PROPOSAL_RETRY_SECONDS: u64 = 60;

pub const BLOCK_SIGNATURE_V1_TAG: &[u8; 16] = b"ABSL-BLOCKSIGN/1";
pub const BLOCK_SIGNATURE_V1_LEN: usize = 16 + 32 * 5 + 8 * 3;

/// How far back a new order event's time may be from when a key holder
/// first sees it in a proposal: the events of the last minute, and a margin.
pub const MAX_EVENT_AGE_SECONDS: u64 = 150;
pub const SIGNED_BLOCK_SIGNATURE_V1_LEN: usize = BLOCK_SIGNATURE_V1_LEN + 64;
const BLOCK_SIGNATURE_SIGN_DOMAIN: &[u8] = b"ABSL/BLOCKSIGN/1/sign\0";

/// One key holder's signature on one pool block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockSignatureV1 {
    pub chain_genesis_hash: [u8; 32],
    pub pool_id: [u8; 32],
    pub block_sequence: u64,
    pub block_hash: [u8; 32],
    /// The key holder's committee key on the pool's collateral. It signs.
    pub committee_key: [u8; 32],
    pub signed_at: u64,
    /// The pool's order events up to this block: their count and the hash
    /// of the last one (zero when there are none).
    pub event_count: u64,
    pub event_hash: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedBlockSignatureV1 {
    pub record: BlockSignatureV1,
    pub signature: [u8; 64],
}

impl BlockSignatureV1 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash == [0; 32]
            || self.pool_id == [0; 32]
            || self.block_sequence == 0
            || self.block_hash == [0; 32]
            || self.signed_at == 0
            || (self.event_count == 0) != (self.event_hash == [0; 32])
        {
            return Err(ProtocolError::InvalidBlockSignature);
        }
        XOnlyPublicKey::from_slice(&self.committee_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; BLOCK_SIGNATURE_V1_LEN], ProtocolError> {
        self.validate()?;
        let mut out = [0; BLOCK_SIGNATURE_V1_LEN];
        out[..16].copy_from_slice(BLOCK_SIGNATURE_V1_TAG);
        out[16..48].copy_from_slice(&self.chain_genesis_hash);
        out[48..80].copy_from_slice(&self.pool_id);
        out[80..88].copy_from_slice(&self.block_sequence.to_be_bytes());
        out[88..120].copy_from_slice(&self.block_hash);
        out[120..152].copy_from_slice(&self.committee_key);
        out[152..160].copy_from_slice(&self.signed_at.to_be_bytes());
        out[160..168].copy_from_slice(&self.event_count.to_be_bytes());
        out[168..200].copy_from_slice(&self.event_hash);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != BLOCK_SIGNATURE_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        if &bytes[..16] != BLOCK_SIGNATURE_V1_TAG {
            return Err(ProtocolError::InvalidBlockSignature);
        }
        let field = |at: usize| -> [u8; 32] {
            bytes[at..at + 32]
                .try_into()
                .expect("bounded by the checked record length")
        };
        let number = |at: usize| {
            u64::from_be_bytes(
                bytes[at..at + 8]
                    .try_into()
                    .expect("bounded by the checked record length"),
            )
        };
        let record = Self {
            chain_genesis_hash: field(16),
            pool_id: field(48),
            block_sequence: number(80),
            block_hash: field(88),
            committee_key: field(120),
            signed_at: number(152),
            event_count: number(160),
            event_hash: field(168),
        };
        record.validate()?;
        Ok(record)
    }

    fn sign_digest(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(BLOCK_SIGNATURE_SIGN_DOMAIN);
        hash.update(self.encode()?);
        Ok(hash.finalize().into())
    }
}

impl SignedBlockSignatureV1 {
    pub fn sign(record: BlockSignatureV1, committee_secret: &SecretKey) -> Result<Self, ProtocolError> {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, committee_secret);
        if XOnlyPublicKey::from_keypair(&keypair).0.serialize() != record.committee_key {
            return Err(ProtocolError::InvalidBlockSignature);
        }
        let signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(record.sign_digest()?), &keypair)
            .serialize();
        Ok(Self { record, signature })
    }

    pub fn verify(&self) -> Result<(), ProtocolError> {
        let secp = Secp256k1::verification_only();
        let key = XOnlyPublicKey::from_slice(&self.record.committee_key)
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

    pub fn encode(&self) -> Result<[u8; SIGNED_BLOCK_SIGNATURE_V1_LEN], ProtocolError> {
        self.verify()?;
        let mut out = [0; SIGNED_BLOCK_SIGNATURE_V1_LEN];
        out[..BLOCK_SIGNATURE_V1_LEN].copy_from_slice(&self.record.encode()?);
        out[BLOCK_SIGNATURE_V1_LEN..].copy_from_slice(&self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SIGNED_BLOCK_SIGNATURE_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let signed = Self {
            record: BlockSignatureV1::decode(&bytes[..BLOCK_SIGNATURE_V1_LEN])?,
            signature: bytes[BLOCK_SIGNATURE_V1_LEN..]
                .try_into()
                .expect("bounded by the checked record length"),
        };
        signed.verify()?;
        Ok(signed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(seed: u8) -> SecretKey {
        SecretKey::from_slice(&[seed; 32]).unwrap()
    }

    fn key(seed: u8) -> [u8; 32] {
        XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), &secret(seed)))
            .0
            .serialize()
    }

    #[test]
    fn a_block_signature_round_trips_and_binds_every_field() {
        let record = BlockSignatureV1 {
            chain_genesis_hash: [1; 32],
            pool_id: [2; 32],
            block_sequence: 7,
            block_hash: [3; 32],
            committee_key: key(5),
            signed_at: 1_000,
            event_count: 4,
            event_hash: [8; 32],
        };
        let signed = SignedBlockSignatureV1::sign(record.clone(), &secret(5)).unwrap();
        let bytes = signed.encode().unwrap();
        assert_eq!(bytes.len(), SIGNED_BLOCK_SIGNATURE_V1_LEN);
        assert_eq!(SignedBlockSignatureV1::decode(&bytes).unwrap(), signed);
        // Only the committee key's own secret can sign.
        assert!(SignedBlockSignatureV1::sign(record, &secret(6)).is_err());
        // Any changed byte breaks the signature.
        for at in [20, 50, 85, 90, 155, 165, 190] {
            let mut changed = bytes;
            changed[at] ^= 1;
            assert!(SignedBlockSignatureV1::decode(&changed).is_err());
        }
    }
}
