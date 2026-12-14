//! Provider signature binding a private invoice's Terms to an accepted pool
//! block entry. The invoice itself is never placed in the public block.

use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use sha2::{Digest, Sha256};

use crate::{
    errors::ProtocolError,
    order_intent::SignedOrderIntentV1,
    pool_block::{PoolBlockDecision, PoolBlockV1},
    terms::TermsV2,
};

pub const INVOICE_BINDING_V1_TAG: &[u8; 16] = b"ABSL-INVOICE/1\0\0";
pub const INVOICE_BINDING_V1_LEN: usize = 264;
pub const SIGNED_INVOICE_BINDING_V1_LEN: usize = INVOICE_BINDING_V1_LEN + 64;
const SIGN_DOMAIN: &[u8] = b"ABSL/INVOICE/1/sign\0";
const HASH_DOMAIN: &[u8] = b"ABSL/INVOICE/1/hash\0";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvoiceBindingV1 {
    pub chain_genesis_hash: [u8; 32],
    pub pool_id: [u8; 32],
    pub accepted_block_hash: [u8; 32],
    pub block_sequence: u64,
    pub queue_sequence: u64,
    pub order_id: [u8; 32],
    pub sats_amount: u64,
    pub request_commitment: [u8; 32],
    pub terms_digest: [u8; 32],
    pub provider_key: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedInvoiceBindingV1 {
    pub record: InvoiceBindingV1,
    pub signature: [u8; 64],
}

impl InvoiceBindingV1 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash == [0; 32]
            || self.pool_id == [0; 32]
            || self.accepted_block_hash == [0; 32]
            || self.block_sequence == 0
            || self.queue_sequence == 0
            || self.order_id == [0; 32]
            || self.sats_amount == 0
            || self.request_commitment == [0; 32]
            || self.terms_digest == [0; 32]
        {
            return Err(ProtocolError::InvalidInvoiceBinding);
        }
        XOnlyPublicKey::from_slice(&self.provider_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; INVOICE_BINDING_V1_LEN], ProtocolError> {
        self.validate()?;
        let mut out = [0; INVOICE_BINDING_V1_LEN];
        let mut cursor = 0;
        append(&mut out, &mut cursor, INVOICE_BINDING_V1_TAG);
        append(&mut out, &mut cursor, &self.chain_genesis_hash);
        append(&mut out, &mut cursor, &self.pool_id);
        append(&mut out, &mut cursor, &self.accepted_block_hash);
        append(&mut out, &mut cursor, &self.block_sequence.to_be_bytes());
        append(&mut out, &mut cursor, &self.queue_sequence.to_be_bytes());
        append(&mut out, &mut cursor, &self.order_id);
        append(&mut out, &mut cursor, &self.sats_amount.to_be_bytes());
        append(&mut out, &mut cursor, &self.request_commitment);
        append(&mut out, &mut cursor, &self.terms_digest);
        append(&mut out, &mut cursor, &self.provider_key);
        debug_assert_eq!(cursor, INVOICE_BINDING_V1_LEN);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != INVOICE_BINDING_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let mut cursor = 0;
        if take::<16>(bytes, &mut cursor) != *INVOICE_BINDING_V1_TAG {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let record = Self {
            chain_genesis_hash: take(bytes, &mut cursor),
            pool_id: take(bytes, &mut cursor),
            accepted_block_hash: take(bytes, &mut cursor),
            block_sequence: u64::from_be_bytes(take(bytes, &mut cursor)),
            queue_sequence: u64::from_be_bytes(take(bytes, &mut cursor)),
            order_id: take(bytes, &mut cursor),
            sats_amount: u64::from_be_bytes(take(bytes, &mut cursor)),
            request_commitment: take(bytes, &mut cursor),
            terms_digest: take(bytes, &mut cursor),
            provider_key: take(bytes, &mut cursor),
        };
        record.validate()?;
        Ok(record)
    }

    pub fn verify_accepted_intent(
        &self,
        block: &PoolBlockV1,
        intent: &SignedOrderIntentV1,
        terms: &TermsV2,
    ) -> Result<(), ProtocolError> {
        intent.verify()?;
        let order_intent = &intent.intent;
        let block_hash = block.block_hash()?;
        let commitment = intent.request_commitment()?;
        let expected = terms.digest()?;
        let matches_entry = block.entries.iter().any(|entry| {
            entry.queue_sequence == self.queue_sequence
                && entry.order_id == self.order_id
                && entry.sats_amount == self.sats_amount
                && entry.request_commitment == self.request_commitment
                && entry.decision == PoolBlockDecision::Accepted
        });
        if self.chain_genesis_hash != block.chain_genesis_hash
            || self.pool_id != block.pool_id
            || self.accepted_block_hash != block_hash
            || self.block_sequence != block.sequence
            || self.order_id != order_intent.order_id
            || self.sats_amount != order_intent.sats_amount
            || self.request_commitment != commitment
            || self.terms_digest != expected
            || block.committed_at < intent.issued_at
            || block.committed_at > intent.expires_at
            || terms.chain_genesis_hash != order_intent.chain_genesis_hash
            || terms.order_id != order_intent.order_id
            || terms.sats_amount != order_intent.sats_amount
            || terms.refund_onchain_commit != order_intent.refund_commitment
            || self.pool_id != order_intent.pool_id
            || terms.collateral_set_hash != order_intent.pool_id
            || !matches_entry
        {
            return Err(ProtocolError::InvalidInvoiceBinding);
        }
        Ok(())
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

impl SignedInvoiceBindingV1 {
    pub fn sign(record: InvoiceBindingV1, secret_key: &SecretKey) -> Result<Self, ProtocolError> {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, secret_key);
        if XOnlyPublicKey::from_keypair(&keypair).0.serialize() != record.provider_key {
            return Err(ProtocolError::ProviderIdentityMismatch);
        }
        let message = Message::from_digest(record.digest()?);
        let signature = secp
            .sign_schnorr_no_aux_rand(&message, &keypair)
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
            &Message::from_digest(self.record.digest()?),
            &key,
        )
        .map_err(|_| ProtocolError::InvalidSchnorrSignature)
    }

    pub fn encode(&self) -> Result<[u8; SIGNED_INVOICE_BINDING_V1_LEN], ProtocolError> {
        self.verify()?;
        let mut out = [0; SIGNED_INVOICE_BINDING_V1_LEN];
        out[..INVOICE_BINDING_V1_LEN].copy_from_slice(&self.record.encode()?);
        out[INVOICE_BINDING_V1_LEN..].copy_from_slice(&self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SIGNED_INVOICE_BINDING_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let record = InvoiceBindingV1::decode(&bytes[..INVOICE_BINDING_V1_LEN])?;
        let signature = bytes[INVOICE_BINDING_V1_LEN..]
            .try_into()
            .expect("checked fixed-width signature");
        let signed = Self { record, signature };
        signed.verify()?;
        Ok(signed)
    }
}

fn append<const N: usize>(
    out: &mut [u8; INVOICE_BINDING_V1_LEN],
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
