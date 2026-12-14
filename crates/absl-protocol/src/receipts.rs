//! Payer payment-claim receipt wire format.

use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use sha2::{Digest, Sha256};

use crate::{errors::ProtocolError, terms::TermsV2};

pub const PAYER_RECEIPT_V1_TAG: &[u8; 14] = b"ABSL-PAYMENT/1";
pub const PAYER_RECEIPT_V1_LEN: usize = 214;
pub const SIGNED_PAYER_RECEIPT_V1_LEN: usize = PAYER_RECEIPT_V1_LEN + 64;
const SIGNING_DOMAIN: &[u8] = b"ABSL/PAYMENT/1/sign\0";

/// Payer-wallet attestation that its owner says this invoice was paid.
///
/// The signed record intentionally contains no preimage. A matching preimage
/// does not independently prove settlement to an outside verifier because the
/// invoice creator already knows it. This receipt proves only that the holder
/// of `payer_key` signed a payment claim for these exact Terms.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PayerPaymentReceiptV1 {
    pub chain_genesis_hash: [u8; 32],
    pub payer_key: [u8; 32],
    pub order_id: [u8; 32],
    pub terms_digest: [u8; 32],
    pub payment_hash: [u8; 32],
    pub sats_amount: u64,
    /// Fresh random idempotency/report identifier chosen by the payer wallet.
    pub report_id: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedPayerPaymentReceiptV1 {
    pub record: PayerPaymentReceiptV1,
    pub signature: [u8; 64],
}

impl PayerPaymentReceiptV1 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.sats_amount == 0 {
            return Err(ProtocolError::ZeroAmount);
        }
        for identifier in [
            &self.chain_genesis_hash,
            &self.order_id,
            &self.terms_digest,
            &self.payment_hash,
            &self.report_id,
        ] {
            if identifier.iter().all(|byte| *byte == 0) {
                return Err(ProtocolError::ZeroIdentifier);
            }
        }
        XOnlyPublicKey::from_slice(&self.payer_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; PAYER_RECEIPT_V1_LEN], ProtocolError> {
        self.validate()?;
        let mut bytes = [0; PAYER_RECEIPT_V1_LEN];
        let mut cursor = 0;
        append(&mut bytes, &mut cursor, PAYER_RECEIPT_V1_TAG);
        append(&mut bytes, &mut cursor, &self.chain_genesis_hash);
        append(&mut bytes, &mut cursor, &self.payer_key);
        append(&mut bytes, &mut cursor, &self.order_id);
        append(&mut bytes, &mut cursor, &self.terms_digest);
        append(&mut bytes, &mut cursor, &self.payment_hash);
        append(&mut bytes, &mut cursor, &self.sats_amount.to_be_bytes());
        append(&mut bytes, &mut cursor, &self.report_id);
        debug_assert_eq!(cursor, PAYER_RECEIPT_V1_LEN);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != PAYER_RECEIPT_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let mut cursor = 0;
        if take::<14>(bytes, &mut cursor) != *PAYER_RECEIPT_V1_TAG {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let record = Self {
            chain_genesis_hash: take(bytes, &mut cursor),
            payer_key: take(bytes, &mut cursor),
            order_id: take(bytes, &mut cursor),
            terms_digest: take(bytes, &mut cursor),
            payment_hash: take(bytes, &mut cursor),
            sats_amount: u64::from_be_bytes(take(bytes, &mut cursor)),
            report_id: take(bytes, &mut cursor),
        };
        record.validate()?;
        Ok(record)
    }

    pub fn signing_digest(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(SIGNING_DOMAIN);
        hash.update(self.encode()?);
        Ok(hash.finalize().into())
    }

    pub fn verify_for_terms(
        &self,
        expected_payer_key: &[u8; 32],
        terms: &TermsV2,
    ) -> Result<(), ProtocolError> {
        let expected_digest = terms.digest()?;
        if &self.payer_key != expected_payer_key {
            return Err(ProtocolError::PayerIdentityMismatch);
        }
        if self.chain_genesis_hash != terms.chain_genesis_hash
            || self.order_id != terms.order_id
            || self.terms_digest != expected_digest
            || self.payment_hash != terms.invoice_payment_hash
            || self.sats_amount != terms.sats_amount
        {
            return Err(ProtocolError::ReceiptTermsMismatch);
        }
        Ok(())
    }
}

impl SignedPayerPaymentReceiptV1 {
    pub fn sign(
        record: PayerPaymentReceiptV1,
        secret_key: &SecretKey,
    ) -> Result<Self, ProtocolError> {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, secret_key);
        let (payer_key, _) = XOnlyPublicKey::from_keypair(&keypair);
        if record.payer_key != payer_key.serialize() {
            return Err(ProtocolError::InvalidXOnlyPublicKey);
        }
        let message = Message::from_digest(record.signing_digest()?);
        let signature = secp
            .sign_schnorr_no_aux_rand(&message, &keypair)
            .serialize();
        Ok(Self { record, signature })
    }

    pub fn verify(&self) -> Result<(), ProtocolError> {
        let public_key = XOnlyPublicKey::from_slice(&self.record.payer_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        let signature = schnorr::Signature::from_slice(&self.signature)
            .map_err(|_| ProtocolError::InvalidSchnorrSignature)?;
        let message = Message::from_digest(self.record.signing_digest()?);
        Secp256k1::verification_only()
            .verify_schnorr(&signature, &message, &public_key)
            .map_err(|_| ProtocolError::InvalidSchnorrSignature)
    }

    pub fn encode(&self) -> Result<[u8; SIGNED_PAYER_RECEIPT_V1_LEN], ProtocolError> {
        self.verify()?;
        let record = self.record.encode()?;
        let mut bytes = [0; SIGNED_PAYER_RECEIPT_V1_LEN];
        bytes[..PAYER_RECEIPT_V1_LEN].copy_from_slice(&record);
        bytes[PAYER_RECEIPT_V1_LEN..].copy_from_slice(&self.signature);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SIGNED_PAYER_RECEIPT_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let record = PayerPaymentReceiptV1::decode(&bytes[..PAYER_RECEIPT_V1_LEN])?;
        let signature = bytes[PAYER_RECEIPT_V1_LEN..]
            .try_into()
            .expect("signature slice has a fixed checked length");
        let signed = Self { record, signature };
        signed.verify()?;
        Ok(signed)
    }
}

fn append<const N: usize>(
    bytes: &mut [u8; PAYER_RECEIPT_V1_LEN],
    cursor: &mut usize,
    value: &[u8; N],
) {
    bytes[*cursor..*cursor + N].copy_from_slice(value);
    *cursor += N;
}

fn take<const N: usize>(bytes: &[u8], cursor: &mut usize) -> [u8; N] {
    let value = bytes[*cursor..*cursor + N]
        .try_into()
        .expect("fixed-width fields are bounded by the checked record length");
    *cursor += N;
    value
}
