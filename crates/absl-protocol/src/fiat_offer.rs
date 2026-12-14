//! Draft ABSL-OFFER/1 signed fiat offer.
//!
//! This record closes the gap where an order bound the sats and the invoice
//! but not what the provider promised to deliver. The provider signs the
//! exact local amount, currency, rail, delivery window, and a salted
//! commitment to the recipient. The payer countersigns before paying. A
//! dispute panel can then judge "the right amount to the right recipient in
//! time" against one signed record.
//!
//! The record is private (party-only). It names the Terms digest and the
//! signed intent's request commitment, so it is tied to one accepted order
//! and one invoice. Public ledgers carry none of its fields.
//!
//! What it proves: the provider promised these delivery terms and the payer
//! accepted them. What it does not prove: that the Lightning payment settled
//! or that anything was delivered.

use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use sha2::{Digest, Sha256};

use crate::{
    errors::ProtocolError, invoice_binding::InvoiceBindingV1, order_intent::SignedOrderIntentV1,
    terms::TermsV2,
};

pub const FIAT_OFFER_V1_TAG: &[u8; 16] = b"ABSL-OFFER/1\0\0\0\0";
pub const FIAT_OFFER_V1_LEN: usize = 16 + 32 * 9 + 8 + 3 + 8 + 1 + 1 + 4 + 8 + 8;
pub const SIGNED_FIAT_OFFER_V1_LEN: usize = FIAT_OFFER_V1_LEN + 64;
pub const ACCEPTED_FIAT_OFFER_V1_LEN: usize = SIGNED_FIAT_OFFER_V1_LEN + 64;
/// Adopted delivery classes: 15 minutes (fast) and 45 minutes (standard).
pub const FAST_DELIVERY_WINDOW_SECONDS: u32 = 15 * 60;
pub const STANDARD_DELIVERY_WINDOW_SECONDS: u32 = 45 * 60;
/// How long the payer has to accept an offer before it lapses.
pub const FIAT_OFFER_V1_MAX_LIFETIME_SECONDS: u64 = 180;
pub const MAX_RAIL_NAME_LEN: usize = 64;
pub const MAX_RECIPIENT_IDENTIFIER_LEN: usize = 128;
const SIGN_DOMAIN: &[u8] = b"ABSL/OFFER/1/sign\0";
const ACCEPT_DOMAIN: &[u8] = b"ABSL/OFFER/1/accept\0";
const DIGEST_DOMAIN: &[u8] = b"ABSL/OFFER/1/digest\0";
const RAIL_DOMAIN: &[u8] = b"ABSL/RAIL/1\0";
const RECIPIENT_DOMAIN: &[u8] = b"ABSL/RECIPIENT/1\0";

/// What the provider delivers. Both kinds use the same order path; the kind
/// only tells a panel which delivery evidence applies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum DeliveryKind {
    /// Local money sent to the recipient's account on the rail.
    Money = 1,
    /// A service paid on the recipient's behalf, such as a bill or airtime.
    Service = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum DeliveryClass {
    Fast = 1,
    Standard = 2,
}

impl DeliveryClass {
    pub const fn max_window_seconds(self) -> u32 {
        match self {
            Self::Fast => FAST_DELIVERY_WINDOW_SECONDS,
            Self::Standard => STANDARD_DELIVERY_WINDOW_SECONDS,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FiatOfferV1 {
    pub chain_genesis_hash: [u8; 32],
    pub pool_id: [u8; 32],
    pub order_id: [u8; 32],
    pub sats_amount: u64,
    /// Commitment of the payer's signed order intent for this order.
    pub request_commitment: [u8; 32],
    /// Digest of the private Terms record that carries the invoice.
    pub terms_digest: [u8; 32],
    pub provider_key: [u8; 32],
    pub payer_key: [u8; 32],
    /// ISO 4217 code as three uppercase ASCII letters, for example `TZS`.
    pub currency: [u8; 3],
    /// Amount the recipient must receive, in the currency's minor unit,
    /// excluding rail fees.
    pub local_amount_minor: u64,
    /// `rail_id` of the registry name for the delivery rail.
    pub rail_id: [u8; 32],
    pub delivery_kind: DeliveryKind,
    pub delivery_class: DeliveryClass,
    /// Seconds the provider has to deliver. Must equal the Terms window and
    /// may not exceed the class limit.
    pub delivery_window_seconds: u32,
    /// Salted commitment to the recipient identifier on the rail.
    pub recipient_commitment: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedFiatOfferV1 {
    pub offer: FiatOfferV1,
    pub provider_signature: [u8; 64],
}

/// A provider-signed offer that the payer has countersigned. Only this form
/// belongs in an order package.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcceptedFiatOfferV1 {
    pub signed: SignedFiatOfferV1,
    pub payer_signature: [u8; 64],
}

/// Registry identifier for a delivery rail. Names are lowercase ASCII
/// letters, digits, and hyphens, for example `mpesa-tz`.
pub fn rail_id(name: &str) -> Result<[u8; 32], ProtocolError> {
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_RAIL_NAME_LEN
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(ProtocolError::InvalidRecipientCommitment);
    }
    let mut hash = Sha256::new();
    hash.update(RAIL_DOMAIN);
    hash.update(bytes);
    Ok(hash.finalize().into())
}

/// Commit to a recipient identifier (a phone number, account, or meter
/// number) without revealing it. The salt must be fresh random bytes; a plain
/// hash of a guessable identifier is not private.
pub fn recipient_commitment(
    rail_id: &[u8; 32],
    salt: &[u8; 32],
    identifier: &[u8],
) -> Result<[u8; 32], ProtocolError> {
    if *rail_id == [0; 32]
        || *salt == [0; 32]
        || identifier.is_empty()
        || identifier.len() > MAX_RECIPIENT_IDENTIFIER_LEN
    {
        return Err(ProtocolError::InvalidRecipientCommitment);
    }
    let length =
        u16::try_from(identifier.len()).map_err(|_| ProtocolError::InvalidRecipientCommitment)?;
    let mut hash = Sha256::new();
    hash.update(RECIPIENT_DOMAIN);
    hash.update(rail_id);
    hash.update(salt);
    hash.update(length.to_be_bytes());
    hash.update(identifier);
    Ok(hash.finalize().into())
}

impl FiatOfferV1 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash == [0; 32]
            || self.pool_id == [0; 32]
            || self.order_id == [0; 32]
            || self.request_commitment == [0; 32]
            || self.terms_digest == [0; 32]
            || self.rail_id == [0; 32]
            || self.recipient_commitment == [0; 32]
            || self.sats_amount == 0
            || self.local_amount_minor == 0
        {
            return Err(ProtocolError::InvalidFiatOffer);
        }
        XOnlyPublicKey::from_slice(&self.provider_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        XOnlyPublicKey::from_slice(&self.payer_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        if self.provider_key == self.payer_key
            || !self.currency.iter().all(u8::is_ascii_uppercase)
            || self.delivery_window_seconds == 0
            || self.delivery_window_seconds > self.delivery_class.max_window_seconds()
            || self.issued_at == 0
            || self.expires_at <= self.issued_at
            || self.expires_at - self.issued_at > FIAT_OFFER_V1_MAX_LIFETIME_SECONDS
        {
            return Err(ProtocolError::InvalidFiatOffer);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; FIAT_OFFER_V1_LEN], ProtocolError> {
        self.validate()?;
        let mut out = [0; FIAT_OFFER_V1_LEN];
        let mut cursor = 0;
        append(&mut out, &mut cursor, FIAT_OFFER_V1_TAG);
        append(&mut out, &mut cursor, &self.chain_genesis_hash);
        append(&mut out, &mut cursor, &self.pool_id);
        append(&mut out, &mut cursor, &self.order_id);
        append(&mut out, &mut cursor, &self.sats_amount.to_be_bytes());
        append(&mut out, &mut cursor, &self.request_commitment);
        append(&mut out, &mut cursor, &self.terms_digest);
        append(&mut out, &mut cursor, &self.provider_key);
        append(&mut out, &mut cursor, &self.payer_key);
        append(&mut out, &mut cursor, &self.currency);
        append(
            &mut out,
            &mut cursor,
            &self.local_amount_minor.to_be_bytes(),
        );
        append(&mut out, &mut cursor, &self.rail_id);
        append(&mut out, &mut cursor, &[self.delivery_kind as u8]);
        append(&mut out, &mut cursor, &[self.delivery_class as u8]);
        append(
            &mut out,
            &mut cursor,
            &self.delivery_window_seconds.to_be_bytes(),
        );
        append(&mut out, &mut cursor, &self.recipient_commitment);
        append(&mut out, &mut cursor, &self.issued_at.to_be_bytes());
        append(&mut out, &mut cursor, &self.expires_at.to_be_bytes());
        debug_assert_eq!(cursor, FIAT_OFFER_V1_LEN);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != FIAT_OFFER_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let mut cursor = 0;
        if take::<16>(bytes, &mut cursor) != *FIAT_OFFER_V1_TAG {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let offer = Self {
            chain_genesis_hash: take(bytes, &mut cursor),
            pool_id: take(bytes, &mut cursor),
            order_id: take(bytes, &mut cursor),
            sats_amount: u64::from_be_bytes(take(bytes, &mut cursor)),
            request_commitment: take(bytes, &mut cursor),
            terms_digest: take(bytes, &mut cursor),
            provider_key: take(bytes, &mut cursor),
            payer_key: take(bytes, &mut cursor),
            currency: take(bytes, &mut cursor),
            local_amount_minor: u64::from_be_bytes(take(bytes, &mut cursor)),
            rail_id: take(bytes, &mut cursor),
            delivery_kind: match take::<1>(bytes, &mut cursor) {
                [1] => DeliveryKind::Money,
                [2] => DeliveryKind::Service,
                _ => return Err(ProtocolError::InvalidFiatOffer),
            },
            delivery_class: match take::<1>(bytes, &mut cursor) {
                [1] => DeliveryClass::Fast,
                [2] => DeliveryClass::Standard,
                _ => return Err(ProtocolError::InvalidFiatOffer),
            },
            delivery_window_seconds: u32::from_be_bytes(take(bytes, &mut cursor)),
            recipient_commitment: take(bytes, &mut cursor),
            issued_at: u64::from_be_bytes(take(bytes, &mut cursor)),
            expires_at: u64::from_be_bytes(take(bytes, &mut cursor)),
        };
        offer.validate()?;
        Ok(offer)
    }

    /// Digest that other records and case files use to name this offer.
    pub fn digest(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(DIGEST_DOMAIN);
        hash.update(self.encode()?);
        Ok(hash.finalize().into())
    }

    fn sign_digest(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(SIGN_DOMAIN);
        hash.update(self.encode()?);
        Ok(hash.finalize().into())
    }

    /// Check that this offer belongs to exactly this accepted order: same
    /// chain, pool, order, sats, payer, provider, invoice Terms, and window.
    pub fn verify_for_order(
        &self,
        intent: &SignedOrderIntentV1,
        terms: &TermsV2,
        binding: &InvoiceBindingV1,
    ) -> Result<(), ProtocolError> {
        self.validate()?;
        intent.verify()?;
        let order_intent = &intent.intent;
        if self.chain_genesis_hash != order_intent.chain_genesis_hash
            || self.pool_id != order_intent.pool_id
            || self.order_id != order_intent.order_id
            || self.sats_amount != order_intent.sats_amount
            || self.request_commitment != intent.request_commitment()?
            || self.payer_key != intent.wallet_key
            || self.terms_digest != terms.digest()?
            || self.delivery_window_seconds != terms.window_seconds
            || self.chain_genesis_hash != binding.chain_genesis_hash
            || self.pool_id != binding.pool_id
            || self.order_id != binding.order_id
            || self.sats_amount != binding.sats_amount
            || self.request_commitment != binding.request_commitment
            || self.terms_digest != binding.terms_digest
            || self.provider_key != binding.provider_key
        {
            return Err(ProtocolError::FiatOfferOrderMismatch);
        }
        Ok(())
    }

    /// Check a privately disclosed recipient identifier against the signed
    /// commitment. Used by authorized reviewers in a dispute.
    pub fn verify_recipient_opening(
        &self,
        salt: &[u8; 32],
        identifier: &[u8],
    ) -> Result<(), ProtocolError> {
        if recipient_commitment(&self.rail_id, salt, identifier)? != self.recipient_commitment {
            return Err(ProtocolError::InvalidRecipientCommitment);
        }
        Ok(())
    }
}

impl SignedFiatOfferV1 {
    pub fn sign(offer: FiatOfferV1, provider_secret: &SecretKey) -> Result<Self, ProtocolError> {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, provider_secret);
        if XOnlyPublicKey::from_keypair(&keypair).0.serialize() != offer.provider_key {
            return Err(ProtocolError::ProviderIdentityMismatch);
        }
        let provider_signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(offer.sign_digest()?), &keypair)
            .serialize();
        Ok(Self {
            offer,
            provider_signature,
        })
    }

    pub fn verify(&self) -> Result<(), ProtocolError> {
        verify_one(
            &self.offer.provider_key,
            &self.provider_signature,
            self.offer.sign_digest()?,
        )
    }

    fn accept_digest(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(ACCEPT_DOMAIN);
        hash.update(self.offer.encode()?);
        hash.update(self.provider_signature);
        Ok(hash.finalize().into())
    }

    /// Payer countersignature. The payer must accept inside the offer's
    /// validity window; `now` is the payer's own clock.
    pub fn accept(
        self,
        payer_secret: &SecretKey,
        now: u64,
    ) -> Result<AcceptedFiatOfferV1, ProtocolError> {
        self.verify()?;
        if now < self.offer.issued_at || now > self.offer.expires_at {
            return Err(ProtocolError::InvalidFiatOffer);
        }
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, payer_secret);
        if XOnlyPublicKey::from_keypair(&keypair).0.serialize() != self.offer.payer_key {
            return Err(ProtocolError::PayerIdentityMismatch);
        }
        let payer_signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(self.accept_digest()?), &keypair)
            .serialize();
        Ok(AcceptedFiatOfferV1 {
            signed: self,
            payer_signature,
        })
    }

    pub fn encode(&self) -> Result<[u8; SIGNED_FIAT_OFFER_V1_LEN], ProtocolError> {
        self.verify()?;
        let mut out = [0; SIGNED_FIAT_OFFER_V1_LEN];
        out[..FIAT_OFFER_V1_LEN].copy_from_slice(&self.offer.encode()?);
        out[FIAT_OFFER_V1_LEN..].copy_from_slice(&self.provider_signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SIGNED_FIAT_OFFER_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let offer = FiatOfferV1::decode(&bytes[..FIAT_OFFER_V1_LEN])?;
        let provider_signature = bytes[FIAT_OFFER_V1_LEN..]
            .try_into()
            .expect("checked fixed-width signature");
        let signed = Self {
            offer,
            provider_signature,
        };
        signed.verify()?;
        Ok(signed)
    }
}

impl AcceptedFiatOfferV1 {
    pub fn offer(&self) -> &FiatOfferV1 {
        &self.signed.offer
    }

    /// Verify the provider signature and the payer countersignature.
    pub fn verify(&self) -> Result<(), ProtocolError> {
        self.signed.verify()?;
        verify_one(
            &self.signed.offer.payer_key,
            &self.payer_signature,
            self.signed.accept_digest()?,
        )
    }

    /// Full order-package check: both signatures plus the binding to the
    /// accepted intent, the invoice Terms, and the provider's invoice binding.
    pub fn verify_for_order(
        &self,
        intent: &SignedOrderIntentV1,
        terms: &TermsV2,
        binding: &InvoiceBindingV1,
    ) -> Result<(), ProtocolError> {
        self.verify()?;
        self.signed.offer.verify_for_order(intent, terms, binding)
    }

    pub fn encode(&self) -> Result<[u8; ACCEPTED_FIAT_OFFER_V1_LEN], ProtocolError> {
        self.verify()?;
        let mut out = [0; ACCEPTED_FIAT_OFFER_V1_LEN];
        out[..SIGNED_FIAT_OFFER_V1_LEN].copy_from_slice(&self.signed.encode()?);
        out[SIGNED_FIAT_OFFER_V1_LEN..].copy_from_slice(&self.payer_signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != ACCEPTED_FIAT_OFFER_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let signed = SignedFiatOfferV1::decode(&bytes[..SIGNED_FIAT_OFFER_V1_LEN])?;
        let payer_signature = bytes[SIGNED_FIAT_OFFER_V1_LEN..]
            .try_into()
            .expect("checked fixed-width signature");
        let accepted = Self {
            signed,
            payer_signature,
        };
        accepted.verify()?;
        Ok(accepted)
    }
}

fn verify_one(key: &[u8; 32], signature: &[u8; 64], digest: [u8; 32]) -> Result<(), ProtocolError> {
    let secp = Secp256k1::verification_only();
    let key = XOnlyPublicKey::from_slice(key).map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
    let signature = schnorr::Signature::from_slice(signature)
        .map_err(|_| ProtocolError::InvalidSchnorrSignature)?;
    secp.verify_schnorr(&signature, &Message::from_digest(digest), &key)
        .map_err(|_| ProtocolError::InvalidSchnorrSignature)
}

fn append<const N: usize>(out: &mut [u8; FIAT_OFFER_V1_LEN], cursor: &mut usize, value: &[u8; N]) {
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
