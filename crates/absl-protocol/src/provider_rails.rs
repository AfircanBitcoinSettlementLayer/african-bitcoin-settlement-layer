//! Draft ABSL-RAILS/1 provider-signed list of delivery rails.
//!
//! A provider publishes the rails it pays out on, and for each rail the proof
//! it will hand the judges if a delivery is disputed. An order can only use a
//! rail on the provider's current list.
//!
//! A rail is listed together with its proof, and there is no way to list a
//! rail without one: a rail that leaves no record a judge can check, such as
//! cash in hand, cannot be listed at all.
//!
//! A newer list replaces the older one. A list is ordered by `sequence`, so
//! an old list cannot be replayed to bring back a rail the provider dropped.
//! Orders already accepted keep the rail and proof they were made under.
//!
//! What it proves: the holder of the provider key published this list. It
//! does not prove the provider can pay on these rails, only what it promises
//! to show if a payout on one of them is disputed.

use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use sha2::{Digest, Sha256};

use crate::{
    errors::ProtocolError,
    fiat_offer::{MAX_RAIL_NAME_LEN, rail_id},
};

pub const PROVIDER_RAILS_V1_TAG: &[u8; 16] = b"ABSL-RAILS/1\0\0\0\0";
/// The most rails one list may hold.
pub const MAX_RAILS: usize = 16;
const HEADER_LEN: usize = 16 + 32 + 32 + 8 + 8 + 1;
const SIGN_DOMAIN: &[u8] = b"ABSL/RAILS/1/sign\0";

/// The proof a provider hands the judges for a payout on a rail.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum RailProof {
    /// The mobile-money operator's statement of the provider's payouts: each
    /// transfer's transaction code, amount, receiving number and time.
    OperatorStatement = 1,
    /// The bank's statement of the provider's payouts: each transfer's
    /// reference, amount, receiving account and time.
    BankStatement = 2,
    /// The biller's receipt for a service paid on the recipient's behalf,
    /// such as an electricity token or airtime: receipt or token number,
    /// amount, account or meter, and time.
    BillerReceipt = 3,
}

impl RailProof {
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::OperatorStatement),
            2 => Some(Self::BankStatement),
            3 => Some(Self::BillerReceipt),
            _ => None,
        }
    }

    /// A short name for the proof, as the service shows it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::OperatorStatement => "operator_statement",
            Self::BankStatement => "bank_statement",
            Self::BillerReceipt => "biller_receipt",
        }
    }

    /// The group the rail belongs to, which sets how long a side has to
    /// file its statement in a dispute.
    pub const fn group(self) -> RailGroup {
        match self {
            Self::BankStatement => RailGroup::Bank,
            // A biller's receipt is as quick to get as an operator's
            // statement.
            Self::OperatorStatement | Self::BillerReceipt => RailGroup::MobileMoney,
        }
    }
}

/// The two groups of rails. Rails are grouped, not named one by one, so a
/// new rail never needs a rule change: a provider lists it with its proof,
/// and the proof decides the group.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum RailGroup {
    /// M-Pesa, Airtel Money, MTN MoMo, Tigo Pesa and the like, and billers:
    /// a statement takes minutes to get.
    MobileMoney,
    /// Bank transfers: a statement can take a day or two, longer over a
    /// weekend.
    Bank,
}

impl RailGroup {
    /// How long each side has to file its statement in the first judging
    /// round: 12 hours for mobile money, 48 for banks.
    pub const fn evidence_window_seconds(self) -> u64 {
        match self {
            Self::MobileMoney => 12 * 60 * 60,
            Self::Bank => 48 * 60 * 60,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::MobileMoney => "mobile_money",
            Self::Bank => "bank",
        }
    }
}

/// One rail on the list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListedRail {
    /// Registry name, for example `mpesa-tz`. Its `rail_id` is what an offer
    /// names.
    pub name: String,
    /// ISO 4217 code as three uppercase ASCII letters, for example `TZS`.
    pub currency: [u8; 3],
    pub proof: RailProof,
}

impl ListedRail {
    pub fn rail_id(&self) -> Result<[u8; 32], ProtocolError> {
        rail_id(&self.name)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderRailsV1 {
    pub chain_genesis_hash: [u8; 32],
    pub provider_key: [u8; 32],
    /// Each new list must have a higher sequence than the last one accepted.
    pub sequence: u64,
    pub issued_at: u64,
    pub rails: Vec<ListedRail>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedProviderRailsV1 {
    pub record: ProviderRailsV1,
    pub signature: [u8; 64],
}

impl ProviderRailsV1 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash == [0; 32]
            || self.sequence == 0
            || self.issued_at == 0
            || self.rails.is_empty()
            || self.rails.len() > MAX_RAILS
        {
            return Err(ProtocolError::InvalidProviderRails);
        }
        XOnlyPublicKey::from_slice(&self.provider_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        let mut seen = Vec::with_capacity(self.rails.len());
        for rail in &self.rails {
            let id = rail
                .rail_id()
                .map_err(|_| ProtocolError::InvalidProviderRails)?;
            if seen.contains(&id) || !rail.currency.iter().all(u8::is_ascii_uppercase) {
                return Err(ProtocolError::InvalidProviderRails);
            }
            seen.push(id);
        }
        Ok(())
    }

    /// The listed rail an offer's `rail_id` names, if any.
    pub fn rail(&self, rail_id: &[u8; 32]) -> Option<&ListedRail> {
        self.rails
            .iter()
            .find(|rail| rail.rail_id().is_ok_and(|id| id == *rail_id))
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        let mut out = Vec::with_capacity(HEADER_LEN + self.rails.len() * (2 + MAX_RAIL_NAME_LEN));
        out.extend_from_slice(PROVIDER_RAILS_V1_TAG);
        out.extend_from_slice(&self.chain_genesis_hash);
        out.extend_from_slice(&self.provider_key);
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.push(u8::try_from(self.rails.len()).map_err(|_| ProtocolError::InvalidProviderRails)?);
        for rail in &self.rails {
            out.push(
                u8::try_from(rail.name.len()).map_err(|_| ProtocolError::InvalidProviderRails)?,
            );
            out.extend_from_slice(rail.name.as_bytes());
            out.extend_from_slice(&rail.currency);
            out.push(rail.proof as u8);
        }
        Ok(out)
    }

    /// Decode a list from the front of `bytes`; returns it and the number of
    /// bytes it took.
    fn decode_prefix(bytes: &[u8]) -> Result<(Self, usize), ProtocolError> {
        if bytes.len() < HEADER_LEN || &bytes[..16] != PROVIDER_RAILS_V1_TAG {
            return Err(ProtocolError::InvalidProviderRails);
        }
        let field = |start: usize| -> [u8; 32] {
            bytes[start..start + 32]
                .try_into()
                .expect("bounded by the checked header length")
        };
        let number = |start: usize| -> u64 {
            u64::from_be_bytes(
                bytes[start..start + 8]
                    .try_into()
                    .expect("bounded by the checked header length"),
            )
        };
        let count = usize::from(bytes[HEADER_LEN - 1]);
        let mut cursor = HEADER_LEN;
        let mut rails = Vec::with_capacity(count);
        for _ in 0..count {
            let length = usize::from(*bytes.get(cursor).ok_or(ProtocolError::WrongLength)?);
            let name = bytes
                .get(cursor + 1..cursor + 1 + length)
                .ok_or(ProtocolError::WrongLength)?;
            let name = std::str::from_utf8(name)
                .map_err(|_| ProtocolError::InvalidProviderRails)?
                .to_owned();
            cursor += 1 + length;
            let currency: [u8; 3] = bytes
                .get(cursor..cursor + 3)
                .ok_or(ProtocolError::WrongLength)?
                .try_into()
                .expect("slice of three");
            let proof =
                RailProof::from_byte(*bytes.get(cursor + 3).ok_or(ProtocolError::WrongLength)?)
                    .ok_or(ProtocolError::InvalidProviderRails)?;
            cursor += 4;
            rails.push(ListedRail {
                name,
                currency,
                proof,
            });
        }
        let record = Self {
            chain_genesis_hash: field(16),
            provider_key: field(48),
            sequence: number(80),
            issued_at: number(88),
            rails,
        };
        record.validate()?;
        Ok((record, cursor))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let (record, used) = Self::decode_prefix(bytes)?;
        if used != bytes.len() {
            return Err(ProtocolError::WrongLength);
        }
        Ok(record)
    }

    fn sign_digest(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(SIGN_DOMAIN);
        hash.update(self.encode()?);
        Ok(hash.finalize().into())
    }
}

impl SignedProviderRailsV1 {
    pub fn sign(
        record: ProviderRailsV1,
        provider_secret: &SecretKey,
    ) -> Result<Self, ProtocolError> {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, provider_secret);
        if XOnlyPublicKey::from_keypair(&keypair).0.serialize() != record.provider_key {
            return Err(ProtocolError::InvalidProviderRails);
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

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        self.verify()?;
        let mut out = self.record.encode()?;
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let (record, used) = ProviderRailsV1::decode_prefix(bytes)?;
        if bytes.len() != used + 64 {
            return Err(ProtocolError::WrongLength);
        }
        let signed = Self {
            record,
            signature: bytes[used..].try_into().expect("checked length"),
        };
        signed.verify()?;
        Ok(signed)
    }
}
