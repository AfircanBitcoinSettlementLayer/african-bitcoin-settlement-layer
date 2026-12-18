//! Draft ABSL-EVIDENCE/1: a party's evidence in a dispute, and the sealed
//! statement it points to.
//!
//! In a dispute about delivery, each side hands the judges its statement:
//! the provider the operator's or bank's record of its payouts, the payer
//! the receiver's record. A statement shows other people's names and
//! numbers, so it is sealed to the judges of the round and to nobody else.
//! The service stores the sealed statement and cannot read it.
//!
//! The evidence record is public and signed by the party. It commits to the
//! statement twice:
//!
//! - `statement_hash` is the SHA-256 of the statement itself. A judge who
//!   opens the seal checks the statement against it, and a party that has to
//!   seal its statement again for later judges must seal the same statement.
//! - `bundle_hash` is the SHA-256 of the sealed bytes the service stores, so
//!   the service cannot swap them.
//!
//! The seal: a fresh content key encrypts the statement with
//! ChaCha20-Poly1305. For each judge the content key is wrapped under a key
//! from an ECDH exchange between a one-time key of the sender and the
//! judge's x-only key, taken with even y as BIP340 does. Only the listed
//! judges can open it.
//!
//! What it proves: the party committed to this statement at this time and
//! sealed it to these judges. It does not prove the statement is genuine;
//! that is for the judges, comparing both sides' statements.

use chacha20poly1305::{
    ChaCha20Poly1305, Key, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use secp256k1::{
    Keypair, Message, Parity, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey, ecdh::SharedSecret,
    schnorr,
};
use sha2::{Digest, Sha256};

use crate::errors::ProtocolError;

pub const EVIDENCE_V1_TAG: &[u8; 16] = b"ABSL-EVIDENCE/1\0";
pub const EVIDENCE_V1_LEN: usize = 16 + 32 * 3 + 1 + 1 + 32 * 3 + 8;
pub const SIGNED_EVIDENCE_V1_LEN: usize = EVIDENCE_V1_LEN + 64;
pub const SEALED_V1_TAG: &[u8; 16] = b"ABSL-SEALED/1\0\0\0";
/// The most judges one seal can name.
pub const MAX_SEAL_RECIPIENTS: usize = 9;
/// The largest statement that can be sealed.
pub const MAX_STATEMENT_BYTES: usize = 512 * 1024;
const WRAPPED_KEY_LEN: usize = 32 + 16;
const SIGN_DOMAIN: &[u8] = b"ABSL/EVIDENCE/1/sign\0";
const AAD_DOMAIN: &[u8] = b"ABSL/EVIDENCE/1/aad\0";
const WRAP_DOMAIN: &[u8] = b"ABSL/EVIDENCE/1/wrap\0";

/// Which side of the order filed the evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum EvidenceParty {
    Provider = 1,
    Payer = 2,
}

impl EvidenceParty {
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Provider),
            2 => Some(Self::Payer),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Provider => "provider",
            Self::Payer => "payer",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceV1 {
    pub chain_genesis_hash: [u8; 32],
    pub pool_id: [u8; 32],
    pub order_id: [u8; 32],
    /// The judging round whose judges the statement is sealed to.
    pub round: u8,
    pub party: EvidenceParty,
    /// The order's provider key or payer key, as `party` says. It signs.
    pub party_key: [u8; 32],
    /// SHA-256 of the statement.
    pub statement_hash: [u8; 32],
    /// SHA-256 of the sealed statement.
    pub bundle_hash: [u8; 32],
    pub issued_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedEvidenceV1 {
    pub record: EvidenceV1,
    pub signature: [u8; 64],
}

impl EvidenceV1 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash == [0; 32]
            || self.pool_id == [0; 32]
            || self.order_id == [0; 32]
            || self.round == 0
            || self.statement_hash == [0; 32]
            || self.bundle_hash == [0; 32]
            || self.issued_at == 0
        {
            return Err(ProtocolError::InvalidEvidence);
        }
        XOnlyPublicKey::from_slice(&self.party_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; EVIDENCE_V1_LEN], ProtocolError> {
        self.validate()?;
        let mut out = [0; EVIDENCE_V1_LEN];
        out[..16].copy_from_slice(EVIDENCE_V1_TAG);
        out[16..48].copy_from_slice(&self.chain_genesis_hash);
        out[48..80].copy_from_slice(&self.pool_id);
        out[80..112].copy_from_slice(&self.order_id);
        out[112] = self.round;
        out[113] = self.party as u8;
        out[114..146].copy_from_slice(&self.party_key);
        out[146..178].copy_from_slice(&self.statement_hash);
        out[178..210].copy_from_slice(&self.bundle_hash);
        out[210..218].copy_from_slice(&self.issued_at.to_be_bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != EVIDENCE_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        if &bytes[..16] != EVIDENCE_V1_TAG {
            return Err(ProtocolError::InvalidEvidence);
        }
        let field = |start: usize| -> [u8; 32] {
            bytes[start..start + 32]
                .try_into()
                .expect("bounded by the checked record length")
        };
        let record = Self {
            chain_genesis_hash: field(16),
            pool_id: field(48),
            order_id: field(80),
            round: bytes[112],
            party: EvidenceParty::from_byte(bytes[113]).ok_or(ProtocolError::InvalidEvidence)?,
            party_key: field(114),
            statement_hash: field(146),
            bundle_hash: field(178),
            issued_at: u64::from_be_bytes(
                bytes[210..218]
                    .try_into()
                    .expect("bounded by the checked record length"),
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

    /// The data a sealed statement for this record is bound to, so a seal
    /// cannot be moved to another order, round or party.
    pub fn seal_context(&self) -> [u8; 32] {
        seal_context(&self.pool_id, &self.order_id, self.round, self.party)
    }
}

/// See [`EvidenceV1::seal_context`].
#[must_use]
pub fn seal_context(
    pool_id: &[u8; 32],
    order_id: &[u8; 32],
    round: u8,
    party: EvidenceParty,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(AAD_DOMAIN);
    hash.update(pool_id);
    hash.update(order_id);
    hash.update([round, party as u8]);
    hash.finalize().into()
}

impl SignedEvidenceV1 {
    pub fn sign(record: EvidenceV1, party_secret: &SecretKey) -> Result<Self, ProtocolError> {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, party_secret);
        if XOnlyPublicKey::from_keypair(&keypair).0.serialize() != record.party_key {
            return Err(ProtocolError::InvalidEvidence);
        }
        let signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(record.sign_digest()?), &keypair)
            .serialize();
        Ok(Self { record, signature })
    }

    pub fn verify(&self) -> Result<(), ProtocolError> {
        let secp = Secp256k1::verification_only();
        let key = XOnlyPublicKey::from_slice(&self.record.party_key)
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

    pub fn encode(&self) -> Result<[u8; SIGNED_EVIDENCE_V1_LEN], ProtocolError> {
        self.verify()?;
        let mut out = [0; SIGNED_EVIDENCE_V1_LEN];
        out[..EVIDENCE_V1_LEN].copy_from_slice(&self.record.encode()?);
        out[EVIDENCE_V1_LEN..].copy_from_slice(&self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SIGNED_EVIDENCE_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let signed = Self {
            record: EvidenceV1::decode(&bytes[..EVIDENCE_V1_LEN])?,
            signature: bytes[EVIDENCE_V1_LEN..]
                .try_into()
                .expect("checked fixed-width signature"),
        };
        signed.verify()?;
        Ok(signed)
    }
}

/// The x-only key's point with even y, the point BIP340 means.
fn even_point(key: &[u8; 32]) -> Result<PublicKey, ProtocolError> {
    let xonly =
        XOnlyPublicKey::from_slice(key).map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
    Ok(PublicKey::from_x_only_public_key(xonly, Parity::Even))
}

fn wrap_key(shared: &SharedSecret, ephemeral: &PublicKey, recipient: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(WRAP_DOMAIN);
    hash.update(shared.secret_bytes());
    hash.update(ephemeral.serialize());
    hash.update(recipient);
    hash.finalize().into()
}

/// Seal `statement` to the judges `recipients` (x-only keys). The caller
/// supplies the randomness: a one-time `ephemeral_secret`, a fresh
/// `content_key` and a `nonce`, none of them used again. `context` is the
/// evidence record's [`EvidenceV1::seal_context`].
///
/// # Errors
/// `InvalidSeal` for no recipients, too many, a recipient twice, or a
/// statement that is empty or too large.
pub fn seal_statement(
    statement: &[u8],
    recipients: &[[u8; 32]],
    context: &[u8; 32],
    ephemeral_secret: &SecretKey,
    content_key: [u8; 32],
    nonce: [u8; 12],
) -> Result<Vec<u8>, ProtocolError> {
    let mut sorted = recipients.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    if recipients.is_empty()
        || recipients.len() > MAX_SEAL_RECIPIENTS
        || sorted.len() != recipients.len()
        || statement.is_empty()
        || statement.len() > MAX_STATEMENT_BYTES
    {
        return Err(ProtocolError::InvalidSeal);
    }
    let secp = Secp256k1::new();
    let ephemeral = PublicKey::from_secret_key(&secp, ephemeral_secret);
    let mut out = Vec::with_capacity(
        16 + 33 + 1 + sorted.len() * (32 + WRAPPED_KEY_LEN) + 12 + statement.len() + 16,
    );
    out.extend_from_slice(SEALED_V1_TAG);
    out.extend_from_slice(&ephemeral.serialize());
    out.push(u8::try_from(sorted.len()).map_err(|_| ProtocolError::InvalidSeal)?);
    for recipient in &sorted {
        let shared = SharedSecret::new(&even_point(recipient)?, ephemeral_secret);
        let wrapper =
            ChaCha20Poly1305::new(Key::from_slice(&wrap_key(&shared, &ephemeral, recipient)));
        let wrapped = wrapper
            .encrypt(Nonce::from_slice(&[0; 12]), content_key.as_slice())
            .map_err(|_| ProtocolError::InvalidSeal)?;
        out.extend_from_slice(recipient);
        out.extend_from_slice(&wrapped);
    }
    out.extend_from_slice(&nonce);
    // The whole header is bound to the statement too, so no recipient entry
    // can be changed without every judge seeing it.
    let mut aad = context.to_vec();
    aad.extend_from_slice(&out);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&content_key));
    let sealed = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: statement,
                aad: &aad,
            },
        )
        .map_err(|_| ProtocolError::InvalidSeal)?;
    out.extend_from_slice(&sealed);
    Ok(out)
}

struct SealHeader {
    ephemeral: PublicKey,
    recipients: Vec<([u8; 32], [u8; WRAPPED_KEY_LEN])>,
    nonce: [u8; 12],
    body_start: usize,
}

fn parse_seal(sealed: &[u8]) -> Result<SealHeader, ProtocolError> {
    if sealed.len() < 16 + 33 + 1 || &sealed[..16] != SEALED_V1_TAG {
        return Err(ProtocolError::InvalidSeal);
    }
    let ephemeral =
        PublicKey::from_slice(&sealed[16..49]).map_err(|_| ProtocolError::InvalidSeal)?;
    let count = usize::from(sealed[49]);
    if count == 0 || count > MAX_SEAL_RECIPIENTS {
        return Err(ProtocolError::InvalidSeal);
    }
    let mut cursor = 50;
    let mut recipients = Vec::with_capacity(count);
    for _ in 0..count {
        let entry = sealed
            .get(cursor..cursor + 32 + WRAPPED_KEY_LEN)
            .ok_or(ProtocolError::InvalidSeal)?;
        let key: [u8; 32] = entry[..32].try_into().expect("slice of 32");
        if recipients.last().is_some_and(|(last, _)| *last >= key) {
            return Err(ProtocolError::InvalidSeal);
        }
        recipients.push((key, entry[32..].try_into().expect("slice of 48")));
        cursor += 32 + WRAPPED_KEY_LEN;
    }
    let nonce: [u8; 12] = sealed
        .get(cursor..cursor + 12)
        .ok_or(ProtocolError::InvalidSeal)?
        .try_into()
        .expect("slice of 12");
    cursor += 12;
    // At least one byte of statement and the 16-byte tag.
    if sealed.len() < cursor + 17 || sealed.len() - cursor - 16 > MAX_STATEMENT_BYTES {
        return Err(ProtocolError::InvalidSeal);
    }
    Ok(SealHeader {
        ephemeral,
        recipients,
        nonce,
        body_start: cursor,
    })
}

/// The judges a sealed statement is sealed to, in key order. Anyone can read
/// these; only they can open it.
///
/// # Errors
/// `InvalidSeal` for anything that is not a well-formed seal.
pub fn seal_recipients(sealed: &[u8]) -> Result<Vec<[u8; 32]>, ProtocolError> {
    Ok(parse_seal(sealed)?
        .recipients
        .into_iter()
        .map(|(key, _)| key)
        .collect())
}

/// Open a sealed statement with a judge's secret key.
///
/// # Errors
/// `InvalidSeal` when the key is not one the statement is sealed to, the
/// context is not the one it was sealed under, or any byte was changed.
pub fn open_statement(
    sealed: &[u8],
    context: &[u8; 32],
    judge_secret: &SecretKey,
) -> Result<Vec<u8>, ProtocolError> {
    let header = parse_seal(sealed)?;
    let secp = Secp256k1::new();
    let keypair = Keypair::from_secret_key(&secp, judge_secret);
    let (xonly, parity) = XOnlyPublicKey::from_keypair(&keypair);
    let me = xonly.serialize();
    let wrapped = header
        .recipients
        .iter()
        .find(|(key, _)| *key == me)
        .map(|(_, wrapped)| wrapped)
        .ok_or(ProtocolError::InvalidSeal)?;
    // The sender used the even-y point; a key whose point is odd uses the
    // negated secret for the same point.
    let secret = if parity == Parity::Odd {
        judge_secret.negate()
    } else {
        *judge_secret
    };
    let shared = SharedSecret::new(&header.ephemeral, &secret);
    let unwrapper =
        ChaCha20Poly1305::new(Key::from_slice(&wrap_key(&shared, &header.ephemeral, &me)));
    let content_key = unwrapper
        .decrypt(Nonce::from_slice(&[0; 12]), wrapped.as_slice())
        .map_err(|_| ProtocolError::InvalidSeal)?;
    let mut aad = context.to_vec();
    aad.extend_from_slice(&sealed[..header.body_start]);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&content_key));
    cipher
        .decrypt(
            Nonce::from_slice(&header.nonce),
            Payload {
                msg: &sealed[header.body_start..],
                aad: &aad,
            },
        )
        .map_err(|_| ProtocolError::InvalidSeal)
}
