//! BOLT11 Lightning invoice decoding.
//!
//! ABSL relays the provider's invoice to the payer. This module reads the
//! invoice itself, so the service no longer takes the provider's word for
//! what is in it: the payment hash, the amount, the times and the node that
//! signed it are all taken from the invoice string and compared with the
//! signed Terms.
//!
//! The payment hash is what makes a payment provable. Only the invoice's
//! issuer knows the secret (the preimage) whose SHA-256 is that hash, and the
//! secret reaches the payer only when the issuer takes the payment. A payer
//! who shows a preimage matching the order's payment hash has proven the
//! sats were paid, see [`preimage_matches`].
//!
//! An invoice is checked in full before any field is returned: the bech32
//! checksum, the layout, and the node's signature over the whole invoice.

use secp256k1::{
    Message, PublicKey, Secp256k1, SecretKey,
    ecdsa::{RecoverableSignature, RecoveryId},
};
use sha2::{Digest, Sha256};

use crate::lightning::{CreatedInvoice, DecodedInvoice, LightningError, LightningInvoiceDecoder};

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const CHECKSUM_WORDS: usize = 6;
const TIMESTAMP_WORDS: usize = 7;
const SIGNATURE_WORDS: usize = 104;
const DEFAULT_EXPIRY_SECONDS: u64 = 3_600;
const TAG_PAYMENT_HASH: u8 = 1;
const TAG_EXPIRY: u8 = 6;
const TAG_DESCRIPTION: u8 = 13;
const TAG_PAYMENT_SECRET: u8 = 16;
const TAG_PAYEE: u8 = 19;
const MILLISATS_PER_BTC: u128 = 100_000_000_000;

/// The network an invoice is for, read from its prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvoiceNetwork {
    Mainnet,
    Testnet,
    Signet,
    Regtest,
}

impl InvoiceNetwork {
    const fn prefix(self) -> &'static str {
        match self {
            Self::Mainnet => "bc",
            Self::Testnet => "tb",
            Self::Signet => "tbs",
            Self::Regtest => "bcrt",
        }
    }
}

/// Everything ABSL reads from an invoice.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Bolt11Invoice {
    pub network: InvoiceNetwork,
    pub invoice: DecodedInvoice,
}

/// True when `preimage` is the secret behind `payment_hash`: proof that the
/// invoice with that hash was paid.
#[must_use]
pub fn preimage_matches(preimage: &[u8; 32], payment_hash: &[u8; 32]) -> bool {
    let hashed: [u8; 32] = Sha256::digest(preimage).into();
    hashed == *payment_hash
}

fn polymod(values: impl Iterator<Item = u8>) -> u32 {
    const GENERATORS: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut checksum: u32 = 1;
    for value in values {
        let top = checksum >> 25;
        checksum = ((checksum & 0x01ff_ffff) << 5) ^ u32::from(value);
        for (bit, generator) in GENERATORS.iter().enumerate() {
            if (top >> bit) & 1 == 1 {
                checksum ^= generator;
            }
        }
    }
    checksum
}

fn expand_prefix(prefix: &str) -> Vec<u8> {
    let mut out: Vec<u8> = prefix.bytes().map(|byte| byte >> 5).collect();
    out.push(0);
    out.extend(prefix.bytes().map(|byte| byte & 31));
    out
}

/// Pack 5-bit words into bytes, most significant bit first. With `pad` the
/// last byte is filled with zero bits; without it leftover bits must be zero.
fn words_to_bytes(words: &[u8], pad: bool) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(words.len() * 5 / 8 + 1);
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for word in words {
        buffer = (buffer << 5) | u32::from(*word);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xff).ok()?);
        }
    }
    if bits > 0 {
        let rest = u8::try_from((buffer << (8 - bits)) & 0xff).ok()?;
        if pad {
            out.push(rest);
        } else if rest != 0 {
            return None;
        }
    }
    Some(out)
}

fn bytes_to_words(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 8 / 5 + 1);
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((buffer >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        out.push(((buffer << (5 - bits)) & 31) as u8);
    }
    out
}

fn words_to_number(words: &[u8]) -> Option<u64> {
    let mut number: u64 = 0;
    for word in words {
        number = number.checked_mul(32)?.checked_add(u64::from(*word))?;
    }
    Some(number)
}

fn number_to_words(mut number: u64, width: usize) -> Vec<u8> {
    let mut words = vec![0_u8; width];
    for word in words.iter_mut().rev() {
        *word = (number & 31) as u8;
        number >>= 5;
    }
    words
}

/// The network and the amount in millisatoshi from the invoice's prefix.
fn parse_prefix(prefix: &str) -> Option<(InvoiceNetwork, u128)> {
    let rest = prefix.strip_prefix("ln")?;
    let split = rest.find(|character: char| character.is_ascii_digit())?;
    let (network, amount) = rest.split_at(split);
    let network = [
        InvoiceNetwork::Mainnet,
        InvoiceNetwork::Testnet,
        InvoiceNetwork::Signet,
        InvoiceNetwork::Regtest,
    ]
    .into_iter()
    .find(|candidate| candidate.prefix() == network)?;
    let (digits, multiplier) = match amount.as_bytes().last()? {
        b'm' | b'u' | b'n' | b'p' => amount.split_at(amount.len() - 1),
        _ => (amount, ""),
    };
    if digits.is_empty()
        || digits.starts_with('0')
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let value: u128 = digits.parse().ok()?;
    let millisats = match multiplier {
        "" => value.checked_mul(MILLISATS_PER_BTC)?,
        "m" => value.checked_mul(MILLISATS_PER_BTC / 1_000)?,
        "u" => value.checked_mul(MILLISATS_PER_BTC / 1_000_000)?,
        "n" => value.checked_mul(MILLISATS_PER_BTC / 1_000_000_000)?,
        // A pico-bitcoin is a tenth of a millisatoshi.
        _ if value % 10 == 0 => value / 10,
        _ => return None,
    };
    Some((network, millisats))
}

fn signing_digest(prefix: &str, words: &[u8]) -> Option<[u8; 32]> {
    let mut hash = Sha256::new();
    hash.update(prefix.as_bytes());
    hash.update(words_to_bytes(words, true)?);
    Some(hash.finalize().into())
}

/// Decode and fully check a BOLT11 invoice.
///
/// # Errors
/// `InvalidInvoice` for anything that is not a well-formed, correctly signed
/// invoice with an amount in whole satoshi and a payment hash.
pub fn decode_bolt11(invoice: &str) -> Result<Bolt11Invoice, LightningError> {
    decode(invoice).ok_or(LightningError::InvalidInvoice)
}

fn decode(invoice: &str) -> Option<Bolt11Invoice> {
    // Bech32 forbids mixed case; the lower-case form is the one signed.
    if invoice.bytes().any(|byte| byte.is_ascii_uppercase())
        && invoice.bytes().any(|byte| byte.is_ascii_lowercase())
    {
        return None;
    }
    let invoice = invoice.to_ascii_lowercase();
    let separator = invoice.rfind('1')?;
    let (prefix, data) = (&invoice[..separator], &invoice[separator + 1..]);
    let words: Vec<u8> = data
        .bytes()
        .map(|byte| {
            CHARSET
                .iter()
                .position(|candidate| *candidate == byte)
                .and_then(|index| u8::try_from(index).ok())
        })
        .collect::<Option<_>>()?;
    if words.len() < CHECKSUM_WORDS + TIMESTAMP_WORDS + SIGNATURE_WORDS
        || polymod(
            expand_prefix(prefix)
                .into_iter()
                .chain(words.iter().copied()),
        ) != 1
    {
        return None;
    }
    let (network, millisats) = parse_prefix(prefix)?;
    if millisats == 0 || millisats % 1_000 != 0 {
        return None;
    }
    let amount_sats = u64::try_from(millisats / 1_000).ok()?;

    let words = &words[..words.len() - CHECKSUM_WORDS];
    let (signed, signature) = words.split_at(words.len() - SIGNATURE_WORDS);
    let created_at = words_to_number(&signed[..TIMESTAMP_WORDS])?;

    let mut payment_hash = None;
    let mut expiry = DEFAULT_EXPIRY_SECONDS;
    let mut named_payee = None;
    let mut fields = &signed[TIMESTAMP_WORDS..];
    while !fields.is_empty() {
        if fields.len() < 3 {
            return None;
        }
        let tag = fields[0];
        let length = usize::from(fields[1]) * 32 + usize::from(fields[2]);
        let value = fields.get(3..3 + length)?;
        fields = &fields[3 + length..];
        match tag {
            // A field of the wrong length is skipped, as the format requires.
            TAG_PAYMENT_HASH if length == 52 && payment_hash.is_none() => {
                payment_hash = Some(<[u8; 32]>::try_from(words_to_bytes(value, false)?).ok()?);
            }
            TAG_PAYEE if length == 53 && named_payee.is_none() => {
                named_payee = Some(<[u8; 33]>::try_from(words_to_bytes(value, false)?).ok()?);
            }
            TAG_EXPIRY => expiry = words_to_number(value)?,
            _ => {}
        }
    }
    let payment_hash = payment_hash?;

    let signature = words_to_bytes(signature, false)?;
    let recovery = RecoveryId::from_i32(i32::from(*signature.last()?)).ok()?;
    let signature = RecoverableSignature::from_compact(&signature[..64], recovery).ok()?;
    let digest = Message::from_digest(signing_digest(prefix, signed)?);
    let secp = Secp256k1::new();
    let payee = secp.recover_ecdsa(&digest, &signature).ok()?;
    secp.verify_ecdsa(&digest, &signature.to_standard(), &payee)
        .ok()?;
    let payee_node_id = payee.serialize();
    if named_payee.is_some_and(|named| named != payee_node_id) {
        return None;
    }
    Some(Bolt11Invoice {
        network,
        invoice: DecodedInvoice {
            payment_hash,
            amount_sats,
            created_at,
            expires_at: created_at.checked_add(expiry)?,
            payee_node_id,
        },
    })
}

/// A decoder that accepts invoices for one network only.
#[derive(Clone, Copy, Debug)]
pub struct Bolt11Decoder {
    pub network: InvoiceNetwork,
}

impl LightningInvoiceDecoder for Bolt11Decoder {
    fn decode_and_verify(&self, bolt11: &str) -> Result<DecodedInvoice, LightningError> {
        let decoded = decode_bolt11(bolt11)?;
        if decoded.network != self.network {
            return Err(LightningError::InvalidInvoice);
        }
        Ok(decoded.invoice)
    }
}

/// Build and sign an invoice as a Lightning node would. ABSL has no node of
/// its own; this exists for the mock Lightning backend and for tests, so
/// that everything downstream handles a real invoice string.
///
/// # Errors
/// `InvalidInvoice` when the amount is zero or the times overflow.
pub fn sign_invoice(
    network: InvoiceNetwork,
    amount_sats: u64,
    created_at: u64,
    lifetime_seconds: u32,
    payment_hash: [u8; 32],
    payment_secret: [u8; 32],
    description: &str,
    node_secret: &SecretKey,
) -> Result<CreatedInvoice, LightningError> {
    if amount_sats == 0 || created_at >= 1 << 35 || lifetime_seconds == 0 {
        return Err(LightningError::InvalidInvoice);
    }
    let expires_at = created_at
        .checked_add(u64::from(lifetime_seconds))
        .ok_or(LightningError::InvalidInvoice)?;
    // Ten nano-bitcoin are one satoshi.
    let nanos = amount_sats
        .checked_mul(10)
        .ok_or(LightningError::InvalidInvoice)?;
    let prefix = format!("ln{}{nanos}n", network.prefix());
    let mut words = number_to_words(created_at, TIMESTAMP_WORDS);
    let mut field = |tag: u8, value: Vec<u8>| {
        words.push(tag);
        words.extend(number_to_words(value.len() as u64, 2));
        words.extend(value);
    };
    field(TAG_PAYMENT_HASH, bytes_to_words(&payment_hash));
    field(TAG_PAYMENT_SECRET, bytes_to_words(&payment_secret));
    field(TAG_DESCRIPTION, bytes_to_words(description.as_bytes()));
    let mut expiry = number_to_words(u64::from(lifetime_seconds), 7);
    while expiry.len() > 1 && expiry[0] == 0 {
        expiry.remove(0);
    }
    field(TAG_EXPIRY, expiry);

    let digest = signing_digest(&prefix, &words).ok_or(LightningError::InvalidInvoice)?;
    let secp = Secp256k1::new();
    let (recovery, compact) = secp
        .sign_ecdsa_recoverable(&Message::from_digest(digest), node_secret)
        .serialize_compact();
    let mut signature = compact.to_vec();
    signature.push(u8::try_from(recovery.to_i32()).map_err(|_| LightningError::InvalidInvoice)?);
    words.extend(bytes_to_words(&signature));

    let checksum = polymod(
        expand_prefix(&prefix)
            .into_iter()
            .chain(words.iter().copied())
            .chain([0; CHECKSUM_WORDS]),
    ) ^ 1;
    for index in 0..CHECKSUM_WORDS {
        words.push(((checksum >> (5 * (CHECKSUM_WORDS - 1 - index))) & 31) as u8);
    }
    let mut bolt11 = prefix;
    bolt11.push('1');
    bolt11.extend(
        words
            .iter()
            .map(|word| char::from(CHARSET[usize::from(*word)])),
    );
    Ok(CreatedInvoice {
        bolt11,
        payment_hash,
        amount_sats,
        created_at,
        expires_at,
        payee_node_id: PublicKey::from_secret_key(&secp, node_secret).serialize(),
    })
}
