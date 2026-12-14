//! Domain-separated commitment to an on-chain refund script.

use sha2::{Digest, Sha256};

use crate::errors::ProtocolError;

const REFUND_COMMITMENT_DOMAIN: &[u8] = b"ABSL/refund/v2";
const MAX_SCRIPT_PUBKEY_LEN: usize = 10_000;

/// Commit to a refund output script without publishing the destination.
///
/// The caller must generate `salt` from a cryptographically secure random
/// source and retain it with the script. This function is deterministic and
/// does not validate that the script is standard, spendable, or suitable for
/// the selected Bitcoin chain; those checks belong to the wallet's address
/// parser before the script is committed.
pub fn refund_commitment(
    chain_genesis_hash: &[u8; 32],
    salt: &[u8; 32],
    script_pubkey: &[u8],
) -> Result<[u8; 32], ProtocolError> {
    if script_pubkey.is_empty() || script_pubkey.len() > MAX_SCRIPT_PUBKEY_LEN {
        return Err(ProtocolError::InvalidRefundScript);
    }

    let mut hash = Sha256::new();
    hash.update(REFUND_COMMITMENT_DOMAIN);
    hash.update(chain_genesis_hash);
    hash.update(salt);
    hash.update(compact_size(script_pubkey.len() as u64));
    hash.update(script_pubkey);
    Ok(hash.finalize().into())
}

/// Verify that a revealed Bitcoin network, salt, and script open the exact
/// refund commitment bound into the accepted order.
pub fn verify_refund_opening(
    chain_genesis_hash: &[u8; 32],
    expected_commitment: &[u8; 32],
    salt: &[u8; 32],
    script_pubkey: &[u8],
) -> Result<(), ProtocolError> {
    if &refund_commitment(chain_genesis_hash, salt, script_pubkey)? != expected_commitment {
        return Err(ProtocolError::InvalidRefundScript);
    }
    Ok(())
}

fn compact_size(value: u64) -> Vec<u8> {
    match value {
        0..=252 => vec![value as u8],
        253..=65_535 => {
            let mut bytes = vec![0xfd];
            bytes.extend_from_slice(&(value as u16).to_le_bytes());
            bytes
        }
        65_536..=4_294_967_295 => {
            let mut bytes = vec![0xfe];
            bytes.extend_from_slice(&(value as u32).to_le_bytes());
            bytes
        }
        _ => {
            let mut bytes = vec![0xff];
            bytes.extend_from_slice(&value.to_le_bytes());
            bytes
        }
    }
}
