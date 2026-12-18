//! Draft Bitcoin Script construction for the Block 7 collateral policy.
//!
//! This module builds draft Taproot leaves for the Block 7 policy. It is not a
//! complete C/E/F output descriptor and does not construct or sign a spend.

use std::str::FromStr;

use miniscript::bitcoin::{Network, ScriptBuf, secp256k1::XOnlyPublicKey, sighash::TapSighashType};
use miniscript::{Miniscript, Tap};

/// Key holders and signing threshold of the full, stage-three committee.
/// Stage one uses two of three and stage two uses four of five; see
/// [`committee_threshold`].
pub const COMMITTEE_KEY_COUNT: usize = 9;
pub const COMMITTEE_THRESHOLD: usize = 6;

/// The signing threshold for a committee of this many key holders, or `None`
/// if the size is not one of the three staged sizes (three, five, nine).
#[must_use]
pub fn committee_threshold(key_holders: usize) -> Option<usize> {
    absl_engine::committee::CommitteeStage::for_key_holders(key_holders)
        .map(|stage| stage.rules().threshold)
}
pub const F1_CSV_DELAY_BLOCKS: u16 = 288;
/// The open pool's door for the provider alone: about six months (182.5
/// days of 144 blocks) after a note was made. If the key holders refuse to
/// release a provider's notes, he waits this out. A working pool's notes are
/// renewed well before it opens.
pub const C_PROVIDER_RECOVERY_CSV_DELAY_BLOCKS: u16 = 26_280;
pub const E3_PROVIDER_CSV_DELAY_BLOCKS: u16 = 5_184;
pub const E4_BACKUP_CSV_DELAY_BLOCKS: u16 = 5_040;
pub const F4_PROVIDER_CSV_DELAY_BLOCKS: u16 = 26_064;
pub const F5_BACKUP_CSV_DELAY_BLOCKS: u16 = 25_920;
pub const BLOCK7_POLICY_VERSION_V1: u16 = 1;

/// Block 7 profile v1 is deliberately restricted to signet until the Script
/// and transaction policy has received independent review.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Block7KeyProfileV1 {
    pub policy_version: u16,
    pub network: Network,
    pub provider_key: [u8; 32],
    pub backup_key: [u8; 32],
    pub committee_keys: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedBlock7KeyProfileV1 {
    pub policy_version: u16,
    pub network: Network,
    pub provider_key: XOnlyPublicKey,
    pub backup_key: XOnlyPublicKey,
    /// Canonically sorted x-only keys. Role overlap and duplicates are rejected.
    pub committee_keys: Vec<XOnlyPublicKey>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Block7ProfileError {
    UnsupportedPolicyVersion,
    UnsupportedNetwork,
    InvalidProviderKey,
    InvalidBackupKey,
    ProviderAndBackupMustDiffer,
    WrongCommitteeSize,
    InvalidCommitteeKey,
    DuplicateKeyOrRoleOverlap,
}

impl Block7KeyProfileV1 {
    /// Validate key separation and policy/network scope before compiling any
    /// Block 7 leaves. A future policy version must use a new output policy.
    pub fn validate(self) -> Result<ValidatedBlock7KeyProfileV1, Block7ProfileError> {
        if self.policy_version != BLOCK7_POLICY_VERSION_V1 {
            return Err(Block7ProfileError::UnsupportedPolicyVersion);
        }
        if self.network != Network::Signet {
            return Err(Block7ProfileError::UnsupportedNetwork);
        }
        let provider_key = XOnlyPublicKey::from_slice(&self.provider_key)
            .map_err(|_| Block7ProfileError::InvalidProviderKey)?;
        let backup_key = XOnlyPublicKey::from_slice(&self.backup_key)
            .map_err(|_| Block7ProfileError::InvalidBackupKey)?;
        if provider_key == backup_key {
            return Err(Block7ProfileError::ProviderAndBackupMustDiffer);
        }
        let committee_keys =
            canonical_committee_keys(&self.committee_keys).map_err(|error| match error {
                CommitteeKeyError::WrongSize => Block7ProfileError::WrongCommitteeSize,
                CommitteeKeyError::InvalidKey => Block7ProfileError::InvalidCommitteeKey,
                CommitteeKeyError::DuplicateKey => Block7ProfileError::DuplicateKeyOrRoleOverlap,
            })?;
        if committee_keys.contains(&provider_key) || committee_keys.contains(&backup_key) {
            return Err(Block7ProfileError::DuplicateKeyOrRoleOverlap);
        }

        Ok(ValidatedBlock7KeyProfileV1 {
            policy_version: self.policy_version,
            network: self.network,
            provider_key,
            backup_key,
            committee_keys,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FixedTemplateSighashError {
    UnsupportedSighashType,
}

/// Fixed-shape committee-approved spends must commit to all outputs. Taproot
/// DEFAULT and ALL do so; NONE, SINGLE, and ANYONECANPAY variants are rejected.
pub fn validate_fixed_template_sighash(
    sighash_type: TapSighashType,
) -> Result<(), FixedTemplateSighashError> {
    match sighash_type {
        TapSighashType::Default | TapSighashType::All => Ok(()),
        _ => Err(FixedTemplateSighashError::UnsupportedSighashType),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum F1ScriptError {
    WrongCommitteeSize,
    InvalidXOnlyKey,
    DuplicateCommitteeKey,
    InvalidMiniscript,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CToEScriptError {
    WrongCommitteeSize,
    InvalidProviderKey,
    InvalidXOnlyKey,
    DuplicateCommitteeKey,
    ProviderIsCommitteeMember,
    InvalidMiniscript,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderCsvScriptError {
    InvalidProviderKey,
    InvalidMiniscript,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CommitteeKeyError {
    WrongSize,
    InvalidKey,
    DuplicateKey,
}

fn canonical_committee_keys(
    committee_key_bytes: &[[u8; 32]],
) -> Result<Vec<XOnlyPublicKey>, CommitteeKeyError> {
    if committee_threshold(committee_key_bytes.len()).is_none() {
        return Err(CommitteeKeyError::WrongSize);
    }

    let mut keys = committee_key_bytes
        .iter()
        .map(|bytes| XOnlyPublicKey::from_slice(bytes).map_err(|_| CommitteeKeyError::InvalidKey))
        .collect::<Result<Vec<_>, _>>()?;

    keys.sort_by_key(XOnlyPublicKey::serialize);
    if keys.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(CommitteeKeyError::DuplicateKey);
    }
    Ok(keys)
}

/// Threshold for an already validated committee key list.
fn staged_threshold(keys: &[XOnlyPublicKey]) -> usize {
    committee_threshold(keys.len()).expect("canonical committee keys have a staged size")
}

fn compile_tapscript_policy(policy: &str) -> Result<ScriptBuf, ()> {
    let miniscript = Miniscript::<XOnlyPublicKey, Tap>::from_str(policy).map_err(|_| ())?;
    miniscript.sanity_check().map_err(|_| ())?;
    Ok(miniscript.encode())
}

fn encode_keys(keys: &[XOnlyPublicKey]) -> String {
    keys.iter()
        .map(|key| {
            key.serialize()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn committee_csv_leaf(
    committee_key_bytes: &[[u8; 32]],
    delay_blocks: u16,
) -> Result<ScriptBuf, F1ScriptError> {
    let keys = canonical_committee_keys(committee_key_bytes).map_err(|error| match error {
        CommitteeKeyError::WrongSize => F1ScriptError::WrongCommitteeSize,
        CommitteeKeyError::InvalidKey => F1ScriptError::InvalidXOnlyKey,
        CommitteeKeyError::DuplicateKey => F1ScriptError::DuplicateCommitteeKey,
    })?;
    let policy = format!(
        "and_v(v:older({delay_blocks}),multi_a({},{}))",
        staged_threshold(&keys),
        encode_keys(&keys),
    );
    compile_tapscript_policy(&policy).map_err(|_| F1ScriptError::InvalidMiniscript)
}

/// Build the F1 Taproot script leaf: wait 288 blocks from F confirmation,
/// then require six signatures from the fixed nine-key committee.
///
/// Key bytes are x-only secp256k1 public keys. The builder sorts the keys by
/// their serialized 32-byte value before compiling so all implementations
/// produce the same leaf for the same committee set.
///
/// This leaf enforces only the delay and signature threshold. It does not
/// establish that a Block 6 decision is valid, that SAR checks passed, or that
/// a payout has the correct amount. Those checks must guard the signer.
pub fn build_f1_csv_6_of_9_leaf(
    committee_key_bytes: &[[u8; 32]],
) -> Result<ScriptBuf, F1ScriptError> {
    committee_csv_leaf(committee_key_bytes, F1_CSV_DELAY_BLOCKS)
}

/// Build a provider-only relative-timelock leaf used for the named E/F
/// recovery branches. The caller must select only a Rulebook-approved delay.
fn build_provider_csv_leaf(
    provider_key_bytes: [u8; 32],
    delay_blocks: u16,
) -> Result<ScriptBuf, ProviderCsvScriptError> {
    let provider_key = XOnlyPublicKey::from_slice(&provider_key_bytes)
        .map_err(|_| ProviderCsvScriptError::InvalidProviderKey)?;
    let policy = format!(
        "and_v(v:older({delay_blocks}),pk({}))",
        encode_keys(&[provider_key])
    );
    compile_tapscript_policy(&policy).map_err(|_| ProviderCsvScriptError::InvalidMiniscript)
}

pub fn build_e3_provider_exit_leaf(
    provider_key_bytes: [u8; 32],
) -> Result<ScriptBuf, ProviderCsvScriptError> {
    build_provider_csv_leaf(provider_key_bytes, E3_PROVIDER_CSV_DELAY_BLOCKS)
}

pub fn build_e4_backup_exit_leaf(
    backup_key_bytes: [u8; 32],
) -> Result<ScriptBuf, ProviderCsvScriptError> {
    build_provider_csv_leaf(backup_key_bytes, E4_BACKUP_CSV_DELAY_BLOCKS)
}

pub fn build_f4_provider_recovery_leaf(
    provider_key_bytes: [u8; 32],
) -> Result<ScriptBuf, ProviderCsvScriptError> {
    build_provider_csv_leaf(provider_key_bytes, F4_PROVIDER_CSV_DELAY_BLOCKS)
}

pub fn build_f5_backup_recovery_leaf(
    backup_key_bytes: [u8; 32],
) -> Result<ScriptBuf, ProviderCsvScriptError> {
    build_provider_csv_leaf(backup_key_bytes, F5_BACKUP_CSV_DELAY_BLOCKS)
}

/// The open pool's six-month door for the provider alone.
pub fn build_c_provider_recovery_leaf(
    provider_key_bytes: [u8; 32],
) -> Result<ScriptBuf, ProviderCsvScriptError> {
    build_provider_csv_leaf(provider_key_bytes, C_PROVIDER_RECOVERY_CSV_DELAY_BLOCKS)
}

/// Build a 6-of-9 committee authorization leaf without a timelock.
pub fn build_committee_6_of_9_leaf(
    committee_key_bytes: &[[u8; 32]],
) -> Result<ScriptBuf, F1ScriptError> {
    let keys = canonical_committee_keys(committee_key_bytes).map_err(|error| match error {
        CommitteeKeyError::WrongSize => F1ScriptError::WrongCommitteeSize,
        CommitteeKeyError::InvalidKey => F1ScriptError::InvalidXOnlyKey,
        CommitteeKeyError::DuplicateKey => F1ScriptError::DuplicateCommitteeKey,
    })?;
    let policy = format!(
        "multi_a({},{})",
        staged_threshold(&keys),
        encode_keys(&keys)
    );
    compile_tapscript_policy(&policy).map_err(|_| F1ScriptError::InvalidMiniscript)
}

/// Build a provider plus 6-of-9 committee authorization leaf for cooperative
/// paths. Outputs still require a transaction checker; Script does not encode
/// the successor-output policy.
pub fn build_provider_committee_6_of_9_leaf(
    provider_key_bytes: [u8; 32],
    committee_key_bytes: &[[u8; 32]],
) -> Result<ScriptBuf, CToEScriptError> {
    build_provider_committee_leaf(provider_key_bytes, committee_key_bytes)
}

/// Build one Z_E authorization leaf using the selected provider key (P or Pb)
/// plus the 6-of-9 committee threshold. This encodes signatures only; the
/// fixed E-to-F transaction and trigger checks are outside Script.
pub fn build_e_to_f_authorization_leaf(
    provider_key_bytes: [u8; 32],
    committee_key_bytes: &[[u8; 32]],
) -> Result<ScriptBuf, CToEScriptError> {
    build_provider_committee_leaf(provider_key_bytes, committee_key_bytes)
}

fn build_provider_committee_leaf(
    provider_key_bytes: [u8; 32],
    committee_key_bytes: &[[u8; 32]],
) -> Result<ScriptBuf, CToEScriptError> {
    let provider_key = XOnlyPublicKey::from_slice(&provider_key_bytes)
        .map_err(|_| CToEScriptError::InvalidProviderKey)?;
    let committee_keys =
        canonical_committee_keys(committee_key_bytes).map_err(|error| match error {
            CommitteeKeyError::WrongSize => CToEScriptError::WrongCommitteeSize,
            CommitteeKeyError::InvalidKey => CToEScriptError::InvalidXOnlyKey,
            CommitteeKeyError::DuplicateKey => CToEScriptError::DuplicateCommitteeKey,
        })?;
    if committee_keys.contains(&provider_key) {
        return Err(CToEScriptError::ProviderIsCommitteeMember);
    }

    let policy = format!(
        "and_v(v:pk({}),multi_a({},{}))",
        encode_keys(&[provider_key]),
        staged_threshold(&committee_keys),
        encode_keys(&committee_keys),
    );
    compile_tapscript_policy(&policy).map_err(|_| CToEScriptError::InvalidMiniscript)
}

/// Build one authorization leaf for a C-to-E exit: the supplied provider key
/// (P or Pb) and six of the nine committee keys must sign. Compile separate
/// leaves for P and Pb when both exit keys are supported by the descriptor.
///
/// Critical boundary: this leaf only checks signatures. Tapscript does not
/// constrain the transaction's outputs, so committee signers must independently
/// verify that the exact transaction creates the approved E output before they
/// sign. This leaf alone cannot force C to become E.
pub fn build_c_to_e_authorization_leaf(
    provider_key_bytes: [u8; 32],
    committee_key_bytes: &[[u8; 32]],
) -> Result<ScriptBuf, CToEScriptError> {
    build_provider_committee_leaf(provider_key_bytes, committee_key_bytes)
}
