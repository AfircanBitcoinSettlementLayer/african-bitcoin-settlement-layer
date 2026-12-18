//! Deterministic Signet-only Taproot descriptor construction for Block 7.
//!
//! Callers provide a public random NUMS tweak and a fixed ordered list of
//! distinct tapscript policies. The result includes the checksummed descriptor
//! and the values wallets/checkers need to independently reconstruct the output.

use std::str::FromStr;

use miniscript::bitcoin::{
    Network, ScriptBuf,
    hashes::Hash,
    secp256k1::{Parity, PublicKey, Scalar, Secp256k1, XOnlyPublicKey},
};
use miniscript::descriptor::{Descriptor, checksum};
use miniscript::{Miniscript, Tap};
use sha2::{Digest, Sha256};

use crate::bitcoin_script::{
    BLOCK7_POLICY_VERSION_V1, Block7KeyProfileV1, Block7ProfileError, CToEScriptError,
    F1ScriptError, ProviderCsvScriptError, ValidatedBlock7KeyProfileV1,
    build_c_provider_recovery_leaf, build_committee_6_of_9_leaf, build_e3_provider_exit_leaf,
    build_e4_backup_exit_leaf, build_f1_csv_6_of_9_leaf, build_f4_provider_recovery_leaf,
    build_f5_backup_recovery_leaf, build_provider_committee_6_of_9_leaf,
};

const BIP341_NUMS_X: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
const MAX_TAPTREE_LEAVES: usize = 128;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompiledTaprootLeaf {
    pub depth: u8,
    pub script_hex: String,
    pub tapleaf_hash: String,
    pub control_block_hex: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompiledTaprootDescriptor {
    pub policy_version: u16,
    pub network: Network,
    pub nums_tweak: [u8; 32],
    pub internal_key: [u8; 32],
    pub descriptor: String,
    /// Canonical policy expressions in the exact tree order.
    pub ordered_leaf_policies: Vec<String>,
    pub descriptor_hash: [u8; 32],
    pub address: String,
    pub script_pubkey_hex: String,
    pub merkle_root: [u8; 32],
    pub leaves: Vec<CompiledTaprootLeaf>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DescriptorBuildError {
    UnsupportedPolicyVersion,
    UnsupportedNetwork,
    ZeroNumsTweak,
    InvalidNumsTweak,
    InvalidNumsPoint,
    EmptyTree,
    TooManyLeaves,
    DuplicateLeaf,
    InvalidMiniscript,
    InvalidDescriptor,
    DescriptorLeafMismatch,
    MissingMerkleRoot,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Block7StateDescriptorsV1 {
    pub c: CompiledTaprootDescriptor,
    pub e: CompiledTaprootDescriptor,
    pub f: CompiledTaprootDescriptor,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Block7StateDescriptorError {
    InvalidProfile(Block7ProfileError),
    InvalidScriptLeaf,
    InvalidDescriptor(DescriptorBuildError),
    ReusedNumsTweak,
}

impl From<F1ScriptError> for Block7StateDescriptorError {
    fn from(_: F1ScriptError) -> Self {
        Self::InvalidScriptLeaf
    }
}

impl From<CToEScriptError> for Block7StateDescriptorError {
    fn from(_: CToEScriptError) -> Self {
        Self::InvalidScriptLeaf
    }
}

impl From<ProviderCsvScriptError> for Block7StateDescriptorError {
    fn from(_: ProviderCsvScriptError) -> Self {
        Self::InvalidScriptLeaf
    }
}

#[derive(Clone, Debug)]
struct TreeNode {
    expression: String,
    leaf_indices: Vec<usize>,
}

/// Compile a fully specified tapscript policy list into a checksummed `tr()`
/// descriptor and all reviewable output data. Pairing is deterministic: at
/// each level, adjacent nodes are paired left-to-right and an odd final node
/// is carried unchanged to the next level.
pub fn build_signet_taproot_descriptor_v1(
    network: Network,
    policy_version: u16,
    nums_tweak: [u8; 32],
    ordered_leaf_policies: &[&str],
) -> Result<CompiledTaprootDescriptor, DescriptorBuildError> {
    if policy_version != BLOCK7_POLICY_VERSION_V1 {
        return Err(DescriptorBuildError::UnsupportedPolicyVersion);
    }
    if network != Network::Signet {
        return Err(DescriptorBuildError::UnsupportedNetwork);
    }
    if nums_tweak == [0; 32] {
        return Err(DescriptorBuildError::ZeroNumsTweak);
    }
    if ordered_leaf_policies.is_empty() {
        return Err(DescriptorBuildError::EmptyTree);
    }
    if ordered_leaf_policies.len() > MAX_TAPTREE_LEAVES {
        return Err(DescriptorBuildError::TooManyLeaves);
    }

    let mut canonical_policies = Vec::with_capacity(ordered_leaf_policies.len());
    let mut scripts = Vec::<ScriptBuf>::with_capacity(ordered_leaf_policies.len());
    for policy in ordered_leaf_policies {
        let miniscript = Miniscript::<XOnlyPublicKey, Tap>::from_str(policy)
            .map_err(|_| DescriptorBuildError::InvalidMiniscript)?;
        miniscript
            .sanity_check()
            .map_err(|_| DescriptorBuildError::InvalidMiniscript)?;
        let script = miniscript.encode();
        if scripts.iter().any(|prior| prior == &script) {
            return Err(DescriptorBuildError::DuplicateLeaf);
        }
        canonical_policies.push(miniscript.to_string());
        scripts.push(script);
    }

    let secp = Secp256k1::verification_only();
    let nums_x = XOnlyPublicKey::from_str(BIP341_NUMS_X)
        .map_err(|_| DescriptorBuildError::InvalidNumsPoint)?;
    let tweak =
        Scalar::from_be_bytes(nums_tweak).map_err(|_| DescriptorBuildError::InvalidNumsTweak)?;
    let nums_point = PublicKey::from_x_only_public_key(nums_x, Parity::Even);
    let internal_point = nums_point
        .add_exp_tweak(&secp, &tweak)
        .map_err(|_| DescriptorBuildError::InvalidNumsTweak)?;
    let internal_key = internal_point.x_only_public_key().0;

    let (tree_expression, expected_depths) = deterministic_tree(&canonical_policies);
    if expected_depths.iter().any(|depth| *depth > 128) {
        return Err(DescriptorBuildError::TooManyLeaves);
    }
    let descriptor_body = format!("tr({internal_key},{tree_expression})");
    let parsed = Descriptor::<XOnlyPublicKey>::from_str(&descriptor_body)
        .map_err(|_| DescriptorBuildError::InvalidDescriptor)?;
    let mut checksum_engine = checksum::Engine::new();
    checksum_engine
        .input(&descriptor_body)
        .map_err(|_| DescriptorBuildError::InvalidDescriptor)?;
    let descriptor = format!("{descriptor_body}#{}", checksum_engine.checksum());
    let Descriptor::Tr(tr) = &parsed else {
        return Err(DescriptorBuildError::InvalidDescriptor);
    };

    let spend_info = tr.spend_info();
    let merkle_root = spend_info
        .merkle_root()
        .ok_or(DescriptorBuildError::MissingMerkleRoot)?;
    let mut leaves = Vec::with_capacity(scripts.len());
    for (index, item) in spend_info.leaves().enumerate() {
        if index >= scripts.len()
            || item.depth() != expected_depths[index]
            || item.script() != scripts[index].as_script()
        {
            return Err(DescriptorBuildError::DescriptorLeafMismatch);
        }
        leaves.push(CompiledTaprootLeaf {
            depth: item.depth(),
            script_hex: hex(item.script().as_bytes()),
            tapleaf_hash: item.leaf_hash().to_string(),
            control_block_hex: hex(&item.control_block().serialize()),
        });
    }
    if leaves.len() != scripts.len() {
        return Err(DescriptorBuildError::DescriptorLeafMismatch);
    }

    let address = tr.address(network);
    let mut hash = Sha256::new();
    hash.update(b"ABSL-BLOCK7-DESCRIPTOR-V1\0");
    hash.update(policy_version.to_be_bytes());
    hash.update(network.to_string().as_bytes());
    hash.update(nums_tweak);
    hash.update(descriptor.as_bytes());
    let descriptor_hash: [u8; 32] = hash.finalize().into();

    Ok(CompiledTaprootDescriptor {
        policy_version,
        network,
        nums_tweak,
        internal_key: internal_key.serialize(),
        descriptor,
        ordered_leaf_policies: canonical_policies,
        descriptor_hash,
        address: address.to_string(),
        script_pubkey_hex: hex(tr.script_pubkey().as_bytes()),
        merkle_root: *merkle_root.as_byte_array(),
        leaves,
    })
}

/// Compile the complete v1 script-path leaf sets for the three collateral
/// states. Equal authorization conditions are represented once: cooperative
/// and exit/freeze intent is distinguished by the checked transaction and
/// SAR, not by claiming that Script enforces different outputs.
pub fn build_block7_state_descriptors_v1(
    profile: &ValidatedBlock7KeyProfileV1,
    nums_tweaks: [[u8; 32]; 3],
) -> Result<Block7StateDescriptorsV1, Block7StateDescriptorError> {
    let validated = Block7KeyProfileV1 {
        policy_version: profile.policy_version,
        network: profile.network,
        provider_key: profile.provider_key.serialize(),
        backup_key: profile.backup_key.serialize(),
        committee_keys: profile
            .committee_keys
            .iter()
            .map(|key| key.serialize())
            .collect(),
    }
    .validate()
    .map_err(Block7StateDescriptorError::InvalidProfile)?;
    if nums_tweaks.iter().any(|tweak| *tweak == [0; 32]) {
        return Err(Block7StateDescriptorError::InvalidDescriptor(
            DescriptorBuildError::ZeroNumsTweak,
        ));
    }
    if nums_tweaks[0] == nums_tweaks[1]
        || nums_tweaks[0] == nums_tweaks[2]
        || nums_tweaks[1] == nums_tweaks[2]
    {
        return Err(Block7StateDescriptorError::ReusedNumsTweak);
    }

    // No path of the open pool can be spent by the key holders alone: every
    // spend needs the provider's key or its backup key as well. If the key
    // holders refuse to release a provider's notes, the provider (or his
    // backup key) can take each note alone about six months after it was
    // made.
    let c_policies = vec![
        leaf_policy(&build_provider_committee_6_of_9_leaf(
            validated.provider_key.serialize(),
            &raw_committee(&validated),
        )?)?,
        leaf_policy(&build_provider_committee_6_of_9_leaf(
            validated.backup_key.serialize(),
            &raw_committee(&validated),
        )?)?,
        leaf_policy(&build_c_provider_recovery_leaf(
            validated.provider_key.serialize(),
        )?)?,
        leaf_policy(&build_c_provider_recovery_leaf(
            validated.backup_key.serialize(),
        )?)?,
    ];
    let e_policies = vec![
        leaf_policy(&build_committee_6_of_9_leaf(&raw_committee(&validated))?)?,
        leaf_policy(&build_provider_committee_6_of_9_leaf(
            validated.provider_key.serialize(),
            &raw_committee(&validated),
        )?)?,
        leaf_policy(&build_provider_committee_6_of_9_leaf(
            validated.backup_key.serialize(),
            &raw_committee(&validated),
        )?)?,
        leaf_policy(&build_e3_provider_exit_leaf(
            validated.provider_key.serialize(),
        )?)?,
        leaf_policy(&build_e4_backup_exit_leaf(
            validated.backup_key.serialize(),
        )?)?,
    ];
    let f_policies = vec![
        leaf_policy(&build_f1_csv_6_of_9_leaf(&raw_committee(&validated))?)?,
        leaf_policy(&build_provider_committee_6_of_9_leaf(
            validated.provider_key.serialize(),
            &raw_committee(&validated),
        )?)?,
        leaf_policy(&build_provider_committee_6_of_9_leaf(
            validated.backup_key.serialize(),
            &raw_committee(&validated),
        )?)?,
        leaf_policy(&build_f4_provider_recovery_leaf(
            validated.provider_key.serialize(),
        )?)?,
        leaf_policy(&build_f5_backup_recovery_leaf(
            validated.backup_key.serialize(),
        )?)?,
    ];

    let compile = |tweak, policies: &[String]| {
        let refs = policies.iter().map(String::as_str).collect::<Vec<_>>();
        build_signet_taproot_descriptor_v1(Network::Signet, validated.policy_version, tweak, &refs)
            .map_err(Block7StateDescriptorError::InvalidDescriptor)
    };
    Ok(Block7StateDescriptorsV1 {
        c: compile(nums_tweaks[0], &c_policies)?,
        e: compile(nums_tweaks[1], &e_policies)?,
        f: compile(nums_tweaks[2], &f_policies)?,
    })
}

fn raw_committee(profile: &ValidatedBlock7KeyProfileV1) -> Vec<[u8; 32]> {
    profile
        .committee_keys
        .iter()
        .map(|key| key.serialize())
        .collect()
}

fn leaf_policy(script: &ScriptBuf) -> Result<String, Block7StateDescriptorError> {
    Miniscript::<XOnlyPublicKey, Tap>::decode(script.as_script())
        .map(|miniscript| miniscript.to_string())
        .map_err(|_| Block7StateDescriptorError::InvalidScriptLeaf)
}

fn deterministic_tree(policies: &[String]) -> (String, Vec<u8>) {
    let mut depths = vec![0u8; policies.len()];
    let mut nodes = policies
        .iter()
        .enumerate()
        .map(|(index, expression)| TreeNode {
            expression: expression.clone(),
            leaf_indices: vec![index],
        })
        .collect::<Vec<_>>();

    while nodes.len() > 1 {
        let mut next = Vec::with_capacity(nodes.len().div_ceil(2));
        let mut iter = nodes.into_iter();
        while let Some(left) = iter.next() {
            if let Some(right) = iter.next() {
                for index in left.leaf_indices.iter().chain(&right.leaf_indices) {
                    depths[*index] += 1;
                }
                let mut leaf_indices = left.leaf_indices;
                leaf_indices.extend(right.leaf_indices);
                next.push(TreeNode {
                    expression: format!("{{{},{}}}", left.expression, right.expression),
                    leaf_indices,
                });
            } else {
                next.push(left);
            }
        }
        nodes = next;
    }
    (nodes.remove(0).expression.clone(), depths)
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[usize::from(byte >> 4)] as char);
        output.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    output
}
