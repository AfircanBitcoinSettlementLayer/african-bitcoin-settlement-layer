//! Deterministic fixed-shape Bitcoin transaction construction and checks.
//!
//! These helpers enforce transaction arithmetic and shape. They do not prove
//! that a Block 6 decision is valid, that a freeze trigger occurred, or that
//! signers followed the policy. Those checks must happen before signing.

use miniscript::bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, absolute::LockTime,
    transaction::Version,
};

use crate::bitcoin_script::F1_CSV_DELAY_BLOCKS;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClaimantPayoutV1 {
    /// Stable order identifier used for deterministic output ordering.
    pub order_id: [u8; 32],
    pub script_pubkey: ScriptBuf,
    /// Exact sats owed to this claimant. Miner fees are never deducted here.
    pub principal_sats: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FixedPayoutRequestV1 {
    pub source_outpoint: OutPoint,
    pub source_value_sats: u64,
    pub successor_script_pubkey: ScriptBuf,
    pub claims: Vec<ClaimantPayoutV1>,
    pub miner_fee_sats: u64,
    /// Deployment parameter derived from the selected output scripts and
    /// relay policy. Must be set from the parameter registry; never guessed.
    pub minimum_output_sats: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FixedPayoutError {
    EmptyClaims,
    EmptyScript,
    ZeroPrincipal,
    DuplicateOrderId,
    OutputBelowConfiguredFloor,
    ArithmeticOverflow,
    InsufficientSuccessorValue,
    ZeroFee,
    InvalidRequest,
}

/// Build an F1 fixed-shape payout transaction. It has one F input, uses the
/// 288-block block-based CSV sequence, pays every listed principal exactly,
/// and places the successor collateral output last. The supplied fee is
/// subtracted only from that successor output.
pub fn build_f1_payout_transaction_v1(
    request: &FixedPayoutRequestV1,
) -> Result<Transaction, FixedPayoutError> {
    build_fixed_payout(
        request,
        Sequence::from_consensus(u32::from(F1_CSV_DELAY_BLOCKS)),
    )
}

/// Build a P1 refund transaction: the committee-only spend of active
/// collateral `C` that pays decided refunds. It has one C input, pays every
/// listed principal exactly, and returns the rest to the successor collateral
/// output, which is placed last. The fee is subtracted only from the
/// successor, never from a refund. There is no relative timelock.
///
/// Script cannot check a decision. Each key holder must run
/// [`check_p1_refund_transaction_v1`] against the published decision before
/// signing.
pub fn build_p1_refund_transaction_v1(
    request: &FixedPayoutRequestV1,
) -> Result<Transaction, FixedPayoutError> {
    build_fixed_payout(request, Sequence::ENABLE_RBF_NO_LOCKTIME)
}

fn build_fixed_payout(
    request: &FixedPayoutRequestV1,
    sequence: Sequence,
) -> Result<Transaction, FixedPayoutError> {
    if request.claims.is_empty() {
        return Err(FixedPayoutError::EmptyClaims);
    }
    if request.successor_script_pubkey.is_empty() || request.minimum_output_sats == 0 {
        return Err(FixedPayoutError::InvalidRequest);
    }
    if request.miner_fee_sats == 0 {
        return Err(FixedPayoutError::ZeroFee);
    }

    let mut claims = request.claims.clone();
    claims.sort_by_key(|claim| claim.order_id);
    if claims.iter().any(|claim| claim.script_pubkey.is_empty()) {
        return Err(FixedPayoutError::EmptyScript);
    }
    if claims.iter().any(|claim| claim.principal_sats == 0) {
        return Err(FixedPayoutError::ZeroPrincipal);
    }
    if claims
        .windows(2)
        .any(|pair| pair[0].order_id == pair[1].order_id)
    {
        return Err(FixedPayoutError::DuplicateOrderId);
    }
    if claims
        .iter()
        .any(|claim| claim.principal_sats < request.minimum_output_sats)
    {
        return Err(FixedPayoutError::OutputBelowConfiguredFloor);
    }

    let principal_total = claims.iter().try_fold(0u64, |sum, claim| {
        sum.checked_add(claim.principal_sats)
            .ok_or(FixedPayoutError::ArithmeticOverflow)
    })?;
    let successor_value = request
        .source_value_sats
        .checked_sub(principal_total)
        .and_then(|value| value.checked_sub(request.miner_fee_sats))
        .ok_or(FixedPayoutError::InsufficientSuccessorValue)?;
    if successor_value < request.minimum_output_sats {
        return Err(FixedPayoutError::InsufficientSuccessorValue);
    }

    let mut outputs = claims
        .into_iter()
        .map(|claim| TxOut {
            value: Amount::from_sat(claim.principal_sats),
            script_pubkey: claim.script_pubkey,
        })
        .collect::<Vec<_>>();
    outputs.push(TxOut {
        value: Amount::from_sat(successor_value),
        script_pubkey: request.successor_script_pubkey.clone(),
    });

    Ok(Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: request.source_outpoint,
            script_sig: ScriptBuf::new(),
            sequence,
            witness: Default::default(),
        }],
        output: outputs,
    })
}

/// Recheck a fixed payout's accounting without relying on builder output.
/// Returns the actual fee (input value minus all outputs) on success.
pub fn check_f1_payout_transaction_v1(
    transaction: &Transaction,
    source_outpoint: OutPoint,
    source_value_sats: u64,
    expected_claims: &[ClaimantPayoutV1],
    expected_successor_script_pubkey: &ScriptBuf,
    expected_fee_sats: u64,
    minimum_output_sats: u64,
) -> Result<u64, FixedPayoutError> {
    check_fixed_payout(
        transaction,
        source_outpoint,
        source_value_sats,
        expected_claims,
        expected_successor_script_pubkey,
        expected_fee_sats,
        minimum_output_sats,
        Sequence::from_consensus(u32::from(F1_CSV_DELAY_BLOCKS)),
    )
}

/// Recheck a P1 refund transaction without trusting its builder: one C input,
/// each refund paid in full to its script, the remainder back to the
/// successor collateral, and exactly the expected fee. A key holder runs this
/// with the refunds taken from published decisions before signing.
pub fn check_p1_refund_transaction_v1(
    transaction: &Transaction,
    source_outpoint: OutPoint,
    source_value_sats: u64,
    expected_claims: &[ClaimantPayoutV1],
    expected_successor_script_pubkey: &ScriptBuf,
    expected_fee_sats: u64,
    minimum_output_sats: u64,
) -> Result<u64, FixedPayoutError> {
    check_fixed_payout(
        transaction,
        source_outpoint,
        source_value_sats,
        expected_claims,
        expected_successor_script_pubkey,
        expected_fee_sats,
        minimum_output_sats,
        Sequence::ENABLE_RBF_NO_LOCKTIME,
    )
}

/// The message each committee key signs for a one-input script-path spend of
/// `leaf`: the BIP341 signature hash with the default type, which commits to
/// every output. `None` if the leaf's hex is malformed or the transaction
/// does not have exactly one input.
#[must_use]
pub fn committee_spend_sighash(
    transaction: &Transaction,
    source_value_sats: u64,
    source_script_pubkey: &ScriptBuf,
    leaf: &crate::bitcoin_descriptor::CompiledTaprootLeaf,
) -> Option<[u8; 32]> {
    if transaction.input.len() != 1 {
        return None;
    }
    let prevout = TxOut {
        value: Amount::from_sat(source_value_sats),
        script_pubkey: source_script_pubkey.clone(),
    };
    script_spend_sighash(transaction, &[prevout], leaf)
}

/// The message each committee key signs when `leaf` spends input 0 of a
/// transaction that may have further inputs, as a top-up does. `prevouts`
/// are the outputs being spent, one per input and in input order: the
/// signature hash commits to every one of them and to every output, so a
/// signature cannot be moved to a transaction that adds, drops or changes
/// anything.
#[must_use]
pub fn script_spend_sighash(
    transaction: &Transaction,
    prevouts: &[TxOut],
    leaf: &crate::bitcoin_descriptor::CompiledTaprootLeaf,
) -> Option<[u8; 32]> {
    script_spend_sighash_at(transaction, prevouts, leaf, 0)
}

/// The message to sign when `leaf` spends input `input_index` of a
/// transaction. Each input of a transaction has its own.
#[must_use]
pub fn script_spend_sighash_at(
    transaction: &Transaction,
    prevouts: &[TxOut],
    leaf: &crate::bitcoin_descriptor::CompiledTaprootLeaf,
    input_index: usize,
) -> Option<[u8; 32]> {
    use miniscript::bitcoin::{
        TapLeafHash, TapSighashType,
        hashes::Hash,
        sighash::{Prevouts, SighashCache},
        taproot::LeafVersion,
    };
    if transaction.input.is_empty()
        || transaction.input.len() != prevouts.len()
        || input_index >= transaction.input.len()
        || leaf.script_hex.len() % 2 != 0
    {
        return None;
    }
    let script = (0..leaf.script_hex.len() / 2)
        .map(|index| u8::from_str_radix(leaf.script_hex.get(index * 2..index * 2 + 2)?, 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    let leaf_hash =
        TapLeafHash::from_script(&ScriptBuf::from_bytes(script), LeafVersion::TapScript);
    SighashCache::new(transaction)
        .taproot_script_spend_signature_hash(
            input_index,
            &Prevouts::All(prevouts),
            leaf_hash,
            TapSighashType::Default,
        )
        .ok()
        .map(|hash| hash.to_byte_array())
}

/// Attach the committee's signatures to a one-input script-path spend of
/// `leaf`, giving a transaction that can be broadcast.
///
/// A committee leaf lists its keys in order; the witness carries one item per
/// key in reverse order, a signature where that key signed and an empty item
/// where it did not, then the leaf script and its control block. Signatures
/// by keys that are not in the leaf are ignored. This does not count or
/// verify signatures: the caller must already hold enough valid ones.
/// `None` if the leaf's hex is malformed or the transaction does not have
/// exactly one input.
#[must_use]
pub fn assemble_committee_spend(
    transaction: &Transaction,
    leaf: &crate::bitcoin_descriptor::CompiledTaprootLeaf,
    signatures: &[([u8; 32], [u8; 64])],
) -> Option<Transaction> {
    if transaction.input.len() != 1 {
        return None;
    }
    let mut signed = transaction.clone();
    signed.input[0].witness = committee_spend_witness(leaf, signatures)?;
    Some(signed)
}

/// The witness for a script-path spend of a committee `leaf`: one item per
/// key of the leaf in reverse order (a signature, or empty where that key
/// did not sign), then the leaf script and its control block.
#[must_use]
pub fn committee_spend_witness(
    leaf: &crate::bitcoin_descriptor::CompiledTaprootLeaf,
    signatures: &[([u8; 32], [u8; 64])],
) -> Option<miniscript::bitcoin::Witness> {
    fn bytes(hex: &str) -> Option<Vec<u8>> {
        if hex.len() % 2 != 0 {
            return None;
        }
        (0..hex.len() / 2)
            .map(|index| u8::from_str_radix(hex.get(index * 2..index * 2 + 2)?, 16).ok())
            .collect()
    }
    let script = ScriptBuf::from_bytes(bytes(&leaf.script_hex)?);
    let control_block = bytes(&leaf.control_block_hex)?;
    // The leaf's keys, in script order: every 32-byte push.
    let mut keys: Vec<[u8; 32]> = Vec::new();
    for instruction in script.instructions() {
        if let Ok(miniscript::bitcoin::script::Instruction::PushBytes(push)) = instruction {
            if let Ok(key) = <[u8; 32]>::try_from(push.as_bytes()) {
                keys.push(key);
            }
        }
    }
    let mut witness = miniscript::bitcoin::Witness::new();
    for key in keys.iter().rev() {
        match signatures.iter().find(|(signer, _)| signer == key) {
            Some((_, signature)) => witness.push(signature),
            None => witness.push([]),
        }
    }
    witness.push(script.as_bytes());
    witness.push(control_block);
    Some(witness)
}

#[allow(clippy::too_many_arguments)]
fn check_fixed_payout(
    transaction: &Transaction,
    source_outpoint: OutPoint,
    source_value_sats: u64,
    expected_claims: &[ClaimantPayoutV1],
    expected_successor_script_pubkey: &ScriptBuf,
    expected_fee_sats: u64,
    minimum_output_sats: u64,
    expected_sequence: Sequence,
) -> Result<u64, FixedPayoutError> {
    if expected_claims.is_empty()
        || expected_successor_script_pubkey.is_empty()
        || expected_fee_sats == 0
        || minimum_output_sats == 0
        || transaction.version != Version::TWO
        || transaction.lock_time != LockTime::ZERO
        || transaction.input.len() != 1
        || transaction.output.len() != expected_claims.len() + 1
        || transaction.input[0].previous_output != source_outpoint
        || transaction.input[0].sequence != expected_sequence
    {
        return Err(FixedPayoutError::InvalidRequest);
    }

    let mut claims = expected_claims.to_vec();
    claims.sort_by_key(|claim| claim.order_id);
    if claims
        .windows(2)
        .any(|pair| pair[0].order_id == pair[1].order_id)
    {
        return Err(FixedPayoutError::DuplicateOrderId);
    }
    let mut expected_total = 0u64;
    for (claim, output) in claims.iter().zip(&transaction.output) {
        if claim.principal_sats == 0
            || claim.script_pubkey.is_empty()
            || claim.principal_sats < minimum_output_sats
            || output.value.to_sat() != claim.principal_sats
            || output.script_pubkey != claim.script_pubkey
        {
            return Err(FixedPayoutError::OutputBelowConfiguredFloor);
        }
        expected_total = expected_total
            .checked_add(claim.principal_sats)
            .ok_or(FixedPayoutError::ArithmeticOverflow)?;
    }

    let output_total = transaction.output.iter().try_fold(0u64, |sum, output| {
        if output.value.to_sat() < minimum_output_sats {
            return Err(FixedPayoutError::OutputBelowConfiguredFloor);
        }
        sum.checked_add(output.value.to_sat())
            .ok_or(FixedPayoutError::ArithmeticOverflow)
    })?;
    if output_total > source_value_sats {
        return Err(FixedPayoutError::InsufficientSuccessorValue);
    }
    let fee = source_value_sats - output_total;
    if fee == 0 {
        return Err(FixedPayoutError::ZeroFee);
    }
    let successor = transaction
        .output
        .last()
        .ok_or(FixedPayoutError::EmptyClaims)?;
    if fee != expected_fee_sats || successor.script_pubkey != *expected_successor_script_pubkey {
        return Err(FixedPayoutError::InvalidRequest);
    }
    let successor_expected = source_value_sats
        .checked_sub(expected_total)
        .and_then(|value| value.checked_sub(fee))
        .ok_or(FixedPayoutError::InsufficientSuccessorValue)?;
    if successor.value.to_sat() != successor_expected {
        return Err(FixedPayoutError::InvalidRequest);
    }
    Ok(fee)
}

/// Virtual size of a one-input script-path payout that spends `leaf` with a
/// six-of-nine committee witness, pays the given refund scripts, and returns
/// the remainder to a 34-byte successor output.
///
/// The witness carries one element per key of the leaf: the provider's and
/// six key holders' 65-byte signatures (64 bytes plus an explicit sighash
/// byte, the larger allowed form) and three empty elements, then the leaf
/// script and its control block. That is the most any stage needs. `None` if
/// the leaf's hex is malformed.
#[must_use]
pub fn committee_payout_vbytes(
    leaf: &crate::bitcoin_descriptor::CompiledTaprootLeaf,
    claim_script_lens: &[usize],
) -> Option<u64> {
    fn varint(value: usize) -> usize {
        match value {
            0..=0xfc => 1,
            0xfd..=0xffff => 3,
            _ => 5,
        }
    }
    if leaf.script_hex.len() % 2 != 0 || leaf.control_block_hex.len() % 2 != 0 {
        return None;
    }
    let script = leaf.script_hex.len() / 2;
    let control = leaf.control_block_hex.len() / 2;
    let outputs = claim_script_lens.len() + 1;
    let output_bytes: usize = claim_script_lens
        .iter()
        .chain(std::iter::once(&34))
        .map(|length| 8 + varint(*length) + length)
        .sum();
    // version, input count, outpoint, empty scriptSig, sequence, outputs, locktime
    let base = 4 + 1 + 36 + 1 + 4 + varint(outputs) + output_bytes + 4;
    // marker and flag, stack count, 7 signatures, 3 empty items, script, control block
    let witness = 2 + 1 + 7 * (1 + 65) + 3 + varint(script) + script + varint(control) + control;
    u64::try_from((base * 4 + witness).div_ceil(4)).ok()
}

/// An upper estimate of a top-up transaction's virtual size: the collateral
/// input spent through a committee `leaf` with `threshold` signatures out of
/// `key_holders`, `provider_inputs` inputs of the provider's (sized as the
/// larger common kind, P2WPKH), the collateral output, and a change output.
/// `None` if the leaf's hex is malformed.
#[must_use]
pub fn top_up_vbytes(
    leaf: &crate::bitcoin_descriptor::CompiledTaprootLeaf,
    key_holders: usize,
    threshold: usize,
    provider_inputs: usize,
) -> Option<u64> {
    fn varint(value: usize) -> usize {
        match value {
            0..=0xfc => 1,
            0xfd..=0xffff => 3,
            _ => 5,
        }
    }
    if leaf.script_hex.len() % 2 != 0
        || leaf.control_block_hex.len() % 2 != 0
        || threshold > key_holders
    {
        return None;
    }
    let script = leaf.script_hex.len() / 2;
    let control = leaf.control_block_hex.len() / 2;
    let inputs = 1 + provider_inputs;
    // version, input count, inputs, output count, a Taproot output and a
    // change output of the same size, locktime
    let base = 4 + varint(inputs) + inputs * (36 + 1 + 4) + 1 + 2 * (8 + 1 + 34) + 4;
    // marker and flag; the collateral input's stack: a 65-byte slot per
    // signature (the provider's and the threshold's), an empty item per key
    // holder that did not sign, script, control block; then each provider
    // input: signature and public key.
    let witness = 2
        + 1
        + (threshold + 1) * (1 + 65)
        + (key_holders - threshold)
        + varint(script)
        + script
        + varint(control)
        + control
        + provider_inputs * (1 + 1 + 73 + 1 + 33);
    u64::try_from((base * 4 + witness).div_ceil(4)).ok()
}

/// One input the provider adds to a stage-up transaction to top the pool up
/// and pay the miner fee.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TopUpInputV1 {
    pub outpoint: OutPoint,
    pub value_sats: u64,
}

/// A request to move a pool's collateral to the committee of a later stage.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StageUpRequestV1 {
    /// The pool's current state-C collateral output.
    pub collateral_outpoint: OutPoint,
    pub collateral_value_sats: u64,
    /// Key holders on the committee that controls it now (3 or 5).
    pub from_key_holders: usize,
    /// Key holders on the new committee (5 or 9).
    pub to_key_holders: usize,
    /// State-C script of the new committee's collateral descriptor.
    pub new_collateral_script_pubkey: ScriptBuf,
    /// Value locked under the new committee.
    pub new_collateral_sats: u64,
    /// Provider funds added in the same transaction.
    pub top_up_inputs: Vec<TopUpInputV1>,
    /// Where the provider's change goes, if any is left.
    pub change_script_pubkey: Option<ScriptBuf>,
    pub miner_fee_sats: u64,
    pub minimum_output_sats: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StageUpError {
    /// The target is not a later stage than the current one.
    NotALaterStage,
    /// The new value breaks the target stage's pool size.
    Committee(absl_engine::committee::CommitteeRuleError),
    /// Moving to a larger committee may never take collateral out.
    CollateralWouldDecrease,
    DuplicateInput,
    InsufficientFunds,
    ChangeBelowConfiguredFloor,
    ChangeWithoutScript,
    ZeroFee,
    ArithmeticOverflow,
    InvalidRequest,
    /// A built transaction does not match the request it was checked against.
    Mismatch,
    /// A top-up must leave more collateral than it found.
    NothingAdded,
}

/// Shared arithmetic of a stage-up and a top-up. A top-up keeps the same
/// committee and must add collateral; a stage-up moves to a later committee.
fn collateral_move_change(request: &StageUpRequestV1, top_up: bool) -> Result<u64, StageUpError> {
    use absl_engine::committee::{CommitteeStage, check_stage_collateral};
    let from = CommitteeStage::for_key_holders(request.from_key_holders)
        .ok_or(StageUpError::InvalidRequest)?;
    let to = CommitteeStage::for_key_holders(request.to_key_holders)
        .ok_or(StageUpError::InvalidRequest)?;
    if top_up {
        if to.number() != from.number() {
            return Err(StageUpError::InvalidRequest);
        }
        if request.new_collateral_sats <= request.collateral_value_sats {
            return Err(StageUpError::NothingAdded);
        }
    } else if to.number() <= from.number() {
        return Err(StageUpError::NotALaterStage);
    }
    if request.new_collateral_script_pubkey.is_empty()
        || request.minimum_output_sats == 0
        || request.collateral_value_sats == 0
        || request
            .top_up_inputs
            .iter()
            .any(|input| input.value_sats == 0)
    {
        return Err(StageUpError::InvalidRequest);
    }
    if request.miner_fee_sats == 0 {
        return Err(StageUpError::ZeroFee);
    }
    if request.new_collateral_sats < request.collateral_value_sats {
        return Err(StageUpError::CollateralWouldDecrease);
    }
    check_stage_collateral(to, request.new_collateral_sats).map_err(StageUpError::Committee)?;
    let mut outpoints: Vec<OutPoint> = request
        .top_up_inputs
        .iter()
        .map(|input| input.outpoint)
        .chain(std::iter::once(request.collateral_outpoint))
        .collect();
    outpoints.sort_unstable();
    if outpoints.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(StageUpError::DuplicateInput);
    }
    let input_total = request
        .top_up_inputs
        .iter()
        .try_fold(request.collateral_value_sats, |sum, input| {
            sum.checked_add(input.value_sats)
        })
        .ok_or(StageUpError::ArithmeticOverflow)?;
    let change = input_total
        .checked_sub(request.new_collateral_sats)
        .and_then(|rest| rest.checked_sub(request.miner_fee_sats))
        .ok_or(StageUpError::InsufficientFunds)?;
    if change > 0 {
        if request
            .change_script_pubkey
            .as_ref()
            .is_none_or(|script| script.is_empty())
        {
            return Err(StageUpError::ChangeWithoutScript);
        }
        if change < request.minimum_output_sats {
            return Err(StageUpError::ChangeBelowConfiguredFloor);
        }
    }
    Ok(change)
}

/// Build the transaction that moves a pool to a later stage. Input 0 is the
/// old collateral; the provider's top-up inputs follow in outpoint order.
/// Output 0 is the new committee's collateral at the stage's required size;
/// output 1, if present, is the provider's change. The fee comes out of the
/// provider's top-up, never out of collateral.
///
/// This fixes the shape and the arithmetic only. The old committee still has
/// to sign input 0, and the new output must be verified and registered as a
/// new pool before any order uses it.
pub fn build_stage_up_transaction_v1(
    request: &StageUpRequestV1,
) -> Result<Transaction, StageUpError> {
    build_collateral_move(request, false)
}

/// Build the transaction that tops a pool back up after a refund left it
/// short. It has the same shape as a stage-up: input 0 is the pool's current
/// collateral, the provider's inputs follow, output 0 is the collateral at
/// the stage's required size under the **same** committee script, and output
/// 1 is the provider's change. `from_key_holders` and `to_key_holders` must
/// be equal and `new_collateral_script_pubkey` must be the pool's own script.
///
/// It is spent by the provider together with the committee. Collecting those
/// signatures is not built here.
pub fn build_top_up_transaction_v1(
    request: &StageUpRequestV1,
) -> Result<Transaction, StageUpError> {
    build_collateral_move(request, true)
}

/// Recheck a top-up transaction against its request without trusting the
/// builder. Returns the fee paid.
pub fn check_top_up_transaction_v1(
    transaction: &Transaction,
    request: &StageUpRequestV1,
) -> Result<u64, StageUpError> {
    check_collateral_move(transaction, request, true)
}

fn build_collateral_move(
    request: &StageUpRequestV1,
    top_up: bool,
) -> Result<Transaction, StageUpError> {
    let change = collateral_move_change(request, top_up)?;
    let mut top_ups = request.top_up_inputs.clone();
    top_ups.sort_by_key(|input| input.outpoint);
    let input = std::iter::once(request.collateral_outpoint)
        .chain(top_ups.iter().map(|input| input.outpoint))
        .map(|previous_output| TxIn {
            previous_output,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Default::default(),
        })
        .collect();
    let mut output = vec![TxOut {
        value: Amount::from_sat(request.new_collateral_sats),
        script_pubkey: request.new_collateral_script_pubkey.clone(),
    }];
    if change > 0 {
        output.push(TxOut {
            value: Amount::from_sat(change),
            script_pubkey: request.change_script_pubkey.clone().unwrap_or_default(),
        });
    }
    Ok(Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input,
        output,
    })
}

/// Recheck a stage-up transaction against its request without trusting the
/// builder: a key holder runs this before signing. Returns the fee paid.
pub fn check_stage_up_transaction_v1(
    transaction: &Transaction,
    request: &StageUpRequestV1,
) -> Result<u64, StageUpError> {
    check_collateral_move(transaction, request, false)
}

fn check_collateral_move(
    transaction: &Transaction,
    request: &StageUpRequestV1,
    top_up: bool,
) -> Result<u64, StageUpError> {
    let change = collateral_move_change(request, top_up)?;
    let mut expected_inputs: Vec<OutPoint> = request
        .top_up_inputs
        .iter()
        .map(|input| input.outpoint)
        .collect();
    expected_inputs.sort_unstable();
    expected_inputs.insert(0, request.collateral_outpoint);
    let actual_inputs: Vec<OutPoint> = transaction
        .input
        .iter()
        .map(|input| input.previous_output)
        .collect();
    let expected_outputs = if change > 0 { 2 } else { 1 };
    if transaction.version != Version::TWO
        || transaction.lock_time != LockTime::ZERO
        || actual_inputs != expected_inputs
        || transaction.output.len() != expected_outputs
        || transaction.output[0].script_pubkey != request.new_collateral_script_pubkey
        || transaction.output[0].value.to_sat() != request.new_collateral_sats
    {
        return Err(StageUpError::Mismatch);
    }
    if change > 0
        && (Some(&transaction.output[1].script_pubkey) != request.change_script_pubkey.as_ref()
            || transaction.output[1].value.to_sat() != change)
    {
        return Err(StageUpError::Mismatch);
    }
    Ok(request.miner_fee_sats)
}
