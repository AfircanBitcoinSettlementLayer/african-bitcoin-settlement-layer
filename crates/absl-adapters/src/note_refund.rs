//! Refunds signed in advance, over a pool held as notes.
//!
//! A pool's collateral is held as [`NOTES_PER_POOL`] notes of equal value.
//! When an order is accepted it is given enough notes to cover its amount and
//! its refund's miner fee at the ceiling rate. The provider then signs that
//! order's refund three times, at each of [`REFUND_FEE_LEVELS_SAT_PER_VB`]:
//! the order's notes in, the full order amount to the payer and the rest, less
//! the fee, back to the pool's script as one new note.
//!
//! Everything here is deterministic, so the provider, the service and anyone
//! checking can build the same three transactions from the same facts and
//! get the same signature hashes.
//!
//! [`NOTES_PER_POOL`]: absl_engine::committee::NOTES_PER_POOL
//! [`REFUND_FEE_LEVELS_SAT_PER_VB`]: absl_engine::committee::REFUND_FEE_LEVELS_SAT_PER_VB

use absl_engine::committee::REFUND_FEE_LEVELS_SAT_PER_VB;
use miniscript::bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness, absolute::LockTime,
    transaction::Version,
};

use crate::bitcoin_descriptor::CompiledTaprootLeaf;

/// The longest refund script a payer may name: a Taproot or P2WSH output.
/// Notes are counted for an order before its refund script is known, so the
/// count assumes this length.
pub const MAX_REFUND_SCRIPT_LEN: usize = 34;
/// Smallest output any refund creates.
pub const NOTE_DUST_SATS: u64 = 546;

/// One note of a pool: an output at the pool's script.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Note {
    pub outpoint: OutPoint,
    pub value_sats: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NoteRefundError {
    NoNotes,
    DuplicateNote,
    ScriptTooLong,
    EmptyScript,
    ZeroAmount,
    /// The notes do not cover the amount, the fee and a change output.
    NotesTooSmall,
    ArithmeticOverflow,
    BadLeaf,
}

/// An upper estimate of the virtual size of a refund that spends `inputs`
/// notes through the provider-and-key-holders leaf of a pool with
/// `key_holders` key holders, `threshold` of whom sign, and pays a refund
/// script of `payer_script_len` bytes and one change note.
#[must_use]
pub fn note_refund_vbytes(
    key_holders: usize,
    threshold: usize,
    inputs: usize,
    payer_script_len: usize,
) -> u64 {
    fn varint(value: usize) -> usize {
        match value {
            0..=0xfc => 1,
            0xfd..=0xffff => 3,
            _ => 5,
        }
    }
    // The leaf: the provider's key and CHECKSIGVERIFY, each key holder's key
    // and CHECKSIG or CHECKSIGADD, the threshold and NUMEQUAL.
    let script = 34 * (1 + key_holders) + 3;
    // Four leaves under the internal key: a control block of 33 + 2 * 32
    // bytes.
    let control = 97;
    // version, input count, inputs, output count, outputs, locktime
    let base = 4
        + varint(inputs)
        + inputs * (36 + 1 + 4)
        + 1
        + (8 + varint(payer_script_len) + payer_script_len)
        + (8 + 1 + 34)
        + 4;
    // Each input's stack: one 65-byte slot per signature (the provider's and
    // the threshold's), an empty item per key holder that did not sign, the
    // script and the control block.
    let per_input = 1
        + (threshold + 1) * (1 + 65)
        + key_holders.saturating_sub(threshold)
        + varint(script)
        + script
        + varint(control)
        + control;
    let weight = base * 4 + 2 + inputs * per_input;
    u64::try_from(weight.div_ceil(4)).unwrap_or(u64::MAX)
}

/// The miner fee a refund spending `inputs` notes pays at `feerate`.
#[must_use]
pub fn note_refund_fee(
    key_holders: usize,
    threshold: usize,
    inputs: usize,
    payer_script_len: usize,
    feerate: u64,
) -> Option<u64> {
    note_refund_vbytes(key_holders, threshold, inputs, payer_script_len).checked_mul(feerate)
}

/// True when `notes` can carry the refund of an order of `amount_sats` at
/// every fee level, whatever refund script of at most
/// [`MAX_REFUND_SCRIPT_LEN`] bytes the payer names.
#[must_use]
pub fn notes_cover(
    notes: &[Note],
    amount_sats: u64,
    full_note_sats: u64,
    key_holders: usize,
    threshold: usize,
) -> bool {
    let script = ScriptBuf::from_bytes(vec![0x51; MAX_REFUND_SCRIPT_LEN]);
    REFUND_FEE_LEVELS_SAT_PER_VB.iter().all(|&feerate| {
        build_note_refund(
            notes,
            &script,
            amount_sats,
            &script,
            full_note_sats,
            key_holders,
            threshold,
            feerate,
        )
        .is_ok()
    })
}

/// The refund of an order at one fee rate: its notes in, sorted by outpoint;
/// the full amount to the payer's script; the rest, less the fee, back to the
/// pool's script as whole notes of `full_note_sats` and one smaller note with
/// what is left over. A leftover below the dust limit goes to the fee.
#[allow(clippy::too_many_arguments)]
pub fn build_note_refund(
    notes: &[Note],
    payer_script: &ScriptBuf,
    amount_sats: u64,
    collateral_script: &ScriptBuf,
    full_note_sats: u64,
    key_holders: usize,
    threshold: usize,
    feerate: u64,
) -> Result<Transaction, NoteRefundError> {
    if notes.is_empty() || full_note_sats == 0 {
        return Err(NoteRefundError::NoNotes);
    }
    if payer_script.is_empty() || collateral_script.is_empty() {
        return Err(NoteRefundError::EmptyScript);
    }
    if payer_script.len() > MAX_REFUND_SCRIPT_LEN {
        return Err(NoteRefundError::ScriptTooLong);
    }
    if amount_sats == 0 {
        return Err(NoteRefundError::ZeroAmount);
    }
    let mut sorted = notes.to_vec();
    sorted.sort();
    if sorted
        .windows(2)
        .any(|pair| pair[0].outpoint == pair[1].outpoint)
    {
        return Err(NoteRefundError::DuplicateNote);
    }
    let total = sorted.iter().try_fold(0_u64, |sum, note| {
        sum.checked_add(note.value_sats)
            .ok_or(NoteRefundError::ArithmeticOverflow)
    })?;
    if amount_sats < NOTE_DUST_SATS {
        return Err(NoteRefundError::NotesTooSmall);
    }
    // The fee is fixed by the size the transaction may have: every note it
    // could return counts as an output.
    let change_ceiling = total.saturating_sub(amount_sats);
    let returned = usize::try_from(change_ceiling / full_note_sats)
        .map_err(|_| NoteRefundError::ArithmeticOverflow)?
        + 1;
    let fee = note_refund_fee(
        key_holders,
        threshold,
        sorted.len(),
        payer_script.len(),
        feerate,
    )
    .and_then(|fee| fee.checked_add(feerate.checked_mul(43 * (returned as u64 - 1))?))
    .ok_or(NoteRefundError::ArithmeticOverflow)?;
    let change = total
        .checked_sub(amount_sats)
        .and_then(|rest| rest.checked_sub(fee))
        .filter(|change| *change >= NOTE_DUST_SATS)
        .ok_or(NoteRefundError::NotesTooSmall)?;
    let whole = change / full_note_sats;
    let leftover = change % full_note_sats;
    let mut returned_notes: Vec<u64> =
        std::iter::repeat_n(full_note_sats, whole as usize).collect();
    if leftover >= NOTE_DUST_SATS {
        returned_notes.push(leftover);
    }
    Ok(Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: sorted
            .iter()
            .map(|note| TxIn {
                previous_output: note.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: std::iter::once(TxOut {
            value: Amount::from_sat(amount_sats),
            script_pubkey: payer_script.clone(),
        })
        .chain(returned_notes.iter().map(|value| TxOut {
            value: Amount::from_sat(*value),
            script_pubkey: collateral_script.clone(),
        }))
        .collect(),
    })
}

/// One of the three refunds an order is signed with in advance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PresignedLevel {
    pub feerate: u64,
    pub fee_sats: u64,
    pub transaction: Transaction,
    /// One signature hash per input, in input order.
    pub sighashes: Vec<[u8; 32]>,
}

/// The order's refund at each fee level, with what must be signed for each.
#[allow(clippy::too_many_arguments)]
pub fn presigned_levels(
    notes: &[Note],
    payer_script: &ScriptBuf,
    amount_sats: u64,
    collateral_script: &ScriptBuf,
    full_note_sats: u64,
    leaf: &CompiledTaprootLeaf,
    key_holders: usize,
    threshold: usize,
) -> Result<Vec<PresignedLevel>, NoteRefundError> {
    REFUND_FEE_LEVELS_SAT_PER_VB
        .iter()
        .map(|&feerate| {
            let transaction = build_note_refund(
                notes,
                payer_script,
                amount_sats,
                collateral_script,
                full_note_sats,
                key_holders,
                threshold,
                feerate,
            )?;
            let sighashes = note_refund_sighashes(&transaction, notes, collateral_script, leaf)?;
            let spent: u64 = notes.iter().map(|note| note.value_sats).sum();
            let paid: u64 = transaction
                .output
                .iter()
                .map(|output| output.value.to_sat())
                .sum();
            Ok(PresignedLevel {
                feerate,
                fee_sats: spent - paid,
                transaction,
                sighashes,
            })
        })
        .collect()
}

/// The signature hash of each input of a note refund.
pub fn note_refund_sighashes(
    transaction: &Transaction,
    notes: &[Note],
    collateral_script: &ScriptBuf,
    leaf: &CompiledTaprootLeaf,
) -> Result<Vec<[u8; 32]>, NoteRefundError> {
    let prevouts = transaction
        .input
        .iter()
        .map(|input| {
            notes
                .iter()
                .find(|note| note.outpoint == input.previous_output)
                .map(|note| TxOut {
                    value: Amount::from_sat(note.value_sats),
                    script_pubkey: collateral_script.clone(),
                })
                .ok_or(NoteRefundError::NoNotes)
        })
        .collect::<Result<Vec<_>, _>>()?;
    (0..transaction.input.len())
        .map(|index| {
            crate::bitcoin_tx::script_spend_sighash_at(transaction, &prevouts, leaf, index)
                .ok_or(NoteRefundError::BadLeaf)
        })
        .collect()
}

/// Attach every input's witness: `signatures[i]` holds the signatures for
/// input `i`, by the provider and the key holders.
pub fn assemble_note_refund(
    transaction: &Transaction,
    leaf: &CompiledTaprootLeaf,
    signatures: &[Vec<([u8; 32], [u8; 64])>],
) -> Option<Transaction> {
    if signatures.len() != transaction.input.len() {
        return None;
    }
    let mut signed = transaction.clone();
    for (input, input_signatures) in signed.input.iter_mut().zip(signatures) {
        input.witness = crate::bitcoin_tx::committee_spend_witness(leaf, input_signatures)?;
    }
    Some(signed)
}

/// One of the provider's own outputs added to a top-up.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProviderInput {
    pub outpoint: OutPoint,
    pub value_sats: u64,
}

/// The top-up of one short note back to full size, plus `extra_notes` new
/// full notes for notes the pool lost to refunds. Input 0 is the short note;
/// the provider's inputs follow in outpoint order. The first outputs are the
/// full notes at the pool's script; the last, if any, the provider's change.
/// The fee comes out of the provider's inputs, never out of the pool.
#[allow(clippy::too_many_arguments)]
pub fn build_note_top_up(
    note: Note,
    extra_notes: usize,
    provider_inputs: &[ProviderInput],
    full_note_sats: u64,
    collateral_script: &ScriptBuf,
    change_script: Option<&ScriptBuf>,
    miner_fee_sats: u64,
    minimum_output_sats: u64,
) -> Result<Transaction, NoteRefundError> {
    if provider_inputs.is_empty() || collateral_script.is_empty() || miner_fee_sats == 0 {
        return Err(NoteRefundError::NoNotes);
    }
    if note.value_sats >= full_note_sats {
        return Err(NoteRefundError::NotesTooSmall);
    }
    let mut inputs = provider_inputs.to_vec();
    inputs.sort_by_key(|input| input.outpoint);
    if inputs
        .windows(2)
        .any(|pair| pair[0].outpoint == pair[1].outpoint)
        || inputs.iter().any(|input| input.outpoint == note.outpoint)
    {
        return Err(NoteRefundError::DuplicateNote);
    }
    let total = inputs.iter().try_fold(note.value_sats, |sum, input| {
        sum.checked_add(input.value_sats)
            .ok_or(NoteRefundError::ArithmeticOverflow)
    })?;
    let new_notes = full_note_sats
        .checked_mul(1 + extra_notes as u64)
        .ok_or(NoteRefundError::ArithmeticOverflow)?;
    let change = total
        .checked_sub(new_notes)
        .and_then(|rest| rest.checked_sub(miner_fee_sats))
        .ok_or(NoteRefundError::NotesTooSmall)?;
    let mut output: Vec<TxOut> = (0..=extra_notes)
        .map(|_| TxOut {
            value: Amount::from_sat(full_note_sats),
            script_pubkey: collateral_script.clone(),
        })
        .collect();
    if change > 0 {
        let script = change_script
            .filter(|script| !script.is_empty())
            .ok_or(NoteRefundError::EmptyScript)?;
        if change < minimum_output_sats {
            return Err(NoteRefundError::NotesTooSmall);
        }
        output.push(TxOut {
            value: Amount::from_sat(change),
            script_pubkey: script.clone(),
        });
    }
    Ok(Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: std::iter::once(note.outpoint)
            .chain(inputs.iter().map(|input| input.outpoint))
            .map(|previous_output| TxIn {
                previous_output,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output,
    })
}

/// A transaction's consensus bytes.
#[must_use]
pub fn serialize_transaction(transaction: &Transaction) -> Vec<u8> {
    miniscript::bitcoin::consensus::encode::serialize(transaction)
}
