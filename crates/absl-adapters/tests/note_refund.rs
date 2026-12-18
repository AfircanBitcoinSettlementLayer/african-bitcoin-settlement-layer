//! Refunds signed in advance over a pool held as notes.

use absl_adapters::{
    bitcoin_descriptor::build_block7_state_descriptors_v1,
    bitcoin_script::{BLOCK7_POLICY_VERSION_V1, Block7KeyProfileV1},
    note_refund::{
        NOTE_DUST_SATS, Note, NoteRefundError, ProviderInput, assemble_note_refund,
        build_note_refund, build_note_top_up, note_refund_vbytes, notes_cover, presigned_levels,
    },
};
use absl_engine::committee::{NOTES_PER_POOL, REFUND_FEE_LEVELS_SAT_PER_VB, note_sats};
use miniscript::bitcoin::{Network, OutPoint, ScriptBuf, Txid, hashes::Hash};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

fn key(seed: u8) -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[31] = seed;
    XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&bytes).unwrap(),
    ))
    .0
    .serialize()
}

fn notes(count: u32, value: u64) -> Vec<Note> {
    (0..count)
        .map(|vout| Note {
            outpoint: OutPoint {
                txid: Txid::from_byte_array([42; 32]),
                vout,
            },
            value_sats: value,
        })
        .collect()
}

fn payer() -> ScriptBuf {
    let mut script = vec![0x00, 0x14];
    script.extend_from_slice(&[0xab; 20]);
    ScriptBuf::from_bytes(script)
}

/// A stage-one pool's script and its provider-and-key-holders leaf.
fn stage_one() -> (
    ScriptBuf,
    absl_adapters::bitcoin_descriptor::CompiledTaprootLeaf,
) {
    let profile = Block7KeyProfileV1 {
        policy_version: BLOCK7_POLICY_VERSION_V1,
        network: Network::Signet,
        provider_key: key(10),
        backup_key: key(11),
        committee_keys: (1..=3).map(key).collect(),
    };
    let mut tweaks = [[0; 32]; 3];
    tweaks[0][31] = 1;
    tweaks[1][31] = 2;
    tweaks[2][31] = 3;
    let descriptors =
        build_block7_state_descriptors_v1(&profile.validate().unwrap(), tweaks).unwrap();
    let script = (0..descriptors.c.script_pubkey_hex.len() / 2)
        .map(|index| {
            u8::from_str_radix(
                &descriptors.c.script_pubkey_hex[index * 2..index * 2 + 2],
                16,
            )
            .unwrap()
        })
        .collect();
    (
        ScriptBuf::from_bytes(script),
        descriptors.c.leaves[0].clone(),
    )
}

#[test]
fn a_pool_is_twenty_equal_notes_and_refunds_are_signed_at_three_levels() {
    assert_eq!(NOTES_PER_POOL, 20);
    assert_eq!(REFUND_FEE_LEVELS_SAT_PER_VB, [2, 15, 100]);
    assert_eq!(note_sats(1_000_000), Some(50_000));
    assert_eq!(note_sats(2_000_000), Some(100_000));
    assert_eq!(note_sats(1_000_001), None);
}

#[test]
fn an_order_takes_enough_notes_for_its_amount_and_its_refund_fee_at_the_ceiling() {
    let needed = |amount: u64| {
        (1..=20)
            .find(|count| notes_cover(&notes(*count, 50_000), amount, 50_000, 3, 2))
            .unwrap()
    };
    // At stage one a 1,000-sat order fits in one note of 50,000; a 50,000
    // order needs a second note for its fee room; 150,000 needs five.
    assert_eq!(needed(1_000), 1);
    assert_eq!(needed(50_000), 2);
    assert_eq!(needed(150_000), 5);
    // One fewer note would not carry the refund at 100 sat/vB.
    assert!(!notes_cover(&notes(4, 50_000), 150_000, 50_000, 3, 2));
}

#[test]
fn a_refund_pays_the_full_amount_and_returns_the_rest_as_notes() {
    let (pool_script, leaf) = stage_one();
    let order_notes = notes(5, 50_000);
    let refund = build_note_refund(
        &order_notes,
        &payer(),
        150_000,
        &pool_script,
        50_000,
        3,
        2,
        2,
    )
    .unwrap();
    // Every one of the order's notes is spent, and nothing else.
    assert_eq!(refund.input.len(), 5);
    // The payer gets the full amount; no fee comes out of it.
    assert_eq!(refund.output[0].value.to_sat(), 150_000);
    assert_eq!(refund.output[0].script_pubkey, payer());
    // The rest comes back as whole notes and one smaller note, all at the
    // pool's script.
    let returned: Vec<u64> = refund.output[1..]
        .iter()
        .map(|output| {
            assert_eq!(output.script_pubkey, pool_script);
            output.value.to_sat()
        })
        .collect();
    assert_eq!(returned[0], 50_000);
    assert!(returned[1] < 50_000 && returned[1] >= NOTE_DUST_SATS);
    let fee = 250_000 - 150_000 - returned.iter().sum::<u64>();
    // The fee is at least the rate times the size of the signed transaction.
    let signatures: Vec<Vec<([u8; 32], [u8; 64])>> = (0..5)
        .map(|_| vec![(key(10), [1; 64]), (key(1), [2; 64]), (key(2), [3; 64])])
        .collect();
    let signed = assemble_note_refund(&refund, &leaf, &signatures).unwrap();
    assert!(fee >= 2 * signed.vsize() as u64);
    assert!(note_refund_vbytes(3, 2, 5, 22) >= signed.vsize() as u64 - 43);
    // Notes that cannot cover the refund give no transaction.
    assert_eq!(
        build_note_refund(
            &notes(1, 50_000),
            &payer(),
            50_000,
            &pool_script,
            50_000,
            3,
            2,
            2
        ),
        Err(NoteRefundError::NotesTooSmall)
    );
}

#[test]
fn the_three_levels_are_the_same_refund_at_three_fees_and_anyone_can_rebuild_them() {
    let (pool_script, leaf) = stage_one();
    let order_notes = notes(2, 50_000);
    let levels = presigned_levels(
        &order_notes,
        &payer(),
        50_000,
        &pool_script,
        50_000,
        &leaf,
        3,
        2,
    )
    .unwrap();
    assert_eq!(
        levels.iter().map(|level| level.feerate).collect::<Vec<_>>(),
        vec![2, 15, 100]
    );
    for level in &levels {
        assert_eq!(level.transaction.output[0].value.to_sat(), 50_000);
        // One message per input, each different.
        assert_eq!(level.sighashes.len(), 2);
        assert_ne!(level.sighashes[0], level.sighashes[1]);
    }
    assert!(levels[0].fee_sats < levels[1].fee_sats && levels[1].fee_sats < levels[2].fee_sats);
    // The same facts give the same three transactions.
    let again = presigned_levels(
        &order_notes,
        &payer(),
        50_000,
        &pool_script,
        50_000,
        &leaf,
        3,
        2,
    )
    .unwrap();
    assert_eq!(levels, again);
}

#[test]
fn a_top_up_brings_one_short_note_back_and_replaces_lost_ones() {
    let (pool_script, _) = stage_one();
    let short = notes(1, 31_000)[0];
    let provider = [ProviderInput {
        outpoint: OutPoint {
            txid: Txid::from_byte_array([77; 32]),
            vout: 0,
        },
        value_sats: 100_000,
    }];
    let change = payer();
    let top_up = build_note_top_up(
        short,
        1,
        &provider,
        50_000,
        &pool_script,
        Some(&change),
        1_000,
        546,
    )
    .unwrap();
    // Input 0 is the short note; the provider's input follows.
    assert_eq!(top_up.input[0].previous_output, short.outpoint);
    assert_eq!(top_up.input.len(), 2);
    // Two full notes, then the provider's change.
    assert_eq!(top_up.output[0].value.to_sat(), 50_000);
    assert_eq!(top_up.output[1].value.to_sat(), 50_000);
    assert_eq!(top_up.output[0].script_pubkey, pool_script);
    assert_eq!(
        top_up.output[2].value.to_sat(),
        31_000 + 100_000 - 100_000 - 1_000
    );
    // A full note is not topped up.
    assert!(
        build_note_top_up(
            notes(1, 50_000)[0],
            0,
            &provider,
            50_000,
            &pool_script,
            Some(&change),
            1_000,
            546
        )
        .is_err()
    );
}
