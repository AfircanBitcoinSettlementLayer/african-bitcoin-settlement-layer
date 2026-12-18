use absl_adapters::bitcoin_descriptor::{
    Block7StateDescriptorError, DescriptorBuildError, build_block7_state_descriptors_v1,
    build_signet_taproot_descriptor_v1,
};
use absl_adapters::bitcoin_script::{
    BLOCK7_POLICY_VERSION_V1, Block7KeyProfileV1, Block7ProfileError, CToEScriptError,
    F1ScriptError, FixedTemplateSighashError, ProviderCsvScriptError,
    build_c_to_e_authorization_leaf, build_committee_6_of_9_leaf, build_e_to_f_authorization_leaf,
    build_e3_provider_exit_leaf, build_e4_backup_exit_leaf, build_f1_csv_6_of_9_leaf,
    build_f4_provider_recovery_leaf, build_f5_backup_recovery_leaf,
    build_provider_committee_6_of_9_leaf, validate_fixed_template_sighash,
};
use miniscript::bitcoin::{
    Network, secp256k1::XOnlyPublicKey as MiniscriptXOnlyPublicKey, sighash::TapSighashType,
};
use miniscript::{Miniscript, Tap};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

fn xonly_key(seed: u8) -> [u8; 32] {
    let mut secret_bytes = [0; 32];
    secret_bytes[31] = seed;
    let secret = SecretKey::from_slice(&secret_bytes).expect("small nonzero scalar is valid");
    let keypair = Keypair::from_secret_key(&Secp256k1::new(), &secret);
    let (public_key, _) = XOnlyPublicKey::from_keypair(&keypair);
    public_key.serialize()
}

fn committee() -> Vec<[u8; 32]> {
    (1..=9).map(xonly_key).collect()
}

fn signet_profile() -> Block7KeyProfileV1 {
    Block7KeyProfileV1 {
        policy_version: BLOCK7_POLICY_VERSION_V1,
        network: Network::Signet,
        provider_key: xonly_key(10),
        backup_key: xonly_key(11),
        committee_keys: committee(),
    }
}

fn policy_text(script: &miniscript::bitcoin::ScriptBuf) -> String {
    Miniscript::<MiniscriptXOnlyPublicKey, Tap>::decode(script.as_script())
        .expect("builder should emit valid tapscript Miniscript")
        .to_string()
}

#[test]
fn script_leaves_are_deterministic_under_committee_input_order() {
    let keys = committee();
    let mut reversed = keys.clone();
    reversed.reverse();

    assert_eq!(
        build_f1_csv_6_of_9_leaf(&keys).unwrap(),
        build_f1_csv_6_of_9_leaf(&reversed).unwrap()
    );
    assert_eq!(
        build_committee_6_of_9_leaf(&keys).unwrap(),
        build_committee_6_of_9_leaf(&reversed).unwrap()
    );
}

#[test]
fn c_to_e_and_cooperative_leaf_use_provider_plus_six_of_nine() {
    let keys = committee();
    let provider = xonly_key(10);
    let exit = build_c_to_e_authorization_leaf(provider, &keys).unwrap();
    let cooperative = build_provider_committee_6_of_9_leaf(provider, &keys).unwrap();
    let freeze = build_e_to_f_authorization_leaf(provider, &keys).unwrap();

    assert_eq!(exit, cooperative);
    assert_eq!(cooperative, freeze);
    assert!(!exit.is_empty());
}

#[test]
fn c_to_e_rejects_wrong_committee_size_duplicates_and_role_overlap() {
    let keys = committee();
    assert_eq!(
        build_c_to_e_authorization_leaf(xonly_key(10), &keys[..8]),
        Err(CToEScriptError::WrongCommitteeSize)
    );

    let mut duplicated = keys.clone();
    duplicated[8] = duplicated[0];
    assert_eq!(
        build_c_to_e_authorization_leaf(xonly_key(10), &duplicated),
        Err(CToEScriptError::DuplicateCommitteeKey)
    );
    assert_eq!(
        build_c_to_e_authorization_leaf(keys[0], &keys),
        Err(CToEScriptError::ProviderIsCommitteeMember)
    );
}

#[test]
fn known_csv_branches_compile_and_use_distinct_delays() {
    let provider = xonly_key(10);
    let backup = xonly_key(11);
    let e3 = build_e3_provider_exit_leaf(provider).unwrap();
    let e4 = build_e4_backup_exit_leaf(backup).unwrap();
    let f4 = build_f4_provider_recovery_leaf(provider).unwrap();
    let f5 = build_f5_backup_recovery_leaf(backup).unwrap();
    let f1 = build_f1_csv_6_of_9_leaf(&committee()).unwrap();

    for leaf in [&e3, &e4, &f4, &f5, &f1] {
        assert!(!leaf.is_empty());
    }
    assert!(policy_text(&e3).contains("older(5184)"));
    assert!(policy_text(&e4).contains("older(5040)"));
    assert!(policy_text(&f4).contains("older(26064)"));
    assert!(policy_text(&f5).contains("older(25920)"));
    assert!(policy_text(&f1).contains("older(288)"));
    assert_ne!(e3, e4);
    assert_ne!(f4, f5);
    assert_ne!(e3, f4);
}

#[test]
fn committee_leaf_rejects_invalid_committee_inputs() {
    assert_eq!(
        build_committee_6_of_9_leaf(&committee()[..8]),
        Err(F1ScriptError::WrongCommitteeSize)
    );
    let mut duplicated = committee();
    duplicated[8] = duplicated[0];
    assert_eq!(
        build_committee_6_of_9_leaf(&duplicated),
        Err(F1ScriptError::DuplicateCommitteeKey)
    );
    assert_eq!(
        build_e3_provider_exit_leaf([0; 32]),
        Err(ProviderCsvScriptError::InvalidProviderKey)
    );
}

#[test]
fn policy_profile_is_signet_scoped_versioned_and_separates_all_roles() {
    let validated = signet_profile().validate().unwrap();
    assert_eq!(validated.network, Network::Signet);
    assert_eq!(validated.policy_version, BLOCK7_POLICY_VERSION_V1);
    assert_eq!(validated.committee_keys.len(), 9);

    let mut profile = signet_profile();
    profile.network = Network::Bitcoin;
    assert_eq!(
        profile.validate(),
        Err(Block7ProfileError::UnsupportedNetwork)
    );

    let mut profile = signet_profile();
    profile.policy_version += 1;
    assert_eq!(
        profile.validate(),
        Err(Block7ProfileError::UnsupportedPolicyVersion)
    );

    let mut profile = signet_profile();
    profile.backup_key = profile.provider_key;
    assert_eq!(
        profile.validate(),
        Err(Block7ProfileError::ProviderAndBackupMustDiffer)
    );

    let mut profile = signet_profile();
    profile.committee_keys[0] = profile.provider_key;
    assert_eq!(
        profile.validate(),
        Err(Block7ProfileError::DuplicateKeyOrRoleOverlap)
    );

    let mut profile = signet_profile();
    profile.committee_keys[0] = profile.backup_key;
    assert_eq!(
        profile.validate(),
        Err(Block7ProfileError::DuplicateKeyOrRoleOverlap)
    );

    let mut profile = signet_profile();
    profile.committee_keys[8] = profile.committee_keys[0];
    assert_eq!(
        profile.validate(),
        Err(Block7ProfileError::DuplicateKeyOrRoleOverlap)
    );

    let mut profile = signet_profile();
    profile.committee_keys.pop();
    assert_eq!(
        profile.validate(),
        Err(Block7ProfileError::WrongCommitteeSize)
    );

    let mut profile = signet_profile();
    profile.provider_key = [0; 32];
    assert_eq!(
        profile.validate(),
        Err(Block7ProfileError::InvalidProviderKey)
    );
}

#[test]
fn fixed_shape_spends_accept_only_output_committing_taproot_sighashes() {
    assert_eq!(
        validate_fixed_template_sighash(TapSighashType::Default),
        Ok(())
    );
    assert_eq!(validate_fixed_template_sighash(TapSighashType::All), Ok(()));

    for sighash in [
        TapSighashType::None,
        TapSighashType::Single,
        TapSighashType::AllPlusAnyoneCanPay,
        TapSighashType::NonePlusAnyoneCanPay,
        TapSighashType::SinglePlusAnyoneCanPay,
    ] {
        assert_eq!(
            validate_fixed_template_sighash(sighash),
            Err(FixedTemplateSighashError::UnsupportedSighashType)
        );
    }
}

#[test]
fn signet_descriptor_is_deterministic_checksummed_and_returns_spend_data() {
    let key_a = hex_key(xonly_key(12));
    let key_b = hex_key(xonly_key(13));
    let key_c = hex_key(xonly_key(14));
    let policies = [
        format!("pk({key_a})"),
        format!("pk({key_b})"),
        format!("and_v(v:older(288),pk({key_c}))"),
    ];
    let mut nums_tweak = [0; 32];
    nums_tweak[31] = 1;

    let built = build_signet_taproot_descriptor_v1(
        Network::Signet,
        BLOCK7_POLICY_VERSION_V1,
        nums_tweak,
        &policies.iter().map(String::as_str).collect::<Vec<_>>(),
    )
    .unwrap();
    let rebuilt = build_signet_taproot_descriptor_v1(
        Network::Signet,
        BLOCK7_POLICY_VERSION_V1,
        nums_tweak,
        &policies.iter().map(String::as_str).collect::<Vec<_>>(),
    )
    .unwrap();

    assert_eq!(built, rebuilt);
    assert!(built.descriptor.starts_with("tr("));
    assert!(built.descriptor.contains('#'));
    assert!(built.address.starts_with("tb1p"));
    assert_eq!(built.leaves.len(), 3);
    assert_eq!(
        built
            .leaves
            .iter()
            .map(|leaf| leaf.depth)
            .collect::<Vec<_>>(),
        vec![2, 2, 1]
    );
    assert!(built.leaves.iter().all(|leaf| {
        !leaf.script_hex.is_empty()
            && !leaf.tapleaf_hash.is_empty()
            && leaf.control_block_hex.len() >= 66
    }));

    nums_tweak[31] = 2;
    let changed = build_signet_taproot_descriptor_v1(
        Network::Signet,
        BLOCK7_POLICY_VERSION_V1,
        nums_tweak,
        &policies.iter().map(String::as_str).collect::<Vec<_>>(),
    )
    .unwrap();
    assert_ne!(built.address, changed.address);
    assert_ne!(built.descriptor_hash, changed.descriptor_hash);
}

#[test]
fn signet_descriptor_rejects_invalid_scope_tree_and_tweak() {
    let key = hex_key(xonly_key(15));
    let valid_policy = format!("pk({key})");
    let mut nums_tweak = [0; 32];
    nums_tweak[31] = 1;

    assert_eq!(
        build_signet_taproot_descriptor_v1(
            Network::Bitcoin,
            BLOCK7_POLICY_VERSION_V1,
            nums_tweak,
            &[&valid_policy]
        ),
        Err(DescriptorBuildError::UnsupportedNetwork)
    );
    assert_eq!(
        build_signet_taproot_descriptor_v1(Network::Signet, 2, nums_tweak, &[&valid_policy]),
        Err(DescriptorBuildError::UnsupportedPolicyVersion)
    );
    assert_eq!(
        build_signet_taproot_descriptor_v1(
            Network::Signet,
            BLOCK7_POLICY_VERSION_V1,
            [0; 32],
            &[&valid_policy]
        ),
        Err(DescriptorBuildError::ZeroNumsTweak)
    );
    assert_eq!(
        build_signet_taproot_descriptor_v1(
            Network::Signet,
            BLOCK7_POLICY_VERSION_V1,
            nums_tweak,
            &[]
        ),
        Err(DescriptorBuildError::EmptyTree)
    );
    assert_eq!(
        build_signet_taproot_descriptor_v1(
            Network::Signet,
            BLOCK7_POLICY_VERSION_V1,
            nums_tweak,
            &[&valid_policy, &valid_policy]
        ),
        Err(DescriptorBuildError::DuplicateLeaf)
    );
}

#[test]
fn full_c_e_f_descriptors_include_the_versioned_rulebook_leaf_sets() {
    let profile = signet_profile().validate().unwrap();
    let mut tweaks = [[0; 32]; 3];
    tweaks[0][31] = 1;
    tweaks[1][31] = 2;
    tweaks[2][31] = 3;

    let descriptors = build_block7_state_descriptors_v1(&profile, tweaks).unwrap();
    assert_eq!(descriptors.c.leaves.len(), 4);
    assert_eq!(descriptors.e.leaves.len(), 5);
    assert_eq!(descriptors.f.leaves.len(), 5);
    assert!(descriptors.c.descriptor.contains('#'));
    assert!(descriptors.e.descriptor.contains('#'));
    assert!(descriptors.f.descriptor.contains('#'));
    assert!(
        descriptors
            .e
            .ordered_leaf_policies
            .iter()
            .any(|policy| policy.contains("older(5184)"))
    );
    assert!(
        descriptors
            .e
            .ordered_leaf_policies
            .iter()
            .any(|policy| policy.contains("older(5040)"))
    );
    assert!(
        descriptors
            .f
            .ordered_leaf_policies
            .iter()
            .any(|policy| policy.contains("older(288)"))
    );
    assert!(
        descriptors
            .f
            .ordered_leaf_policies
            .iter()
            .any(|policy| policy.contains("older(26064)"))
    );
    assert!(
        descriptors
            .f
            .ordered_leaf_policies
            .iter()
            .any(|policy| policy.contains("older(25920)"))
    );
    assert_ne!(descriptors.c.descriptor_hash, descriptors.e.descriptor_hash);
    assert_ne!(descriptors.e.descriptor_hash, descriptors.f.descriptor_hash);

    let reused = [tweaks[0], tweaks[0], tweaks[2]];
    assert_eq!(
        build_block7_state_descriptors_v1(&profile, reused),
        Err(Block7StateDescriptorError::ReusedNumsTweak)
    );
}

fn hex_key(key: [u8; 32]) -> String {
    key.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn measured_committee_payout_sizes_fit_the_fee_gauge_model() {
    use absl_adapters::bitcoin_tx::committee_payout_vbytes;
    use absl_engine::capacity::PAYOUT_SIZE_MODEL_V1;

    let profile = signet_profile().validate().unwrap();
    let mut tweaks = [[0; 32]; 3];
    tweaks[0][31] = 1;
    tweaks[1][31] = 2;
    tweaks[2][31] = 3;
    let descriptors = build_block7_state_descriptors_v1(&profile, tweaks).unwrap();

    // Every compiled leaf of every collateral state, spent with a six-of-nine
    // committee witness and no refunds, must fit the model's fixed part.
    let mut largest = 0;
    for leaf in descriptors
        .c
        .leaves
        .iter()
        .chain(&descriptors.e.leaves)
        .chain(&descriptors.f.leaves)
    {
        let fixed = committee_payout_vbytes(leaf, &[]).unwrap();
        largest = largest.max(fixed);
        // Each refund adds exactly its output: 43 vbytes for a 34-byte
        // script, 31 for a 22-byte P2WPKH script.
        assert_eq!(committee_payout_vbytes(leaf, &[34]).unwrap() - fixed, 43);
        assert_eq!(committee_payout_vbytes(leaf, &[22]).unwrap() - fixed, 31);
    }
    assert!(
        largest <= PAYOUT_SIZE_MODEL_V1.fixed_vbytes,
        "measured {largest} vbytes exceeds the model"
    );
    // The model should not be padded far beyond what is measured.
    assert!(
        largest + 40 >= PAYOUT_SIZE_MODEL_V1.fixed_vbytes,
        "measured only {largest} vbytes"
    );
    assert_eq!(PAYOUT_SIZE_MODEL_V1.per_claim_vbytes, 43);
}

#[test]
fn staged_committees_compile_to_two_of_three_four_of_five_and_six_of_nine() {
    use absl_adapters::bitcoin_script::committee_threshold;

    let provider = xonly_key(10);
    for (size, threshold) in [(3_u8, 2_usize), (5, 4), (9, 6)] {
        let keys: Vec<[u8; 32]> = (1..=size).map(xonly_key).collect();
        assert_eq!(committee_threshold(keys.len()), Some(threshold));
        let plain = policy_text(&build_committee_6_of_9_leaf(&keys).unwrap());
        assert!(
            plain.starts_with(&format!("multi_a({threshold},")),
            "{plain}"
        );
        let delayed = policy_text(&build_f1_csv_6_of_9_leaf(&keys).unwrap());
        assert!(
            delayed.contains(&format!("multi_a({threshold},")),
            "{delayed}"
        );
        assert!(delayed.contains("older(288)"));
        let cooperative =
            policy_text(&build_provider_committee_6_of_9_leaf(provider, &keys).unwrap());
        assert!(
            cooperative.contains(&format!("multi_a({threshold},")),
            "{cooperative}"
        );

        // The whole C, E and F descriptor set builds for each staged size.
        let profile = Block7KeyProfileV1 {
            committee_keys: keys,
            ..signet_profile()
        }
        .validate()
        .unwrap();
        let mut tweaks = [[0; 32]; 3];
        tweaks[0][31] = 1;
        tweaks[1][31] = 2;
        tweaks[2][31] = 3;
        let descriptors = build_block7_state_descriptors_v1(&profile, tweaks).unwrap();
        assert_eq!(descriptors.c.leaves.len(), 4);
        assert_eq!(descriptors.e.leaves.len(), 5);
        assert_eq!(descriptors.f.leaves.len(), 5);
    }

    // Any other committee size has no stage and is refused.
    for size in [1_u8, 2, 4, 6, 7, 8, 10] {
        let keys: Vec<[u8; 32]> = (1..=size).map(xonly_key).collect();
        assert_eq!(committee_threshold(keys.len()), None);
        assert_eq!(
            build_committee_6_of_9_leaf(&keys),
            Err(F1ScriptError::WrongCommitteeSize)
        );
    }

    // Different stages never share a collateral address.
    let address = |size: u8| {
        let profile = Block7KeyProfileV1 {
            committee_keys: (1..=size).map(xonly_key).collect(),
            ..signet_profile()
        }
        .validate()
        .unwrap();
        let mut tweaks = [[0; 32]; 3];
        tweaks[0][31] = 1;
        tweaks[1][31] = 2;
        tweaks[2][31] = 3;
        build_block7_state_descriptors_v1(&profile, tweaks)
            .unwrap()
            .c
            .address
    };
    assert_ne!(address(3), address(5));
    assert_ne!(address(5), address(9));
}

mod p1_refund {
    use super::{signet_profile, xonly_key};
    use absl_adapters::{
        bitcoin_descriptor::build_block7_state_descriptors_v1,
        bitcoin_script::Block7KeyProfileV1,
        bitcoin_tx::{
            ClaimantPayoutV1, FixedPayoutError, FixedPayoutRequestV1, assemble_committee_spend,
            build_p1_refund_transaction_v1, check_p1_refund_transaction_v1,
            committee_spend_sighash,
        },
    };
    use miniscript::bitcoin::{
        Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxOut, Txid, hashes::Hash,
        sighash::Prevouts,
    };
    use secp256k1::{Keypair, Message, Secp256k1, SecretKey};

    fn hex(value: &str) -> Vec<u8> {
        (0..value.len() / 2)
            .map(|index| u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).unwrap())
            .collect()
    }

    fn sign(seed: u8, sighash: [u8; 32]) -> ([u8; 32], [u8; 64]) {
        let mut secret = [0; 32];
        secret[31] = seed;
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&secret).unwrap());
        (
            xonly_key(seed),
            secp.sign_schnorr_no_aux_rand(&Message::from_digest(sighash), &keypair)
                .serialize(),
        )
    }

    /// Run the spend through Miniscript's interpreter, which checks every
    /// signature in the witness against the transaction. Returns how many
    /// valid signatures satisfied the leaf, or `None` if the spend is invalid.
    fn valid_signatures(signed: &Transaction, prevout: &TxOut) -> Option<usize> {
        valid_signatures_among(signed, std::slice::from_ref(prevout))
    }

    /// The same for input 0 of a transaction with further inputs. `prevouts`
    /// are what every input spends, in input order.
    fn valid_signatures_among(signed: &Transaction, prevouts: &[TxOut]) -> Option<usize> {
        let prevout = &prevouts[0];
        let secp = Secp256k1::new();
        let interpreter = miniscript::interpreter::Interpreter::from_txdata(
            &prevout.script_pubkey,
            &signed.input[0].script_sig,
            &signed.input[0].witness,
            signed.input[0].sequence,
            signed.lock_time,
        )
        .ok()?;
        let mut count = 0;
        for step in interpreter.iter(&secp, signed, 0, &Prevouts::All(prevouts)) {
            if let miniscript::interpreter::SatisfiedConstraint::PublicKey { .. } = step.ok()? {
                count += 1;
            }
        }
        Some(count)
    }

    #[test]
    fn the_provider_alone_can_take_a_note_only_six_months_after_it_was_made() {
        use absl_adapters::bitcoin_script::C_PROVIDER_RECOVERY_CSV_DELAY_BLOCKS;
        assert_eq!(C_PROVIDER_RECOVERY_CSV_DELAY_BLOCKS, 26_280);
        let profile = Block7KeyProfileV1 {
            committee_keys: (1..=3).map(xonly_key).collect(),
            ..signet_profile()
        }
        .validate()
        .unwrap();
        let mut tweaks = [[0; 32]; 3];
        tweaks[0][31] = 1;
        tweaks[1][31] = 2;
        tweaks[2][31] = 3;
        let descriptors = build_block7_state_descriptors_v1(&profile, tweaks).unwrap();
        let collateral_script = ScriptBuf::from_bytes(hex(&descriptors.c.script_pubkey_hex));
        let prevout = TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: collateral_script,
        };
        // The provider's door names only the provider's key; the backup's
        // only the backup key. Neither names a key holder.
        let provider_door = &descriptors.c.leaves[2];
        let backup_door = &descriptors.c.leaves[3];
        for (door, own, other) in [(provider_door, 10, 11), (backup_door, 11, 10)] {
            assert!(door.script_hex.contains(&super::hex_key(xonly_key(own))));
            assert!(!door.script_hex.contains(&super::hex_key(xonly_key(other))));
            for seed in 1..=3 {
                assert!(!door.script_hex.contains(&super::hex_key(xonly_key(seed))));
            }
        }
        let spend_at = |sequence: u32,
                        door: &absl_adapters::bitcoin_descriptor::CompiledTaprootLeaf,
                        seed: u8| {
            let unsigned = Transaction {
                version: miniscript::bitcoin::transaction::Version::TWO,
                lock_time: miniscript::bitcoin::absolute::LockTime::ZERO,
                input: vec![miniscript::bitcoin::TxIn {
                    previous_output: OutPoint {
                        txid: Txid::from_byte_array([42; 32]),
                        vout: 0,
                    },
                    sequence: Sequence(sequence),
                    ..Default::default()
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(49_000),
                    script_pubkey: ScriptBuf::from_bytes(hex(
                        "0014abababababababababababababababababababab",
                    )),
                }],
            };
            let sighash = absl_adapters::bitcoin_tx::script_spend_sighash(
                &unsigned,
                std::slice::from_ref(&prevout),
                door,
            )
            .unwrap();
            let mut signed = unsigned;
            signed.input[0].witness =
                absl_adapters::bitcoin_tx::committee_spend_witness(door, &[sign(seed, sighash)])
                    .unwrap();
            valid_signatures(&signed, &prevout)
        };
        for (door, seed) in [(provider_door, 10), (backup_door, 11)] {
            // One block short of six months: refused.
            assert_eq!(spend_at(26_279, door, seed), None);
            // Six months on: the provider (or the backup key) alone.
            assert_eq!(spend_at(26_280, door, seed), Some(1));
        }
        // Nobody else can use the door, however long they wait.
        assert_eq!(spend_at(26_280, provider_door, 1), None);
    }

    #[test]
    fn a_refund_from_active_collateral_is_a_valid_bitcoin_spend_at_every_stage() {
        for (key_holders, threshold) in [(3_u8, 2_usize), (5, 4), (9, 6)] {
            let profile = Block7KeyProfileV1 {
                committee_keys: (1..=key_holders).map(xonly_key).collect(),
                ..signet_profile()
            }
            .validate()
            .unwrap();
            let mut tweaks = [[0; 32]; 3];
            tweaks[0][31] = 1;
            tweaks[1][31] = 2;
            tweaks[2][31] = 3;
            let descriptors = build_block7_state_descriptors_v1(&profile, tweaks).unwrap();
            let collateral_script = ScriptBuf::from_bytes(hex(&descriptors.c.script_pubkey_hex));
            // The open pool has no path for the key holders alone. Leaf 0
            // needs the provider and the threshold; leaf 1 the backup key
            // and the threshold.
            let leaf = &descriptors.c.leaves[0];
            for seed in 1..=key_holders {
                assert!(leaf.script_hex.contains(&super::hex_key(xonly_key(seed))));
                assert!(
                    descriptors.c.leaves[1]
                        .script_hex
                        .contains(&super::hex_key(xonly_key(seed)))
                );
            }
            assert!(leaf.script_hex.contains(&super::hex_key(xonly_key(10))));
            assert!(!leaf.script_hex.contains(&super::hex_key(xonly_key(11))));
            assert!(
                descriptors.c.leaves[1]
                    .script_hex
                    .contains(&super::hex_key(xonly_key(11)))
            );

            let source = OutPoint {
                txid: Txid::from_byte_array([42; 32]),
                vout: 1,
            };
            let claim = ClaimantPayoutV1 {
                order_id: [61; 32],
                script_pubkey: ScriptBuf::from_bytes(hex(
                    "0014abababababababababababababababababababab",
                )),
                principal_sats: 50_000,
            };
            let request = FixedPayoutRequestV1 {
                source_outpoint: source,
                source_value_sats: 2_000_000,
                successor_script_pubkey: collateral_script.clone(),
                claims: vec![claim.clone()],
                miner_fee_sats: 20_000,
                minimum_output_sats: 546,
            };
            let unsigned = build_p1_refund_transaction_v1(&request).unwrap();
            // The payer is paid in full; the fee comes out of the collateral.
            assert_eq!(unsigned.output[0].value, Amount::from_sat(50_000));
            assert_eq!(unsigned.output[1].value, Amount::from_sat(1_930_000));
            assert_eq!(unsigned.output[1].script_pubkey, collateral_script);
            assert_eq!(unsigned.input[0].sequence, Sequence::ENABLE_RBF_NO_LOCKTIME);
            assert_eq!(
                check_p1_refund_transaction_v1(
                    &unsigned,
                    source,
                    2_000_000,
                    &[claim.clone()],
                    &collateral_script,
                    20_000,
                    546
                ),
                Ok(20_000)
            );

            let prevout = TxOut {
                value: Amount::from_sat(2_000_000),
                script_pubkey: collateral_script.clone(),
            };
            let sighash =
                committee_spend_sighash(&unsigned, 2_000_000, &collateral_script, leaf).unwrap();
            // The threshold's worth of key holders sign; the rest do not.
            let holders: Vec<_> = (1..=key_holders)
                .rev()
                .take(threshold)
                .map(|seed| sign(seed, sighash))
                .collect();
            // The key holders alone cannot move the pool, however many sign.
            let all_holders: Vec<_> = (1..=key_holders).map(|seed| sign(seed, sighash)).collect();
            let alone = assemble_committee_spend(&unsigned, leaf, &all_holders).unwrap();
            assert_eq!(valid_signatures(&alone, &prevout), None);
            // With the provider's signature the threshold completes it.
            let mut signatures = vec![sign(10, sighash)];
            signatures.extend(holders.iter().copied());
            let signed = assemble_committee_spend(&unsigned, leaf, &signatures).unwrap();
            assert_eq!(
                valid_signatures(&signed, &prevout),
                Some(threshold + 1),
                "{key_holders} key holders"
            );
            // One key holder short is not a valid spend.
            let short =
                assemble_committee_spend(&unsigned, leaf, &signatures[..threshold]).unwrap();
            assert_eq!(valid_signatures(&short, &prevout), None);

            // The signatures commit to the outputs. Paying the payer one sat
            // less, or sending the collateral elsewhere, invalidates them.
            let mut underpaid = unsigned.clone();
            underpaid.output[0].value = Amount::from_sat(49_999);
            let mut redirected = unsigned.clone();
            redirected.output[1].script_pubkey = claim.script_pubkey.clone();
            for changed in [underpaid, redirected] {
                assert_ne!(
                    committee_spend_sighash(&changed, 2_000_000, &collateral_script, leaf),
                    Some(sighash)
                );
                let forged = assemble_committee_spend(&changed, leaf, &signatures).unwrap();
                assert_eq!(valid_signatures(&forged, &prevout), None);
                assert!(
                    check_p1_refund_transaction_v1(
                        &changed,
                        source,
                        2_000_000,
                        &[claim.clone()],
                        &collateral_script,
                        20_000,
                        546
                    )
                    .is_err()
                );
            }
        }
    }

    #[test]
    fn a_top_up_is_a_valid_bitcoin_spend_of_the_collateral_at_every_stage() {
        use absl_adapters::bitcoin_tx::{
            StageUpRequestV1, TopUpInputV1, build_top_up_transaction_v1, committee_spend_witness,
            script_spend_sighash,
        };
        for (key_holders, threshold) in [(3_u8, 2_usize), (5, 4), (9, 6)] {
            let profile = Block7KeyProfileV1 {
                committee_keys: (1..=key_holders).map(xonly_key).collect(),
                ..signet_profile()
            }
            .validate()
            .unwrap();
            let mut tweaks = [[0; 32]; 3];
            tweaks[0][31] = 1;
            tweaks[1][31] = 2;
            tweaks[2][31] = 3;
            let descriptors = build_block7_state_descriptors_v1(&profile, tweaks).unwrap();
            let collateral_script = ScriptBuf::from_bytes(hex(&descriptors.c.script_pubkey_hex));
            let leaf = &descriptors.c.leaves[0];
            let full = if key_holders == 3 {
                1_000_000
            } else {
                2_000_000
            };
            let short = full - 50_554;
            let provider_script =
                ScriptBuf::from_bytes(hex("0014abababababababababababababababababababab"));
            let request = StageUpRequestV1 {
                collateral_outpoint: OutPoint {
                    txid: Txid::from_byte_array([42; 32]),
                    vout: 1,
                },
                collateral_value_sats: short,
                from_key_holders: usize::from(key_holders),
                to_key_holders: usize::from(key_holders),
                new_collateral_script_pubkey: collateral_script.clone(),
                new_collateral_sats: full,
                top_up_inputs: vec![TopUpInputV1 {
                    outpoint: OutPoint {
                        txid: Txid::from_byte_array([77; 32]),
                        vout: 0,
                    },
                    value_sats: 100_000,
                }],
                change_script_pubkey: Some(provider_script.clone()),
                miner_fee_sats: 1_000,
                minimum_output_sats: 546,
            };
            let unsigned = build_top_up_transaction_v1(&request).unwrap();
            // The collateral comes out at the stage's full size, and the fee
            // and change are the provider's.
            assert_eq!(unsigned.output[0].value, Amount::from_sat(full));
            assert_eq!(
                unsigned.output[1].value,
                Amount::from_sat(100_000 - 50_554 - 1_000)
            );
            let prevouts = [
                TxOut {
                    value: Amount::from_sat(short),
                    script_pubkey: collateral_script.clone(),
                },
                TxOut {
                    value: Amount::from_sat(100_000),
                    script_pubkey: provider_script.clone(),
                },
            ];
            let sighash = script_spend_sighash(&unsigned, &prevouts, leaf).unwrap();
            // The provider signs the collateral input too: nothing moves
            // the pool without it.
            let mut signatures = vec![sign(10, sighash)];
            signatures.extend(
                (1..=key_holders)
                    .take(threshold)
                    .map(|seed| sign(seed, sighash)),
            );
            let mut signed = unsigned.clone();
            signed.input[0].witness = committee_spend_witness(leaf, &signatures).unwrap();
            assert_eq!(
                valid_signatures_among(&signed, &prevouts),
                Some(threshold + 1),
                "{key_holders} key holders"
            );
            let mut one_short = unsigned.clone();
            one_short.input[0].witness = committee_spend_witness(leaf, &signatures[1..]).unwrap();
            assert_eq!(valid_signatures_among(&one_short, &prevouts), None);

            // The key holders' signatures commit to the whole transaction:
            // less collateral out, another input of the provider's, or a
            // different amount on that input all invalidate them.
            let mut less_collateral = unsigned.clone();
            less_collateral.output[0].value = Amount::from_sat(full - 1);
            let mut other_input = unsigned.clone();
            other_input.input[1].previous_output.vout = 1;
            for changed in [less_collateral, other_input] {
                assert_ne!(
                    script_spend_sighash(&changed, &prevouts, leaf),
                    Some(sighash)
                );
                let mut forged = changed.clone();
                forged.input[0].witness = committee_spend_witness(leaf, &signatures).unwrap();
                assert_eq!(valid_signatures_among(&forged, &prevouts), None);
            }
            let mut other_amount = prevouts.clone();
            other_amount[1].value = Amount::from_sat(100_001);
            assert_ne!(
                script_spend_sighash(&unsigned, &other_amount, leaf),
                Some(sighash)
            );
        }
    }

    #[test]
    fn a_refund_never_takes_its_fee_from_the_payer_or_drains_the_collateral() {
        let script = |byte: u8| ScriptBuf::from_bytes(vec![0x51, 0x20, byte, byte]);
        let request = FixedPayoutRequestV1 {
            source_outpoint: OutPoint {
                txid: Txid::from_byte_array([42; 32]),
                vout: 1,
            },
            source_value_sats: 1_000_000,
            successor_script_pubkey: script(1),
            claims: vec![ClaimantPayoutV1 {
                order_id: [61; 32],
                script_pubkey: script(2),
                principal_sats: 250_000,
            }],
            miner_fee_sats: 10_000,
            minimum_output_sats: 546,
        };
        let payout = build_p1_refund_transaction_v1(&request).unwrap();
        assert_eq!(payout.output[0].value, Amount::from_sat(250_000));
        assert_eq!(payout.output[1].value, Amount::from_sat(740_000));
        let build = |change: &dyn Fn(&mut FixedPayoutRequestV1)| {
            let mut request = request.clone();
            change(&mut request);
            build_p1_refund_transaction_v1(&request).map(|_| ())
        };
        assert_eq!(
            build(&|r| r.miner_fee_sats = 0),
            Err(FixedPayoutError::ZeroFee)
        );
        assert_eq!(
            build(&|r| r.claims[0].principal_sats = 995_000),
            Err(FixedPayoutError::InsufficientSuccessorValue)
        );
        assert_eq!(
            build(&|r| r.claims[0].principal_sats = 500),
            Err(FixedPayoutError::OutputBelowConfiguredFloor)
        );
        assert_eq!(
            build(&|r| r.claims.clear()),
            Err(FixedPayoutError::EmptyClaims)
        );
    }
}
