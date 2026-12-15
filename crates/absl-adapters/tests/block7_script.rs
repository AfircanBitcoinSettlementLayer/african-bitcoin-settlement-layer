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
    assert_eq!(descriptors.c.leaves.len(), 3);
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
        assert_eq!(descriptors.c.leaves.len(), 3);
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
