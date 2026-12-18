use absl_adapters::bitcoin::{
    OutpointRegistryError, SqliteOutpointRegistry, VerifiedPoolCollateral,
};
use absl_protocol::pool_registration::{PoolOutPointV1, PoolRegistrationV1};

fn outpoint(seed: u8) -> PoolOutPointV1 {
    PoolOutPointV1 {
        txid: [seed; 32],
        vout: u32::from(seed),
    }
}

#[test]
fn registry_enforces_global_exclusivity_and_batch_atomicity() {
    let registry = SqliteOutpointRegistry::in_memory().unwrap();
    let genesis = [1; 32];
    let pool_a = [2; 32];
    let pool_b = [3; 32];

    registry
        .reserve_for_pool(genesis, pool_a, &[outpoint(1)])
        .unwrap();
    registry
        .reserve_for_pool(genesis, pool_a, &[outpoint(1)])
        .unwrap();
    assert_eq!(
        registry.reserve_for_pool(genesis, pool_b, &[outpoint(2), outpoint(1)]),
        Err(OutpointRegistryError::AlreadyAssignedToAnotherPool)
    );

    // The non-conflicting first entry of the rejected batch was rolled back.
    registry
        .reserve_for_pool(genesis, pool_b, &[outpoint(2)])
        .unwrap();
}

#[test]
fn registry_scopes_outpoints_by_chain_and_releases_only_for_the_owner() {
    let registry = SqliteOutpointRegistry::in_memory().unwrap();
    let genesis_a = [1; 32];
    let genesis_b = [4; 32];
    let pool_a = [2; 32];
    let pool_b = [3; 32];
    let coin = outpoint(9);

    registry
        .reserve_for_pool(genesis_a, pool_a, &[coin])
        .unwrap();
    registry
        .reserve_for_pool(genesis_b, pool_b, &[coin])
        .unwrap();
    registry
        .release_from_pool(genesis_a, pool_b, &[coin])
        .unwrap();
    assert_eq!(
        registry.reserve_for_pool(genesis_a, pool_b, &[coin]),
        Err(OutpointRegistryError::AlreadyAssignedToAnotherPool)
    );

    registry
        .release_from_pool(genesis_a, pool_a, &[coin])
        .unwrap();
    registry
        .reserve_for_pool(genesis_a, pool_b, &[coin])
        .unwrap();
}

#[test]
fn registry_rejects_empty_or_duplicate_batches() {
    let registry = SqliteOutpointRegistry::in_memory().unwrap();
    assert_eq!(
        registry.reserve_for_pool([1; 32], [2; 32], &[]),
        Err(OutpointRegistryError::InvalidRequest)
    );
    assert_eq!(
        registry.reserve_for_pool([1; 32], [2; 32], &[outpoint(1), outpoint(1)]),
        Err(OutpointRegistryError::InvalidRequest)
    );
}

#[test]
fn releasing_verified_collateral_invalidates_report_and_halts_pool() {
    let registry = SqliteOutpointRegistry::in_memory().unwrap();
    let genesis = [1; 32];
    let pool = [2; 32];
    let coin = outpoint(7);
    let verified = VerifiedPoolCollateral {
        note_values: Vec::new(),
        note_heights: Vec::new(),
        outpoint_set_commitment: PoolRegistrationV1::outpoint_set_commitment(&[coin]).unwrap(),
        collateral_sats: 50_000,
        tip_height: 100,
        lowest_confirmation_height: 95,
        tip_hash: [9; 32],
        verification_reference: [8; 32],
    };
    registry
        .reserve_verified_for_pool(genesis, pool, &[coin], &verified)
        .unwrap();
    registry.release_from_pool(genesis, pool, &[coin]).unwrap();

    let halt = registry.pool_halt(genesis, pool).unwrap().unwrap();
    assert_eq!(halt.reason_code, "collateral_set_changed");
    assert_eq!(
        registry.reserve_verified_for_pool(genesis, pool, &[coin], &verified),
        Err(OutpointRegistryError::PoolHalted)
    );
}

#[test]
fn spend_observation_is_durable_and_refreshes_confirmation_metadata() {
    let registry = SqliteOutpointRegistry::in_memory().unwrap();
    let genesis = [1; 32];
    let pool = [2; 32];
    let spent = outpoint(7);
    registry
        .record_spend_observation(genesis, pool, spent, [3; 32], &[1, 2, 3], None, None, 0)
        .unwrap();
    registry
        .record_spend_observation(
            genesis,
            pool,
            spent,
            [3; 32],
            &[4, 5, 6],
            Some([8; 32]),
            Some(100),
            3,
        )
        .unwrap();
    let observations = registry.pool_spend_observations(genesis, pool).unwrap();
    assert_eq!(observations.len(), 1);
    assert_eq!(observations[0].spent_outpoint, spent);
    assert_eq!(observations[0].spending_txid, [3; 32]);
    assert_eq!(observations[0].raw_transaction, vec![4, 5, 6]);
    assert_eq!(observations[0].block_hash, Some([8; 32]));
    assert_eq!(observations[0].block_height, Some(100));
    assert_eq!(observations[0].confirmations, 3);
}
