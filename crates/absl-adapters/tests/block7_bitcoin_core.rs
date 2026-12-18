use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
};

use absl_adapters::{
    bitcoin::{
        BitcoinCollateralVerifier, BitcoinVerificationError, CollateralState,
        PoolCollateralRequest, SqliteOutpointRegistry,
    },
    bitcoin_core::{
        BitcoinCoreClient, BitcoinCoreQuorumVerifier, BitcoinCoreRpc, CoreChainSnapshot,
        CoreSpendingTransaction, CoreUtxo,
    },
    bitcoin_descriptor::build_block7_state_descriptors_v1,
    bitcoin_script::{BLOCK7_POLICY_VERSION_V1, Block7KeyProfileV1},
    sequencer::{SequencerStoreError, SqliteSequencerStore},
};
use absl_protocol::{
    order_intent::{OrderIntentV1, SignedOrderIntentV1},
    payer_registration::{PayerRegistrationV1, SignedPayerRegistrationV1},
    pool_registration::{PoolOutPointV1, PoolRegistrationV1, SignedPoolRegistrationV1},
};
use miniscript::bitcoin::{
    Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    absolute::LockTime, consensus, hashes::Hash,
};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

#[derive(Clone)]
struct MockCore {
    genesis_hash: [u8; 32],
    snapshot: CoreChainSnapshot,
    entries: Vec<(PoolOutPointV1, Option<CoreUtxo>)>,
}

impl BitcoinCoreRpc for MockCore {
    fn genesis_hash(&self) -> Result<[u8; 32], BitcoinVerificationError> {
        Ok(self.genesis_hash)
    }

    fn chain_snapshot(&self) -> Result<CoreChainSnapshot, BitcoinVerificationError> {
        Ok(self.snapshot.clone())
    }

    fn get_txout(
        &self,
        outpoint: PoolOutPointV1,
    ) -> Result<Option<CoreUtxo>, BitcoinVerificationError> {
        Ok(self
            .entries
            .iter()
            .find(|(candidate, _)| *candidate == outpoint)
            .and_then(|(_, value)| value.clone()))
    }
}

fn key(seed: u8) -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[31] = seed;
    let secret = SecretKey::from_slice(&bytes).unwrap();
    let pair = Keypair::from_secret_key(&Secp256k1::new(), &secret);
    XOnlyPublicKey::from_keypair(&pair).0.serialize()
}

fn profile() -> Block7KeyProfileV1 {
    Block7KeyProfileV1 {
        policy_version: BLOCK7_POLICY_VERSION_V1,
        network: Network::Signet,
        provider_key: key(10),
        backup_key: key(11),
        committee_keys: (1..=9).map(key).collect(),
    }
}

fn tweaks() -> [[u8; 32]; 3] {
    let mut result = [[0; 32]; 3];
    result[0][31] = 1;
    result[1][31] = 2;
    result[2][31] = 3;
    result
}

fn test_outpoint() -> PoolOutPointV1 {
    PoolOutPointV1 {
        txid: [42; 32],
        vout: 1,
    }
}

fn request() -> PoolCollateralRequest {
    let profile = profile();
    let validated = profile.clone().validate().unwrap();
    let descriptors = build_block7_state_descriptors_v1(&validated, tweaks()).unwrap();
    PoolCollateralRequest {
        chain_genesis_hash: [7; 32],
        pool_id: [8; 32],
        provider_key: profile.provider_key,
        collateral_policy_hash: descriptors.c.descriptor_hash,
        key_profile: profile,
        nums_tweaks: tweaks(),
        state: CollateralState::C,
        outpoints: vec![test_outpoint()],
        minimum_confirmations: 6,
    }
}

fn mock_core(request: &PoolCollateralRequest) -> MockCore {
    let validated = request.key_profile.clone().validate().unwrap();
    let descriptors = build_block7_state_descriptors_v1(&validated, request.nums_tweaks).unwrap();
    let script_pubkey = match request.state {
        CollateralState::C => decode_hex(&descriptors.c.script_pubkey_hex),
        CollateralState::E => decode_hex(&descriptors.e.script_pubkey_hex),
        CollateralState::F => decode_hex(&descriptors.f.script_pubkey_hex),
    };
    MockCore {
        genesis_hash: request.chain_genesis_hash,
        snapshot: CoreChainSnapshot {
            chain: "signet".to_owned(),
            tip_height: 1_000,
            tip_hash: [9; 32],
        },
        // One output of 2,000,000, or the request's twenty notes of an
        // equal share each.
        entries: request
            .outpoints
            .iter()
            .map(|outpoint| {
                (
                    *outpoint,
                    Some(CoreUtxo {
                        value_sats: 2_000_000 / request.outpoints.len() as u64,
                        confirmations: 6,
                        script_pubkey: script_pubkey.clone(),
                        coinbase: false,
                    }),
                )
            })
            .collect(),
    }
}

/// A request for the same pool held as twenty notes; the first is
/// [`test_outpoint`].
fn note_request() -> PoolCollateralRequest {
    let mut request = request();
    request.outpoints = std::iter::once(test_outpoint())
        .chain((2..21).map(|vout| PoolOutPointV1 {
            txid: [42; 32],
            vout,
        }))
        .collect();
    request
}

fn verifier(
    first: MockCore,
    second: MockCore,
    registry: Arc<SqliteOutpointRegistry>,
) -> BitcoinCoreQuorumVerifier {
    BitcoinCoreQuorumVerifier::new(
        Arc::new(first),
        [1; 32],
        Arc::new(second),
        [2; 32],
        registry,
    )
    .unwrap()
}

struct MovingTipCore {
    inner: MockCore,
    snapshot_calls: Mutex<u32>,
}

impl BitcoinCoreRpc for MovingTipCore {
    fn genesis_hash(&self) -> Result<[u8; 32], BitcoinVerificationError> {
        self.inner.genesis_hash()
    }

    fn chain_snapshot(&self) -> Result<CoreChainSnapshot, BitcoinVerificationError> {
        let mut calls = self.snapshot_calls.lock().unwrap();
        *calls += 1;
        let mut snapshot = self.inner.snapshot.clone();
        if *calls > 1 {
            snapshot.tip_hash = [44; 32];
        }
        Ok(snapshot)
    }

    fn get_txout(
        &self,
        outpoint: PoolOutPointV1,
    ) -> Result<Option<CoreUtxo>, BitcoinVerificationError> {
        self.inner.get_txout(outpoint)
    }
}

#[derive(Clone)]
struct SpendingCore {
    inner: MockCore,
    spender: Option<CoreSpendingTransaction>,
}

impl BitcoinCoreRpc for SpendingCore {
    fn genesis_hash(&self) -> Result<[u8; 32], BitcoinVerificationError> {
        self.inner.genesis_hash()
    }

    fn chain_snapshot(&self) -> Result<CoreChainSnapshot, BitcoinVerificationError> {
        self.inner.chain_snapshot()
    }

    fn get_txout(
        &self,
        outpoint: PoolOutPointV1,
    ) -> Result<Option<CoreUtxo>, BitcoinVerificationError> {
        self.inner.get_txout(outpoint)
    }

    fn get_spending_transaction(
        &self,
        outpoint: PoolOutPointV1,
    ) -> Result<Option<CoreSpendingTransaction>, BitcoinVerificationError> {
        if outpoint != test_outpoint() {
            return Ok(None);
        }
        Ok(self.spender.clone())
    }
}

#[test]
fn confirmed_spend_is_reported_with_matching_cef_successor_candidate() {
    let request = request();
    let descriptors = build_block7_state_descriptors_v1(
        &request.key_profile.clone().validate().unwrap(),
        request.nums_tweaks,
    )
    .unwrap();
    let transaction = Transaction {
        version: miniscript::bitcoin::transaction::Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: miniscript::bitcoin::Txid::from_byte_array(test_outpoint().txid),
                vout: test_outpoint().vout,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(1_999_000),
            script_pubkey: ScriptBuf::from_bytes(decode_hex(&descriptors.e.script_pubkey_hex)),
        }],
    };
    let raw_transaction = consensus::serialize(&transaction);
    let spender = CoreSpendingTransaction {
        txid: transaction.compute_txid().to_byte_array(),
        raw_transaction,
        block_hash: Some([33; 32]),
        block_height: Some(999),
        confirmations: 2,
    };
    let core = mock_core(&request);
    let first = SpendingCore {
        inner: core.clone(),
        spender: Some(spender.clone()),
    };
    let second = SpendingCore {
        inner: core,
        spender: Some(spender),
    };
    let verifier = BitcoinCoreQuorumVerifier::new(
        Arc::new(first),
        [1; 32],
        Arc::new(second),
        [2; 32],
        Arc::new(SqliteOutpointRegistry::in_memory().unwrap()),
    )
    .unwrap();

    let observations = verifier.observe_pool_spends(&request).unwrap();
    assert_eq!(observations.len(), 1);
    assert_eq!(observations[0].spent_outpoint, test_outpoint());
    assert_eq!(observations[0].successor_candidates.len(), 1);
    assert_eq!(
        observations[0].successor_candidates[0].state,
        CollateralState::E
    );
    assert_eq!(
        observations[0].successor_candidates[0].value_sats,
        1_999_000
    );
    assert!(observations[0].successor_candidates[0].state_transition_rule_candidate);
    assert!(observations[0].requires_successor_authorization);
}

#[test]
fn spend_monitor_rejects_disagreeing_nodes() {
    let request = request();
    let core = mock_core(&request);
    let first = SpendingCore {
        inner: core.clone(),
        spender: None,
    };
    let mut second = first.clone();
    second.spender = Some(CoreSpendingTransaction {
        txid: [1; 32],
        raw_transaction: vec![1],
        block_hash: None,
        block_height: None,
        confirmations: 0,
    });
    let verifier = BitcoinCoreQuorumVerifier::new(
        Arc::new(first),
        [1; 32],
        Arc::new(second),
        [2; 32],
        Arc::new(SqliteOutpointRegistry::in_memory().unwrap()),
    )
    .unwrap();
    assert_eq!(
        verifier.observe_pool_spends(&request),
        Err(BitcoinVerificationError::NodeDisagreement)
    );
}

#[test]
fn both_signet_nodes_must_agree_before_collateral_is_reserved() {
    let request = request();
    let core = mock_core(&request);
    let verifier = verifier(
        core.clone(),
        core,
        Arc::new(SqliteOutpointRegistry::in_memory().unwrap()),
    );
    let verified = verifier.verify_pool_collateral(&request).unwrap();
    assert_eq!(verified.collateral_sats, 2_000_000);
    assert_eq!(verified.tip_height, 1_000);
    assert_eq!(verified.tip_hash, [9; 32]);
    assert_eq!(verified.lowest_confirmation_height, 995);
    assert_ne!(verified.verification_reference, [0; 32]);
}

#[test]
fn verifier_rebuilds_each_state_descriptor_before_accepting_its_utxos() {
    let mut request = request();
    let validated = request.key_profile.clone().validate().unwrap();
    let descriptors = build_block7_state_descriptors_v1(&validated, request.nums_tweaks).unwrap();
    for (state, descriptor_hash) in [
        (CollateralState::C, descriptors.c.descriptor_hash),
        (CollateralState::E, descriptors.e.descriptor_hash),
        (CollateralState::F, descriptors.f.descriptor_hash),
    ] {
        request.state = state;
        request.collateral_policy_hash = descriptor_hash;
        let core = mock_core(&request);
        let verifier = verifier(
            core.clone(),
            core,
            Arc::new(SqliteOutpointRegistry::in_memory().unwrap()),
        );
        assert_eq!(
            verifier
                .verify_pool_collateral(&request)
                .unwrap()
                .collateral_sats,
            2_000_000
        );
    }
}

#[test]
fn wrong_network_unspentness_depth_and_script_mismatch_fail_closed() {
    let request = request();
    let good = mock_core(&request);
    let registry = Arc::new(SqliteOutpointRegistry::in_memory().unwrap());

    let mut bad = good.clone();
    bad.genesis_hash = [99; 32];
    assert_eq!(
        verifier(bad, good.clone(), registry.clone()).verify_pool_collateral(&request),
        Err(BitcoinVerificationError::WrongNetwork)
    );

    let mut bad = good.clone();
    bad.entries[0].1.as_mut().unwrap().confirmations = 5;
    assert_eq!(
        verifier(bad, good.clone(), registry.clone()).verify_pool_collateral(&request),
        Err(BitcoinVerificationError::InsufficientConfirmations)
    );

    let mut bad = good.clone();
    bad.entries[0].1.as_mut().unwrap().coinbase = true;
    assert_eq!(
        verifier(bad, good.clone(), registry.clone()).verify_pool_collateral(&request),
        Err(BitcoinVerificationError::InsufficientConfirmations)
    );

    let mut bad = good.clone();
    bad.entries[0].1.as_mut().unwrap().script_pubkey = vec![0x51];
    assert_eq!(
        verifier(bad, good.clone(), registry.clone()).verify_pool_collateral(&request),
        Err(BitcoinVerificationError::ScriptDoesNotMatchPolicy)
    );

    let mut bad = good.clone();
    bad.entries[0].1.as_mut().unwrap().value_sats = 0;
    assert_eq!(
        verifier(bad, good.clone(), registry.clone()).verify_pool_collateral(&request),
        Err(BitcoinVerificationError::InvalidRequest)
    );

    let mut bad = good.clone();
    bad.entries[0].1 = None;
    assert_eq!(
        verifier(bad, good.clone(), registry.clone()).verify_pool_collateral(&request),
        Err(BitcoinVerificationError::MissingOrSpentOutpoint)
    );
}

#[test]
fn chain_mismatch_and_wrong_descriptor_commitment_are_rejected() {
    let request = request();
    let good = mock_core(&request);
    let mut divergent = good.clone();
    divergent.snapshot.tip_hash = [10; 32];
    assert_eq!(
        verifier(
            good.clone(),
            divergent,
            Arc::new(SqliteOutpointRegistry::in_memory().unwrap()),
        )
        .verify_pool_collateral(&request),
        Err(BitcoinVerificationError::NodeDisagreement)
    );

    let mut invalid = request.clone();
    invalid.collateral_policy_hash = [11; 32];
    assert_eq!(
        verifier(
            mock_core(&invalid),
            mock_core(&invalid),
            Arc::new(SqliteOutpointRegistry::in_memory().unwrap()),
        )
        .verify_pool_collateral(&invalid),
        Err(BitcoinVerificationError::InvalidPolicyDescriptor)
    );
}

#[test]
fn a_chain_tip_change_during_the_check_fails_closed() {
    let request = request();
    let good = mock_core(&request);
    let moving = MovingTipCore {
        inner: good.clone(),
        snapshot_calls: Mutex::new(0),
    };
    assert_eq!(
        BitcoinCoreQuorumVerifier::new(
            Arc::new(moving),
            [1; 32],
            Arc::new(good),
            [2; 32],
            Arc::new(SqliteOutpointRegistry::in_memory().unwrap()),
        )
        .unwrap()
        .verify_pool_collateral(&request),
        Err(BitcoinVerificationError::ChainChangedDuringVerification)
    );
}

/// A node on which a block arrives between the verifier's two reads of an
/// output: the tip it reports stays the same, but the second read shows the
/// output one block deeper.
struct BlockBetweenReadsCore {
    inner: MockCore,
    reads: Mutex<u32>,
}

impl BitcoinCoreRpc for BlockBetweenReadsCore {
    fn genesis_hash(&self) -> Result<[u8; 32], BitcoinVerificationError> {
        self.inner.genesis_hash()
    }

    fn chain_snapshot(&self) -> Result<CoreChainSnapshot, BitcoinVerificationError> {
        self.inner.chain_snapshot()
    }

    fn get_txout(
        &self,
        outpoint: PoolOutPointV1,
    ) -> Result<Option<CoreUtxo>, BitcoinVerificationError> {
        let mut reads = self.reads.lock().unwrap();
        *reads += 1;
        Ok(self.inner.get_txout(outpoint)?.map(|mut utxo| {
            if *reads % 2 == 0 {
                utxo.confirmations += 1;
            }
            utxo
        }))
    }
}

#[test]
fn an_output_seen_one_block_deeper_on_the_second_read_is_not_a_missing_output() {
    let request = request();
    let good = mock_core(&request);
    let registry = Arc::new(SqliteOutpointRegistry::in_memory().unwrap());
    verifier(good.clone(), good.clone(), registry.clone())
        .verify_pool_collateral(&request)
        .unwrap();
    let interrupted = BitcoinCoreQuorumVerifier::new(
        Arc::new(BlockBetweenReadsCore {
            inner: good.clone(),
            reads: Mutex::new(0),
        }),
        [1; 32],
        Arc::new(good.clone()),
        [2; 32],
        registry.clone(),
    )
    .unwrap();
    assert_eq!(
        interrupted.revalidate_active_pool(&request),
        Err(BitcoinVerificationError::ChainChangedDuringVerification)
    );
    // The pool is paused, not halted, and the next clean check reopens it.
    assert!(
        registry
            .pool_halt(request.chain_genesis_hash, request.pool_id)
            .unwrap()
            .is_none()
    );
    assert!(
        registry
            .pool_pause(request.chain_genesis_hash, request.pool_id)
            .unwrap()
            .is_some()
    );
    verifier(good.clone(), good, registry.clone())
        .revalidate_active_pool(&request)
        .unwrap();
    assert!(
        registry
            .pool_pause(request.chain_genesis_hash, request.pool_id)
            .unwrap()
            .is_none()
    );
}

#[test]
fn failed_active_pool_revalidation_persists_halt_and_blocks_reuse() {
    let request = request();
    let good = mock_core(&request);
    let registry = Arc::new(SqliteOutpointRegistry::in_memory().unwrap());
    verifier(good.clone(), good.clone(), registry.clone())
        .verify_pool_collateral(&request)
        .unwrap();

    let mut spent = good.clone();
    spent.entries[0].1 = None;
    let monitor = verifier(spent.clone(), good.clone(), registry.clone());
    assert_eq!(
        monitor.revalidate_active_pool(&request),
        Err(BitcoinVerificationError::MissingOrSpentOutpoint)
    );
    let halt = registry
        .pool_halt(request.chain_genesis_hash, request.pool_id)
        .unwrap()
        .unwrap();
    assert_eq!(halt.reason_code, "missing_or_spent_outpoint");

    assert_eq!(
        verifier(good.clone(), good, registry.clone()).verify_pool_collateral(&request),
        Err(BitcoinVerificationError::PoolHalted)
    );
}

#[test]
fn bitcoin_verifier_halt_is_seen_by_sequencer_when_they_share_the_database() {
    let mut request = note_request();
    request.pool_id = PoolRegistrationV1::derive_pool_id(
        &request.chain_genesis_hash,
        &request.provider_key,
        &request.collateral_policy_hash,
        &PoolRegistrationV1::outpoint_set_commitment(&request.outpoints).unwrap(),
    );
    let path = std::env::temp_dir().join(format!(
        "absl-shared-collateral-sequencer-{}.sqlite3",
        std::process::id()
    ));
    let sequencer_secret = SecretKey::from_slice(&[
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 21,
    ])
    .unwrap();
    let sequencer_key = XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(
        &Secp256k1::new(),
        &sequencer_secret,
    ))
    .0
    .serialize();
    let store = SqliteSequencerStore::open(&path, sequencer_key).unwrap();
    let commitment = PoolRegistrationV1::outpoint_set_commitment(&request.outpoints).unwrap();
    let claimed_registration = PoolRegistrationV1 {
        chain_genesis_hash: request.chain_genesis_hash,
        pool_id: request.pool_id,
        provider_key: request.provider_key,
        collateral_policy_hash: request.collateral_policy_hash,
        outpoint_set_commitment: commitment,
        collateral_verification_ref: [4; 32],
        collateral_sats: 2_000_000,
        fee_reserve_sats: 0,
        aggregate_cap_sats: 1_000_000,
        sequencer_key,
        registry_sequence: 1,
        previous_registration_hash: [0; 32],
    };
    assert!(matches!(
        store.register_pool(
            SignedPoolRegistrationV1::sign(claimed_registration, &sequencer_secret).unwrap()
        ),
        Err(SequencerStoreError::CollateralNotVerified)
    ));
    let registry = Arc::new(SqliteOutpointRegistry::open(&path).unwrap());
    let good = mock_core(&request);
    let core_verifier = verifier(good.clone(), good.clone(), registry.clone());
    store
        .verify_and_register_pool(
            &request,
            0,
            1_000_000,
            1,
            [0; 32],
            &full_committee_seats(&store, &request, &sequencer_secret),
            100,
            &core_verifier,
            &sequencer_secret,
        )
        .unwrap();
    // The verifier recorded the committee stage, and the sequencer publishes it.
    assert_eq!(
        store
            .pool_status(request.pool_id, 100)
            .unwrap()
            .unwrap()
            .committee_stage,
        Some(absl_adapters::sequencer::CommitteeStage::Three)
    );
    let mut wallet_bytes = [0; 32];
    wallet_bytes[31] = 22;
    admit_payer(
        &store,
        request.chain_genesis_hash,
        &SecretKey::from_slice(&wallet_bytes).unwrap(),
        &sequencer_secret,
    );
    let intent = |order_id, nonce| {
        SignedOrderIntentV1::sign(
            OrderIntentV1 {
                chain_genesis_hash: request.chain_genesis_hash,
                pool_id: request.pool_id,
                order_id: [order_id; 32],
                sats_amount: 1_000,
                refund_commitment: [5; 32],
                wallet_nonce: [nonce; 32],
            },
            100,
            220,
            &SecretKey::from_slice(&[
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 22,
            ])
            .unwrap(),
        )
        .unwrap()
    };
    store.submit_intent(&intent(61, 62), 110).unwrap();

    // A block arrives during every attempt of one recheck. Nothing wrong was
    // seen, so the pool is paused, not halted: orders and blocks wait.
    let interrupted = BitcoinCoreQuorumVerifier::new(
        Arc::new(MovingTipCore {
            inner: good.clone(),
            snapshot_calls: Mutex::new(0),
        }),
        [1; 32],
        Arc::new(good.clone()),
        [2; 32],
        registry.clone(),
    )
    .unwrap();
    // The first attempt sees the tip move; on the retries this node is a
    // block ahead of the other. Both are "could not tell".
    let refused = interrupted.revalidate_active_pool(&request).unwrap_err();
    assert!(refused.is_inconclusive());
    assert!(
        registry
            .pool_halt(request.chain_genesis_hash, request.pool_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        registry
            .pool_pause(request.chain_genesis_hash, request.pool_id)
            .unwrap()
            .unwrap()
            .0,
        refused.reason_code()
    );
    assert!(matches!(
        store.submit_intent(&intent(65, 66), 111),
        Err(SequencerStoreError::PoolPaused)
    ));
    assert!(matches!(
        store.commit_next_block(request.pool_id, 112, 112, &sequencer_secret),
        Err(SequencerStoreError::PoolPaused)
    ));
    let paused = store.pool_status(request.pool_id, 112).unwrap().unwrap();
    assert!(paused.paused && !paused.halted && !paused.covered && paused.collateral_verified);
    // The next clean check lifts the pause by itself. It is made a block
    // later, and the pool must still count as verified: the registration
    // commits to the reference recorded when the pool was opened.
    let mut a_block_later = good.clone();
    a_block_later.snapshot.tip_height = 1_001;
    a_block_later.snapshot.tip_hash = [10; 32];
    a_block_later.entries[0].1.as_mut().unwrap().confirmations = 7;
    verifier(a_block_later.clone(), a_block_later, registry.clone())
        .revalidate_active_pool(&request)
        .unwrap();
    assert!(
        registry
            .pool_pause(request.chain_genesis_hash, request.pool_id)
            .unwrap()
            .is_none()
    );
    let open = store.pool_status(request.pool_id, 112).unwrap().unwrap();
    assert!(!open.paused && open.covered);
    store.submit_intent(&intent(65, 66), 112).unwrap();

    // A finding is different: the collateral is gone, and the halt stays.
    let mut spent = good.clone();
    spent.entries[0].1 = None;
    let monitor = verifier(spent, good, registry.clone());
    assert_eq!(
        monitor.revalidate_active_pool(&request),
        Err(BitcoinVerificationError::MissingOrSpentOutpoint)
    );
    assert!(matches!(
        store.submit_intent(&intent(63, 64), 111),
        Err(SequencerStoreError::PoolHalted)
    ));
    assert!(matches!(
        store.commit_next_block(request.pool_id, 120, 120, &sequencer_secret),
        Err(SequencerStoreError::PoolHalted)
    ));
    // A clean answer afterwards does not reopen a halted pool.
    assert_eq!(
        core_verifier.revalidate_active_pool(&request),
        Err(BitcoinVerificationError::PoolHalted)
    );
    drop(store);
    drop(registry);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("sqlite3-wal"));
    let _ = std::fs::remove_file(path.with_extension("sqlite3-shm"));
}

#[test]
fn six_confirmations_is_a_minimum_and_registry_conflicts_reject_the_pool() {
    let request = request();
    let core = mock_core(&request);
    let registry = Arc::new(SqliteOutpointRegistry::in_memory().unwrap());
    let good_verifier = verifier(core.clone(), core.clone(), registry.clone());
    good_verifier.verify_pool_collateral(&request).unwrap();

    let mut second_pool = request.clone();
    second_pool.pool_id = [12; 32];
    let second_verifier = verifier(mock_core(&second_pool), mock_core(&second_pool), registry);
    assert_eq!(
        second_verifier.verify_pool_collateral(&second_pool),
        Err(BitcoinVerificationError::DuplicateOutpoint)
    );

    let mut invalid = request;
    invalid.minimum_confirmations = 5;
    assert_eq!(
        verifier(
            mock_core(&invalid),
            mock_core(&invalid),
            Arc::new(SqliteOutpointRegistry::in_memory().unwrap()),
        )
        .verify_pool_collateral(&invalid),
        Err(BitcoinVerificationError::InvalidRequest)
    );
}

#[test]
fn rpc_client_refuses_non_loopback_endpoints() {
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 8332);
    assert!(BitcoinCoreClient::new(remote, "/", "user", "secret").is_err());
}

fn decode_hex(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).unwrap();
            u8::from_str_radix(text, 16).unwrap()
        })
        .collect()
}

/// Register `payer_secret`'s key as a payer, admitted by the sequencer key.
fn admit_payer(
    store: &SqliteSequencerStore,
    chain_genesis_hash: [u8; 32],
    payer_secret: &SecretKey,
    sequencer_secret: &SecretKey,
) {
    let key = |secret: &SecretKey| {
        XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), secret))
            .0
            .serialize()
    };
    let registration = SignedPayerRegistrationV1::sign(
        PayerRegistrationV1 {
            chain_genesis_hash,
            payer_key: key(payer_secret),
            registrar_key: key(sequencer_secret),
            identity_commitment: [0x1d; 32],
            affiliated_provider_key: [0; 32],
            registered_at: 1,
            valid_until: 86_401,
        },
        payer_secret,
        sequencer_secret,
    )
    .unwrap();
    store.register_payer(&registration, 1).unwrap();
}

/// A node that answers the fee-gauge call with fixed block medians.
struct FeeCore {
    inner: MockCore,
    medians: Result<Vec<u64>, BitcoinVerificationError>,
}

impl BitcoinCoreRpc for FeeCore {
    fn genesis_hash(&self) -> Result<[u8; 32], BitcoinVerificationError> {
        self.inner.genesis_hash()
    }

    fn chain_snapshot(&self) -> Result<CoreChainSnapshot, BitcoinVerificationError> {
        self.inner.chain_snapshot()
    }

    fn get_txout(
        &self,
        outpoint: PoolOutPointV1,
    ) -> Result<Option<CoreUtxo>, BitcoinVerificationError> {
        self.inner.get_txout(outpoint)
    }

    fn recent_median_feerates(
        &self,
        _blocks: u32,
    ) -> Result<(u32, Vec<u64>), BitcoinVerificationError> {
        self.medians
            .clone()
            .map(|medians| (self.inner.snapshot.tip_height, medians))
    }
}

fn fee_verifier(
    first: Result<Vec<u64>, BitcoinVerificationError>,
    second: Result<Vec<u64>, BitcoinVerificationError>,
) -> BitcoinCoreQuorumVerifier {
    let request = request();
    BitcoinCoreQuorumVerifier::new(
        Arc::new(FeeCore {
            inner: mock_core(&request),
            medians: first,
        }),
        [1; 32],
        Arc::new(FeeCore {
            inner: mock_core(&request),
            medians: second,
        }),
        [2; 32],
        Arc::new(SqliteOutpointRegistry::in_memory().unwrap()),
    )
    .unwrap()
}

#[test]
fn fee_gauge_reading_needs_both_nodes_and_takes_the_higher_feerate() {
    // The highest block median either node saw is the reading.
    let reading = fee_verifier(Ok(vec![3, 12, 7, 5, 4, 6]), Ok(vec![3, 12, 7, 5, 4, 19]))
        .observe_feerate()
        .unwrap();
    assert_eq!(reading.feerate_sat_per_vb, 19);
    assert_eq!(reading.tip_height, 1_000);

    // Empty blocks report a zero median; the reading never goes below 1.
    let quiet = fee_verifier(Ok(vec![0; 6]), Ok(vec![0; 6]))
        .observe_feerate()
        .unwrap();
    assert_eq!(quiet.feerate_sat_per_vb, 1);

    // One node failing, or answering with nothing, gives no reading at all.
    assert_eq!(
        fee_verifier(Ok(vec![5; 6]), Err(BitcoinVerificationError::Unavailable)).observe_feerate(),
        Err(BitcoinVerificationError::Unavailable)
    );
    assert_eq!(
        fee_verifier(Ok(vec![]), Ok(vec![5; 6])).observe_feerate(),
        Err(BitcoinVerificationError::Unavailable)
    );
    // A node without block statistics uses the trait default: unavailable.
    let request = request();
    let plain = verifier(
        mock_core(&request),
        mock_core(&request),
        Arc::new(SqliteOutpointRegistry::in_memory().unwrap()),
    );
    assert_eq!(
        plain.observe_feerate(),
        Err(BitcoinVerificationError::Unavailable)
    );
}

/// A request and matching node for a pool with this many key holders, in the
/// given state, holding `value_sats`.
fn staged(
    key_holders: u8,
    state: CollateralState,
    value_sats: u64,
) -> (PoolCollateralRequest, MockCore) {
    let profile = Block7KeyProfileV1 {
        committee_keys: (1..=key_holders).map(key).collect(),
        ..profile()
    };
    let validated = profile.clone().validate().unwrap();
    let descriptors = build_block7_state_descriptors_v1(&validated, tweaks()).unwrap();
    let request = PoolCollateralRequest {
        collateral_policy_hash: match state {
            CollateralState::C => descriptors.c.descriptor_hash,
            CollateralState::E => descriptors.e.descriptor_hash,
            CollateralState::F => descriptors.f.descriptor_hash,
        },
        key_profile: profile,
        state,
        ..request()
    };
    let mut core = mock_core(&request);
    core.entries[0].1.as_mut().unwrap().value_sats = value_sats;
    (request, core)
}

fn verify_staged(
    key_holders: u8,
    state: CollateralState,
    value_sats: u64,
) -> Result<u64, BitcoinVerificationError> {
    let (request, core) = staged(key_holders, state, value_sats);
    verifier(
        core.clone(),
        core,
        Arc::new(SqliteOutpointRegistry::in_memory().unwrap()),
    )
    .verify_pool_collateral(&request)
    .map(|verified| verified.collateral_sats)
}

#[test]
fn an_active_pool_must_hold_what_its_committee_stage_allows() {
    let outside = Err(BitcoinVerificationError::CollateralOutsideStageLimits);
    // Stage one, three key holders: exactly 1,000,000 sats.
    assert_eq!(
        verify_staged(3, CollateralState::C, 1_000_000),
        Ok(1_000_000)
    );
    assert_eq!(verify_staged(3, CollateralState::C, 999_999), outside);
    assert_eq!(verify_staged(3, CollateralState::C, 1_000_001), outside);
    assert_eq!(verify_staged(3, CollateralState::C, 2_000_000), outside);
    // Stage two, five key holders: exactly 2,000,000 sats.
    assert_eq!(
        verify_staged(5, CollateralState::C, 2_000_000),
        Ok(2_000_000)
    );
    assert_eq!(verify_staged(5, CollateralState::C, 1_000_000), outside);
    assert_eq!(verify_staged(5, CollateralState::C, 5_000_000), outside);
    // Stage three, nine key holders: at least 2,000,000 sats, no maximum.
    assert_eq!(verify_staged(9, CollateralState::C, 1_999_999), outside);
    assert_eq!(
        verify_staged(9, CollateralState::C, 500_000_000),
        Ok(500_000_000)
    );
    // A pool that is exiting or frozen is winding down and is not held to it.
    assert_eq!(verify_staged(3, CollateralState::E, 400_000), Ok(400_000));
    assert_eq!(verify_staged(9, CollateralState::F, 400_000), Ok(400_000));
}

#[test]
fn a_refused_stage_reserves_nothing_and_a_stage_cannot_be_claimed_by_key_count_alone() {
    // An oversized stage-one pool is refused before its outpoint is reserved,
    // so the same outpoint can still be registered correctly afterwards.
    let (request, mut core) = staged(3, CollateralState::C, 3_000_000);
    let registry = Arc::new(SqliteOutpointRegistry::in_memory().unwrap());
    assert_eq!(
        verifier(core.clone(), core.clone(), registry.clone()).verify_pool_collateral(&request),
        Err(BitcoinVerificationError::CollateralOutsideStageLimits)
    );
    assert!(
        !registry
            .pool_has_registered_outpoints(request.chain_genesis_hash, request.pool_id)
            .unwrap()
    );
    core.entries[0].1.as_mut().unwrap().value_sats = 1_000_000;
    verifier(core.clone(), core, registry)
        .verify_pool_collateral(&request)
        .unwrap();

    // Collateral sitting at the nine-key address cannot be presented as a
    // three-key pool: the rebuilt script does not match.
    let (nine_request, nine_core) = staged(9, CollateralState::C, 1_000_000);
    let (three_request, _) = staged(3, CollateralState::C, 1_000_000);
    assert_ne!(
        nine_request.collateral_policy_hash,
        three_request.collateral_policy_hash
    );
    assert_eq!(
        verifier(
            nine_core.clone(),
            nine_core,
            Arc::new(SqliteOutpointRegistry::in_memory().unwrap()),
        )
        .verify_pool_collateral(&three_request),
        Err(BitcoinVerificationError::ScriptDoesNotMatchPolicy)
    );
}

fn seeded_secret(seed: u8) -> SecretKey {
    let mut bytes = [0; 32];
    bytes[31] = seed;
    SecretKey::from_slice(&bytes).unwrap()
}

/// Admit the pool's provider (seed 10) and nine other providers (seeds 31 to
/// 39), and return a seat for each of the nine committee keys (seeds 1 to 9).
fn full_committee_seats(
    store: &SqliteSequencerStore,
    request: &PoolCollateralRequest,
    sequencer_secret: &SecretKey,
) -> Vec<absl_protocol::committee_seat::SignedCommitteeSeatV1> {
    use absl_protocol::committee_seat::{
        CommitteeSeatV1, ProviderAdmissionV1, SeatHolderClass, SignedCommitteeSeatV1,
        SignedProviderAdmissionV1,
    };
    let registrar_key = XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(
        &Secp256k1::new(),
        sequencer_secret,
    ))
    .0
    .serialize();
    for seed in std::iter::once(10).chain(31..=39) {
        store
            .admit_provider(
                &SignedProviderAdmissionV1::sign(
                    ProviderAdmissionV1 {
                        chain_genesis_hash: request.chain_genesis_hash,
                        provider_key: key(seed),
                        registrar_key,
                        identity_commitment: [0x1d; 32],
                        registered_at: 1,
                        valid_until: 86_401,
                    },
                    &seeded_secret(seed),
                    sequencer_secret,
                )
                .unwrap(),
                100,
            )
            .unwrap();
    }
    (1..=9)
        .map(|committee_seed| {
            SignedCommitteeSeatV1::sign(
                CommitteeSeatV1 {
                    chain_genesis_hash: request.chain_genesis_hash,
                    pool_provider_key: request.provider_key,
                    operator_key: key(30 + committee_seed),
                    committee_key: key(committee_seed),
                    class: SeatHolderClass::Provider,
                    issued_at: 90,
                },
                &seeded_secret(30 + committee_seed),
                &seeded_secret(committee_seed),
            )
            .unwrap()
        })
        .collect()
}
