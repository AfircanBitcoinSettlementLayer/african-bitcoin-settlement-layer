//! Opening a pool under the staged committee rules, and the judging draw.
//!
//! Seeds: committee keys 1.., pool provider 10, backup 11, sequencer 21,
//! disputing payer 22, provider operators 31.., wallet operators 51...

use std::sync::Arc;

use absl_adapters::{
    bitcoin::{
        BitcoinCollateralVerifier, BitcoinVerificationError, CollateralState,
        PoolCollateralRequest, SqliteOutpointRegistry,
    },
    bitcoin_core::{BitcoinCoreQuorumVerifier, BitcoinCoreRpc, CoreChainSnapshot, CoreUtxo},
    bitcoin_descriptor::build_block7_state_descriptors_v1,
    bitcoin_script::{BLOCK7_POLICY_VERSION_V1, Block7KeyProfileV1},
    sequencer::{
        CommitteeRuleError, CommitteeStage, JudgeStep, SequencerStoreError, SqliteSequencerStore,
        WORKING_JUDGE_ANSWER_WINDOW_SECONDS, WORKING_OUTSIDE_JUDGES_PER_CASE,
    },
};
use absl_protocol::{
    committee_seat::{
        CommitteeSeatV1, ProviderAdmissionV1, SeatHolderClass, SignedCommitteeSeatV1,
        SignedProviderAdmissionV1,
    },
    order_intent::{OrderIntentV1, SignedOrderIntentV1},
    payer_registration::{PayerRegistrationV1, SignedPayerRegistrationV1},
    pool_lifecycle::{PoolOrderActionKind, PoolOrderActionV1},
    pool_registration::{PoolOutPointV1, PoolRegistrationV1, SignedPoolRegistrationV1},
};
use miniscript::bitcoin::Network;
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

const CHAIN: [u8; 32] = [7; 32];
const SEQUENCER: u8 = 21;
const PAYER: u8 = 22;

fn secret(seed: u8) -> SecretKey {
    let mut bytes = [0; 32];
    bytes[31] = seed;
    SecretKey::from_slice(&bytes).unwrap()
}

fn key(seed: u8) -> [u8; 32] {
    XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), &secret(seed)))
        .0
        .serialize()
}

#[derive(Clone)]
struct MockCore {
    utxo: CoreUtxo,
}

impl BitcoinCoreRpc for MockCore {
    fn genesis_hash(&self) -> Result<[u8; 32], BitcoinVerificationError> {
        Ok(CHAIN)
    }

    fn chain_snapshot(&self) -> Result<CoreChainSnapshot, BitcoinVerificationError> {
        Ok(CoreChainSnapshot {
            chain: "signet".to_owned(),
            tip_height: 1_000,
            tip_hash: [9; 32],
        })
    }

    fn get_txout(
        &self,
        _outpoint: PoolOutPointV1,
    ) -> Result<Option<CoreUtxo>, BitcoinVerificationError> {
        Ok(Some(self.utxo.clone()))
    }
}

fn decode_hex(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// A request for the pool of provider 10 with `key_holders` committee keys.
fn request(key_holders: u8) -> (PoolCollateralRequest, Vec<u8>) {
    let profile = Block7KeyProfileV1 {
        policy_version: BLOCK7_POLICY_VERSION_V1,
        network: Network::Signet,
        provider_key: key(10),
        backup_key: key(11),
        committee_keys: (1..=key_holders).map(key).collect(),
    };
    let mut tweaks = [[0; 32]; 3];
    tweaks[0][31] = 1;
    tweaks[1][31] = 2;
    tweaks[2][31] = 3;
    let descriptors =
        build_block7_state_descriptors_v1(&profile.clone().validate().unwrap(), tweaks).unwrap();
    let outpoints = vec![PoolOutPointV1 {
        txid: [42; 32],
        vout: 1,
    }];
    let request = PoolCollateralRequest {
        chain_genesis_hash: CHAIN,
        pool_id: PoolRegistrationV1::derive_pool_id(
            &CHAIN,
            &profile.provider_key,
            &descriptors.c.descriptor_hash,
            &PoolRegistrationV1::outpoint_set_commitment(&outpoints).unwrap(),
        ),
        provider_key: profile.provider_key,
        collateral_policy_hash: descriptors.c.descriptor_hash,
        key_profile: profile,
        nums_tweaks: tweaks,
        state: CollateralState::C,
        outpoints,
        minimum_confirmations: 6,
    };
    (request, decode_hex(&descriptors.c.script_pubkey_hex))
}

struct Fixture {
    store: SqliteSequencerStore,
    registry: Arc<SqliteOutpointRegistry>,
    path: std::path::PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "absl-committee-{name}-{}.sqlite3",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        Self {
            store: SqliteSequencerStore::open(&path, key(SEQUENCER)).unwrap(),
            registry: Arc::new(SqliteOutpointRegistry::open(&path).unwrap()),
            path,
        }
    }

    fn admit_provider(&self, seed: u8) {
        self.store
            .admit_provider(
                &SignedProviderAdmissionV1::sign(
                    ProviderAdmissionV1 {
                        chain_genesis_hash: CHAIN,
                        provider_key: key(seed),
                        registrar_key: key(SEQUENCER),
                        identity_commitment: [0x1d; 32],
                        registered_at: 1,
                        valid_until: 86_401,
                    },
                    &secret(seed),
                    &secret(SEQUENCER),
                )
                .unwrap(),
                100,
            )
            .unwrap();
    }

    fn register_payer(&self, seed: u8) {
        self.store
            .register_payer(
                &SignedPayerRegistrationV1::sign(
                    PayerRegistrationV1 {
                        chain_genesis_hash: CHAIN,
                        payer_key: key(seed),
                        registrar_key: key(SEQUENCER),
                        identity_commitment: [0x1d; 32],
                        affiliated_provider_key: [0; 32],
                        registered_at: 1,
                        valid_until: 86_401,
                    },
                    &secret(seed),
                    &secret(SEQUENCER),
                )
                .unwrap(),
                1,
            )
            .unwrap();
    }

    /// Try to open provider 10's pool with these seats and this collateral.
    fn open_pool(
        &self,
        key_holders: u8,
        collateral_sats: u64,
        seats: &[SignedCommitteeSeatV1],
    ) -> Result<[u8; 32], SequencerStoreError> {
        let (request, script_pubkey) = request(key_holders);
        let core = MockCore {
            utxo: CoreUtxo {
                value_sats: collateral_sats,
                confirmations: 6,
                script_pubkey,
                coinbase: false,
            },
        };
        let verifier = BitcoinCoreQuorumVerifier::new(
            Arc::new(core.clone()),
            [1; 32],
            Arc::new(core),
            [2; 32],
            self.registry.clone(),
        )
        .unwrap();
        self.store
            .verify_and_register_pool(
                &request,
                0,
                collateral_sats / 2,
                1,
                [0; 32],
                seats,
                100,
                &verifier,
                &secret(SEQUENCER),
            )
            .map(|_| request.pool_id)
    }

    /// Payer 22 opens an order of 1,000 sats at `at`, the block accepts it,
    /// the provider stays silent, and the payer appeals. Returns when the
    /// appeal was recorded.
    fn appealed_order(&self, pool_id: [u8; 32], order: u8, at: u64) -> u64 {
        let intent = SignedOrderIntentV1::sign(
            OrderIntentV1 {
                chain_genesis_hash: CHAIN,
                pool_id,
                order_id: [order; 32],
                sats_amount: 1_000,
                refund_commitment: [5; 32],
                wallet_nonce: [order.wrapping_add(100); 32],
            },
            at,
            at + 120,
            &secret(PAYER),
        )
        .unwrap();
        let receipt = self.store.submit_intent(&intent, at + 10).unwrap();
        let block = self
            .store
            .commit_next_block(pool_id, at + 20, at + 20, &secret(SEQUENCER))
            .unwrap()
            .unwrap();
        let appeal = PoolOrderActionV1::sign(
            CHAIN,
            pool_id,
            block.block.sequence,
            receipt.queue_sequence,
            [order; 32],
            1_000,
            intent.request_commitment().unwrap(),
            PoolOrderActionKind::Appeal,
            &secret(PAYER),
        )
        .unwrap();
        let appealed_at = at + 20 + 60 + 45 * 60 + 10;
        self.store
            .append_order_action(&appeal, appealed_at, &secret(SEQUENCER))
            .unwrap();
        appealed_at
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(self.path.with_extension("sqlite3-wal"));
        let _ = std::fs::remove_file(self.path.with_extension("sqlite3-shm"));
    }
}

fn seat(operator: u8, committee: u8, class: SeatHolderClass) -> SignedCommitteeSeatV1 {
    SignedCommitteeSeatV1::sign(
        CommitteeSeatV1 {
            chain_genesis_hash: CHAIN,
            pool_provider_key: key(10),
            operator_key: key(operator),
            committee_key: key(committee),
            class,
            issued_at: 90,
        },
        &secret(operator),
        &secret(committee),
    )
    .unwrap()
}

fn provider_seats(count: u8) -> Vec<SignedCommitteeSeatV1> {
    (1..=count)
        .map(|index| seat(30 + index, index, SeatHolderClass::Provider))
        .collect()
}

#[test]
fn a_pool_opens_only_with_an_admitted_provider_a_big_enough_network_and_true_seats() {
    let fixture = Fixture::new("opening");
    let rule = |error| Err::<[u8; 32], _>(SequencerStoreError::CommitteeRule(error));
    let refused = |result: Result<[u8; 32], SequencerStoreError>| format!("{result:?}");

    // The pool's own provider is not admitted yet.
    assert!(matches!(
        fixture.open_pool(3, 1_000_000, &provider_seats(3)),
        Err(SequencerStoreError::ProviderNotAdmitted)
    ));
    // Three providers are not a network: stage one needs four.
    for seed in [10, 31, 32] {
        fixture.admit_provider(seed);
    }
    assert_eq!(
        fixture.store.admitted_provider_count(CHAIN, 100).unwrap(),
        3
    );
    assert_eq!(
        refused(fixture.open_pool(3, 1_000_000, &provider_seats(3))),
        refused(rule(CommitteeRuleError::TooFewProviders))
    );
    // A fourth provider joins, so the network is big enough. But the third
    // seat is claimed for a provider that was never admitted.
    fixture.admit_provider(34);
    assert!(matches!(
        fixture.open_pool(3, 1_000_000, &provider_seats(3)),
        Err(SequencerStoreError::ProviderNotAdmitted)
    ));
    fixture.admit_provider(33);

    // A committee key with no seat.
    assert_eq!(
        refused(fixture.open_pool(3, 1_000_000, &provider_seats(2))),
        refused(rule(CommitteeRuleError::WrongSeatCount))
    );
    // A seat for a key that is not in the collateral script.
    let mut stray = provider_seats(2);
    stray.push(seat(33, 9, SeatHolderClass::Provider));
    assert!(matches!(
        fixture.open_pool(3, 1_000_000, &stray),
        Err(SequencerStoreError::InvalidCommitteeSeat)
    ));
    // One operator holding two of the three keys.
    let mut doubled = provider_seats(2);
    doubled.push(seat(31, 3, SeatHolderClass::Provider));
    assert_eq!(
        refused(fixture.open_pool(3, 1_000_000, &doubled)),
        refused(rule(CommitteeRuleError::OperatorHoldsTwoSeats))
    );
    // A wallet seat for a business that is not a registered payer.
    let mut wallet = provider_seats(2);
    wallet.push(seat(51, 3, SeatHolderClass::Wallet));
    assert!(matches!(
        fixture.open_pool(3, 1_000_000, &wallet),
        Err(SequencerStoreError::PayerNotRegistered)
    ));
    // Two wallet seats at stage one would let wallets block alone.
    fixture.register_payer(51);
    fixture.register_payer(52);
    let two_wallets = vec![
        seat(31, 1, SeatHolderClass::Provider),
        seat(51, 2, SeatHolderClass::Wallet),
        seat(52, 3, SeatHolderClass::Wallet),
    ];
    assert_eq!(
        refused(fixture.open_pool(3, 1_000_000, &two_wallets)),
        refused(rule(CommitteeRuleError::TooManyWalletSeats))
    );
    // True seats, but the pool is the wrong size for stage one.
    assert!(matches!(
        fixture.open_pool(3, 2_000_000, &wallet),
        Err(SequencerStoreError::BitcoinVerification(
            BitcoinVerificationError::CollateralOutsideStageLimits
        ))
    ));

    // Two providers and one wallet, exactly 1,000,000 sats: the pool opens.
    let pool_id = fixture.open_pool(3, 1_000_000, &wallet).unwrap();
    assert_eq!(fixture.store.committee_seats(pool_id).unwrap().len(), 3);
    let status = fixture.store.pool_status(pool_id, 100).unwrap().unwrap();
    assert_eq!(status.committee_stage, Some(CommitteeStage::One));
    assert_eq!(status.collateral_sats, 1_000_000);
}

#[test]
fn at_stage_one_the_key_holders_judge_and_a_silent_committee_is_reported() {
    let fixture = Fixture::new("stage-one-judging");
    for seed in [10, 31, 32, 33] {
        fixture.admit_provider(seed);
    }
    fixture.register_payer(PAYER);
    // Plenty of other payers exist; at stage one they are still not asked.
    for seed in 51..=58 {
        fixture.register_payer(seed);
    }
    let pool_id = fixture.open_pool(3, 1_000_000, &provider_seats(3)).unwrap();

    // Nothing to judge until an order is under appeal.
    assert!(matches!(
        fixture.store.open_judging(pool_id, [99; 32], [1; 32], 200),
        Err(SequencerStoreError::OrderNotAccepted)
    ));
    let appealed_at = fixture.appealed_order(pool_id, 61, 100);
    let opened = appealed_at + 100;
    let draw = fixture
        .store
        .open_judging(pool_id, [61; 32], [1; 32], opened)
        .unwrap();
    assert_eq!(draw.step, JudgeStep::KeyHolders);
    let mut judges: Vec<[u8; 32]> = draw.judges.iter().map(|(judge, _)| *judge).collect();
    judges.sort_unstable();
    let mut holders = vec![key(31), key(32), key(33)];
    holders.sort_unstable();
    assert_eq!(judges, holders);
    assert_eq!(draw.deadline, opened + WORKING_JUDGE_ANSWER_WINDOW_SECONDS);
    assert!(matches!(
        fixture
            .store
            .open_judging(pool_id, [61; 32], [1; 32], opened),
        Err(SequencerStoreError::JudgingAlreadyOpen)
    ));

    // If the key holders never answer there is nobody further to ask. The
    // case is reported as stalled every time, never dropped.
    for _ in 0..2 {
        assert!(matches!(
            fixture
                .store
                .advance_judging(pool_id, [61; 32], draw.deadline + 1),
            Err(SequencerStoreError::JudgingStalled)
        ));
    }
    assert_eq!(
        fixture
            .store
            .advance_all_due_judging(draw.deadline + 1)
            .unwrap(),
        (0, 1)
    );
    // Key holders are providers, not payers: no duty count is kept for them.
    assert_eq!(fixture.store.missed_judging_draws(key(31)).unwrap(), 0);
}

/// A stage-two pool: provider 10, key holders are providers 31 to 34 and
/// wallet 51, and payer 22 is registered.
fn stage_two(name: &str) -> (Fixture, [u8; 32]) {
    let fixture = Fixture::new(name);
    for seed in [10, 31, 32, 33, 34, 35] {
        fixture.admit_provider(seed);
    }
    fixture.register_payer(PAYER);
    fixture.register_payer(51);
    let mut seats = provider_seats(4);
    seats.push(seat(51, 5, SeatHolderClass::Wallet));
    let pool_id = fixture.open_pool(5, 2_000_000, &seats).unwrap();
    assert_eq!(
        fixture
            .store
            .pool_status(pool_id, 100)
            .unwrap()
            .unwrap()
            .committee_stage,
        Some(CommitteeStage::Two)
    );
    (fixture, pool_id)
}

#[test]
fn from_stage_two_outside_judges_are_drawn_redrawn_once_then_the_key_holders_judge() {
    let (fixture, pool_id) = stage_two("stage-two-judging");
    // Eleven other registered payers can be asked to judge.
    for seed in 52..=62 {
        fixture.register_payer(seed);
    }
    let outside: Vec<[u8; 32]> = (52..=62).map(key).collect();
    let appealed_at = fixture.appealed_order(pool_id, 61, 100);
    let opened = appealed_at + 100;

    let first = fixture
        .store
        .open_judging(pool_id, [61; 32], [1; 32], opened)
        .unwrap();
    assert_eq!(first.step, JudgeStep::OutsideJudges { attempt: 1 });
    assert_eq!(first.judges.len(), WORKING_OUTSIDE_JUDGES_PER_CASE);
    let first_judges: Vec<[u8; 32]> = first.judges.iter().map(|(judge, _)| *judge).collect();
    for judge in &first_judges {
        // Never the payer in the dispute, the provider, or a seat holder on
        // this pool (wallet 51 holds one).
        assert!(outside.contains(judge));
    }
    assert_eq!(
        fixture.store.judging(pool_id, [61; 32]).unwrap().unwrap(),
        first
    );
    // Someone who was not drawn cannot answer, and nothing moves early.
    let not_drawn = *outside
        .iter()
        .find(|judge| !first_judges.contains(judge))
        .unwrap();
    assert!(matches!(
        fixture
            .store
            .record_judge_answer(pool_id, [61; 32], not_drawn, opened + 10),
        Err(SequencerStoreError::NotADrawnJudge)
    ));
    assert!(
        fixture
            .store
            .advance_judging(pool_id, [61; 32], first.deadline)
            .unwrap()
            .is_none()
    );

    // Nobody answers: each drawn judge has one missed draw, and a second,
    // different group is drawn.
    let second = fixture
        .store
        .advance_judging(pool_id, [61; 32], first.deadline + 1)
        .unwrap()
        .unwrap();
    assert_eq!(second.step, JudgeStep::OutsideJudges { attempt: 2 });
    assert_eq!(second.round, 2);
    for (judge, _) in &second.judges {
        assert!(outside.contains(judge) && !first_judges.contains(judge));
    }
    for judge in &first_judges {
        assert_eq!(fixture.store.missed_judging_draws(*judge).unwrap(), 1);
    }
    // An answer after the first group's time has passed is not accepted.
    assert!(matches!(
        fixture
            .store
            .record_judge_answer(pool_id, [61; 32], first_judges[0], first.deadline + 2),
        Err(SequencerStoreError::NotADrawnJudge)
    ));

    // Nobody answers again: the pool's key holders judge.
    let fallback = fixture
        .store
        .advance_judging(pool_id, [61; 32], second.deadline + 1)
        .unwrap()
        .unwrap();
    assert_eq!(fallback.step, JudgeStep::KeyHolders);
    assert_eq!(fallback.round, 3);
    let mut holders: Vec<[u8; 32]> = fallback.judges.iter().map(|(judge, _)| *judge).collect();
    holders.sort_unstable();
    let mut expected = vec![key(31), key(32), key(33), key(34), key(51)];
    expected.sort_unstable();
    assert_eq!(holders, expected);

    // A key holder answers in time, so the case is not stalled.
    fixture
        .store
        .record_judge_answer(pool_id, [61; 32], key(31), fallback.opened_at + 60)
        .unwrap();
    assert!(
        fixture
            .store
            .advance_judging(pool_id, [61; 32], fallback.deadline + 1)
            .unwrap()
            .is_none()
    );
}

#[test]
fn the_draw_is_fixed_by_its_entropy_and_falls_back_at_once_when_judges_are_too_few() {
    // Four other payers: one short of the five a case needs.
    let (fixture, pool_id) = stage_two("too-few-judges");
    for seed in 52..=55 {
        fixture.register_payer(seed);
    }
    let appealed_at = fixture.appealed_order(pool_id, 61, 100);
    let draw = fixture
        .store
        .open_judging(pool_id, [61; 32], [1; 32], appealed_at + 100)
        .unwrap();
    assert_eq!(draw.step, JudgeStep::KeyHolders);

    // Same pool, same payers, same order, different entropy: different judges.
    let judges_for = |name: &str, entropy: [u8; 32]| {
        let (fixture, pool_id) = stage_two(name);
        for seed in 52..=75 {
            fixture.register_payer(seed);
        }
        let appealed_at = fixture.appealed_order(pool_id, 61, 100);
        fixture
            .store
            .open_judging(pool_id, [61; 32], entropy, appealed_at + 100)
            .unwrap()
            .judges
    };
    let a = judges_for("entropy-a", [1; 32]);
    assert_eq!(a, judges_for("entropy-a-again", [1; 32]));
    assert_ne!(a, judges_for("entropy-b", [2; 32]));
}

#[test]
fn a_payer_that_keeps_skipping_judging_cannot_send_new_orders_until_it_serves() {
    let (fixture, pool_id) = stage_two("duty-hold");
    // Exactly five other payers, so every case draws all of them.
    for seed in 52..=56 {
        fixture.register_payer(seed);
    }
    let intent = |payer: u8, order: u8, at: u64| {
        SignedOrderIntentV1::sign(
            OrderIntentV1 {
                chain_genesis_hash: CHAIN,
                pool_id,
                order_id: [order; 32],
                sats_amount: 1_000,
                refund_commitment: [5; 32],
                wallet_nonce: [order.wrapping_add(100); 32],
            },
            at,
            at + 120,
            &secret(payer),
        )
        .unwrap()
    };

    // Three cases open together and nobody answers any of them.
    let mut appealed_at = 0;
    for (index, order) in [61_u8, 62, 63].into_iter().enumerate() {
        appealed_at = fixture.appealed_order(pool_id, order, 100 + 200 * index as u64);
    }
    let opened = appealed_at + 100;
    for order in [61_u8, 62, 63] {
        let draw = fixture
            .store
            .open_judging(pool_id, [order; 32], [order; 32], opened)
            .unwrap();
        assert_eq!(draw.step, JudgeStep::OutsideJudges { attempt: 1 });
    }
    // Two misses are not yet enough to hold anything; check after the fact
    // that all three were needed.
    let after = opened + WORKING_JUDGE_ANSWER_WINDOW_SECONDS + 1;
    // No sixth payer exists for a redraw, so each case goes to the key holders.
    assert_eq!(
        fixture.store.advance_all_due_judging(after).unwrap(),
        (3, 0)
    );
    for order in [61_u8, 62, 63] {
        assert_eq!(
            fixture
                .store
                .judging(pool_id, [order; 32])
                .unwrap()
                .unwrap()
                .step,
            JudgeStep::KeyHolders
        );
    }
    for seed in 52..=56 {
        assert_eq!(fixture.store.missed_judging_draws(key(seed)).unwrap(), 3);
        assert!(matches!(
            fixture
                .store
                .submit_intent(&intent(seed, 80 + seed, after), after + 5),
            Err(SequencerStoreError::JudgingDutyHold)
        ));
    }
    // The payer whose cases these were skipped nothing and is not held.
    assert_eq!(fixture.store.missed_judging_draws(key(PAYER)).unwrap(), 0);

    // A fourth case draws the same five. Payer 52 answers and has served;
    // its new orders are accepted again. Payer 53 is still held.
    let appealed_at = fixture.appealed_order(pool_id, 64, after + 100);
    let draw = fixture
        .store
        .open_judging(pool_id, [64; 32], [64; 32], appealed_at + 100)
        .unwrap();
    assert_eq!(draw.step, JudgeStep::OutsideJudges { attempt: 1 });
    fixture
        .store
        .record_judge_answer(pool_id, [64; 32], key(52), draw.opened_at + 60)
        .unwrap();
    assert_eq!(fixture.store.missed_judging_draws(key(52)).unwrap(), 0);
    let now = draw.opened_at + 120;
    fixture
        .store
        .submit_intent(&intent(52, 200, now), now + 5)
        .unwrap();
    assert!(matches!(
        fixture.store.submit_intent(&intent(53, 201, now), now + 5),
        Err(SequencerStoreError::JudgingDutyHold)
    ));
}

#[test]
fn judges_are_drawn_from_a_block_mined_after_the_appeal_was_seen() {
    let (fixture, pool_id) = stage_two("block-entropy");
    for seed in 52..=62 {
        fixture.register_payer(seed);
    }
    let appealed_at = fixture.appealed_order(pool_id, 61, 100);
    let now = appealed_at + 100;
    // First sight of the appeal at height 1,000: only noted, nothing drawn,
    // because that block was already known when the payer appealed.
    assert_eq!(
        fixture
            .store
            .open_due_judging(CHAIN, 1_000, [1; 32], now)
            .unwrap(),
        0
    );
    assert!(fixture.store.judging(pool_id, [61; 32]).unwrap().is_none());
    // Same height again, or another chain: still nothing.
    assert_eq!(
        fixture
            .store
            .open_due_judging(CHAIN, 1_000, [1; 32], now + 60)
            .unwrap(),
        0
    );
    assert_eq!(
        fixture
            .store
            .open_due_judging([8; 32], 1_001, [2; 32], now + 60)
            .unwrap(),
        0
    );
    // A new block arrives: its hash draws the judges, once.
    assert_eq!(
        fixture
            .store
            .open_due_judging(CHAIN, 1_001, [2; 32], now + 120)
            .unwrap(),
        1
    );
    let draw = fixture.store.judging(pool_id, [61; 32]).unwrap().unwrap();
    assert_eq!(draw.step, JudgeStep::OutsideJudges { attempt: 1 });
    assert_eq!(draw.opened_at, now + 120);
    assert_eq!(
        fixture
            .store
            .open_due_judging(CHAIN, 1_002, [3; 32], now + 180)
            .unwrap(),
        0
    );
    assert_eq!(
        fixture.store.judging(pool_id, [61; 32]).unwrap().unwrap(),
        draw
    );
}

#[test]
fn a_registration_signed_elsewhere_cannot_open_a_pool_whose_seats_were_never_checked() {
    let fixture = Fixture::new("import-gate");
    for seed in [10, 31, 32, 33] {
        fixture.admit_provider(seed);
    }
    let (request, script_pubkey) = request(3);
    let core = MockCore {
        utxo: CoreUtxo {
            value_sats: 1_000_000,
            confirmations: 6,
            script_pubkey,
            coinbase: false,
        },
    };
    let verifier = BitcoinCoreQuorumVerifier::new(
        Arc::new(core.clone()),
        [1; 32],
        Arc::new(core),
        [2; 32],
        fixture.registry.clone(),
    )
    .unwrap();
    // Bitcoin verification passes and records a three-key committee.
    let verified = verifier.verify_pool_collateral(&request).unwrap();
    let registration = SignedPoolRegistrationV1::sign(
        PoolRegistrationV1 {
            chain_genesis_hash: CHAIN,
            pool_id: request.pool_id,
            provider_key: request.provider_key,
            collateral_policy_hash: request.collateral_policy_hash,
            outpoint_set_commitment: verified.outpoint_set_commitment,
            collateral_verification_ref: verified.verification_reference,
            collateral_sats: verified.collateral_sats,
            fee_reserve_sats: 0,
            aggregate_cap_sats: 500_000,
            sequencer_key: key(SEQUENCER),
            registry_sequence: 1,
            previous_registration_hash: [0; 32],
        },
        &secret(SEQUENCER),
    )
    .unwrap();
    // Importing the registration directly is refused: no seats are on record.
    assert!(matches!(
        fixture.store.register_pool(registration.clone()),
        Err(SequencerStoreError::CommitteeSeatsMissing)
    ));
    // Seats that break the rules are not stored, so it stays refused.
    let mut doubled = provider_seats(2);
    doubled.push(seat(31, 3, SeatHolderClass::Provider));
    assert!(
        fixture
            .store
            .record_committee_seats(&request, &doubled, 100)
            .is_err()
    );
    assert!(matches!(
        fixture.store.register_pool(registration.clone()),
        Err(SequencerStoreError::CommitteeSeatsMissing)
    ));
    // Once true seats are checked and stored, the same registration opens it.
    fixture
        .store
        .record_committee_seats(&request, &provider_seats(3), 100)
        .unwrap();
    fixture.store.register_pool(registration).unwrap();
}
