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
        CommitteeRuleError, CommitteeStage, EVIDENCE_WINDOW_SECONDS, EvidenceFiling,
        JUDGE_ANSWER_WINDOW_SECONDS, JudgeStep, SequencerStoreError, SqliteSequencerStore,
    },
};
use absl_protocol::{
    committee_seat::{
        CommitteeSeatV1, ProviderAdmissionV1, SeatHolderClass, SignedCommitteeSeatV1,
        SignedProviderAdmissionV1,
    },
    evidence::{
        EvidenceParty, EvidenceV1, SignedEvidenceV1, open_statement, seal_context, seal_statement,
    },
    judge_vote::{
        JudgeDecisionV1, JudgeOutcome, JudgeVoteV1, JudgingBody, SignedJudgeDecisionV1,
        SignedJudgeVoteV1,
    },
    order_intent::{OrderIntentV1, SignedOrderIntentV1},
    payer_registration::{PayerRegistrationV1, SignedPayerRegistrationV1},
    pool_lifecycle::{PoolOrderActionKind, PoolOrderActionV1},
    pool_registration::{PoolOutPointV1, PoolRegistrationV1, SignedPoolRegistrationV1},
    refund::refund_commitment,
};
use miniscript::bitcoin::Network;
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use sha2::{Digest, Sha256};

const CHAIN: [u8; 32] = [7; 32];
const SEQUENCER: u8 = 21;
const PAYER: u8 = 22;
const REFUND_SALT: [u8; 32] = [6; 32];

/// The payer's refund script: a 22-byte P2WPKH-shaped script.
fn refund_script() -> Vec<u8> {
    let mut script = vec![0x00, 0x14];
    script.extend_from_slice(&[0xab; 20]);
    script
}

/// The committee key with this seed signs a refund transaction's hash.
fn sign_refund(committee_seed: u8, sighash: [u8; 32]) -> [u8; 64] {
    let secp = Secp256k1::new();
    secp.sign_schnorr_no_aux_rand(
        &secp256k1::Message::from_digest(sighash),
        &Keypair::from_secret_key(&secp, &secret(committee_seed)),
    )
    .serialize()
}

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
    /// What every output shows, unless `values` names it.
    utxo: CoreUtxo,
    /// Outputs with a value of their own.
    values: Vec<(PoolOutPointV1, u64)>,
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
        outpoint: PoolOutPointV1,
    ) -> Result<Option<CoreUtxo>, BitcoinVerificationError> {
        let mut utxo = self.utxo.clone();
        if let Some((_, value)) = self.values.iter().find(|(point, _)| *point == outpoint) {
            utxo.value_sats = *value;
        }
        Ok(Some(utxo))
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
    request_for(10, &(1..=key_holders).collect::<Vec<_>>(), 42)
}

/// A request for `provider`'s pool, guarded by the committee keys with these
/// seeds, funded as twenty notes: the outputs `txid`:0 to `txid`:19.
fn request_for(provider: u8, committee: &[u8], txid: u8) -> (PoolCollateralRequest, Vec<u8>) {
    let profile = Block7KeyProfileV1 {
        policy_version: BLOCK7_POLICY_VERSION_V1,
        network: Network::Signet,
        provider_key: key(provider),
        backup_key: key(provider + 150),
        committee_keys: committee.iter().copied().map(key).collect(),
    };
    let mut tweak = [0; 32];
    tweak[31] = 1;
    let descriptors =
        build_block7_state_descriptors_v1(&profile.clone().validate().unwrap(), tweak).unwrap();
    let outpoints: Vec<PoolOutPointV1> = (0..20)
        .map(|vout| PoolOutPointV1 {
            txid: [txid; 32],
            vout,
        })
        .collect();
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
        nums_tweak: tweak,
        state: CollateralState::C,
        outpoints,
        minimum_confirmations: 6,
    };
    (request, decode_hex(&descriptors.c.script_pubkey_hex))
}

struct Fixture {
    /// What the next order is for. 1,000 sats unless a test sets it.
    order_sats: std::cell::Cell<u64>,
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
            order_sats: std::cell::Cell::new(1_000),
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
                        valid_until: 30 * 86_400 + 1,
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
                        valid_until: 30 * 86_400 + 1,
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
        self.open_pool_for(
            10,
            &(1..=key_holders).collect::<Vec<_>>(),
            42,
            collateral_sats,
            seats,
        )
    }

    /// Try to open `provider`'s pool.
    fn open_pool_for(
        &self,
        provider: u8,
        committee: &[u8],
        txid: u8,
        collateral_sats: u64,
        seats: &[SignedCommitteeSeatV1],
    ) -> Result<[u8; 32], SequencerStoreError> {
        let (request, script_pubkey) = request_for(provider, committee, txid);
        // Twenty equal notes.
        let core = MockCore {
            utxo: CoreUtxo {
                value_sats: collateral_sats / 20,
                confirmations: 6,
                script_pubkey,
                coinbase: false,
            },
            values: Vec::new(),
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

    fn intent(&self, pool_id: [u8; 32], payer: u8, order: u8, at: u64) -> SignedOrderIntentV1 {
        SignedOrderIntentV1::sign(
            OrderIntentV1 {
                chain_genesis_hash: CHAIN,
                pool_id,
                order_id: [order; 32],
                sats_amount: self.order_sats.get(),
                refund_commitment: refund_commitment(&CHAIN, &REFUND_SALT, &refund_script())
                    .unwrap(),
                wallet_nonce: [order.wrapping_add(100); 32],
            },
            at,
            at + 120,
            &secret(payer),
        )
        .unwrap()
    }

    /// Judge `judge` votes `outcome` in the order's current round.
    fn vote(
        &self,
        pool_id: [u8; 32],
        order: u8,
        judge: u8,
        outcome: JudgeOutcome,
        now: u64,
    ) -> Result<Option<SignedJudgeDecisionV1>, SequencerStoreError> {
        self.file_evidence(pool_id, order);
        let round = self
            .store
            .judging(pool_id, [order; 32])
            .unwrap()
            .map_or(1, |draw| draw.round);
        self.store.submit_judge_vote(
            &signed_vote(pool_id, order, round, judge, outcome, now),
            now,
            &secret(SEQUENCER),
        )
    }

    /// Both sides file their statement, sealed to the current round's
    /// judges, the moment the judges are drawn, so votes open at once. Does
    /// nothing when there is no draw or a side may not file.
    fn file_evidence(&self, pool_id: [u8; 32], order: u8) {
        let Some(draw) = self.store.judging(pool_id, [order; 32]).unwrap() else {
            return;
        };
        for party in [EvidenceParty::Provider, EvidenceParty::Payer] {
            let _ = self.file(pool_id, order, party, &[], draw.opened_at);
        }
    }

    /// One side files its statement at `at`, sealed to the current round's
    /// judges, or to `recipients` when given.
    fn file(
        &self,
        pool_id: [u8; 32],
        order: u8,
        party: EvidenceParty,
        recipients: &[[u8; 32]],
        at: u64,
    ) -> Result<EvidenceFiling, SequencerStoreError> {
        let draw = self
            .store
            .judging(pool_id, [order; 32])?
            .ok_or(SequencerStoreError::JudgingNotOpen)?;
        let provider_key = self
            .store
            .pool_registration(pool_id)?
            .ok_or(SequencerStoreError::UnknownPool)?
            .record
            .provider_key;
        let seed = match party {
            EvidenceParty::Provider => (1..=u8::MAX)
                .find(|seed| key(*seed) == provider_key)
                .unwrap(),
            EvidenceParty::Payer => PAYER,
        };
        let judges: Vec<[u8; 32]> = if recipients.is_empty() {
            draw.judges.iter().map(|(judge, _)| *judge).collect()
        } else {
            recipients.to_vec()
        };
        let statement = format!("statement of {seed} on order {order}").into_bytes();
        let sealed = seal_statement(
            &statement,
            &judges,
            &seal_context(&pool_id, &[order; 32], draw.round, party),
            &secret(200),
            [order; 32],
            [draw.round; 12],
        )
        .unwrap();
        let record = SignedEvidenceV1::sign(
            EvidenceV1 {
                chain_genesis_hash: CHAIN,
                pool_id,
                order_id: [order; 32],
                round: draw.round,
                party,
                party_key: key(seed),
                statement_hash: Sha256::digest(&statement).into(),
                bundle_hash: Sha256::digest(&sealed).into(),
                issued_at: at,
            },
            &secret(seed),
        )
        .unwrap();
        self.store.submit_evidence(&record, &sealed, at)
    }

    /// A vote cast without filing anything first.
    fn vote_only(
        &self,
        pool_id: [u8; 32],
        order: u8,
        judge: u8,
        outcome: JudgeOutcome,
        now: u64,
    ) -> Result<Option<SignedJudgeDecisionV1>, SequencerStoreError> {
        let round = self
            .store
            .judging(pool_id, [order; 32])
            .unwrap()
            .map_or(1, |draw| draw.round);
        self.store.submit_judge_vote(
            &signed_vote(pool_id, order, round, judge, outcome, now),
            now,
            &secret(SEQUENCER),
        )
    }

    /// Payer 22 opens an order of 1,000 sats at `at`, the block accepts it,
    /// the provider stays silent, and the payer appeals. Returns when the
    /// appeal was recorded.
    fn appealed_order(&self, pool_id: [u8; 32], order: u8, at: u64) -> u64 {
        let opened = self.open_order(pool_id, order, at);
        let appealed_at = at + 20 + 600 + 45 * 60 + 10;
        self.appeal(pool_id, order, at, opened, appealed_at);
        appealed_at
    }

    /// Payer 22 opens an order of 1,000 sats at `at` and the next block
    /// accepts it. Returns (block sequence, queue sequence).
    fn open_order(&self, pool_id: [u8; 32], order: u8, at: u64) -> (u64, u64) {
        let intent = self.intent(pool_id, PAYER, order, at);
        let receipt = self.store.submit_intent(&intent, at + 10).unwrap();
        let block = self
            .store
            .commit_next_block(pool_id, at + 20, at + 20, &secret(SEQUENCER))
            .unwrap()
            .unwrap();
        self.presign(pool_id, order, at);
        (block.block.sequence, receipt.queue_sequence)
    }

    /// The pool's provider signs the order's refund in advance at the three
    /// fee levels, with the payer's refund script, if the order was given
    /// notes.
    fn presign(&self, pool_id: [u8; 32], order: u8, at: u64) {
        if self
            .store
            .order_notes(pool_id, [order; 32])
            .unwrap()
            .is_empty()
        {
            return;
        }
        let intent = self.intent(pool_id, PAYER, order, at);
        let provider = provider_seed(&self.store, pool_id);
        let levels = self
            .store
            .refunds_to_presign(&intent, REFUND_SALT, &refund_script())
            .unwrap();
        let signatures: Vec<Vec<[u8; 64]>> = levels
            .iter()
            .map(|level| {
                level
                    .sighashes
                    .iter()
                    .map(|sighash| sign_refund(provider, *sighash))
                    .collect()
            })
            .collect();
        self.store
            .presign_refunds(&intent, REFUND_SALT, &refund_script(), &signatures)
            .unwrap();
    }

    /// Payer 22 appeals an order it opened at `at`, the provider having
    /// stayed silent.
    fn appeal(
        &self,
        pool_id: [u8; 32],
        order: u8,
        at: u64,
        (block_sequence, queue_sequence): (u64, u64),
        appealed_at: u64,
    ) {
        let appeal = PoolOrderActionV1::sign(
            CHAIN,
            pool_id,
            block_sequence,
            queue_sequence,
            [order; 32],
            self.order_sats.get(),
            self.intent(pool_id, PAYER, order, at)
                .request_commitment()
                .unwrap(),
            PoolOrderActionKind::Appeal,
            &secret(PAYER),
        )
        .unwrap();
        self.store
            .append_order_action(&appeal, appealed_at, &secret(SEQUENCER))
            .unwrap();
    }

    /// Two agreeing nodes that show any asked-for output as confirmed
    /// collateral of this value at this script.
    /// Two agreeing nodes that show the notes of `predecessor` that are left
    /// and output `vout` of `spend`, each with its own value.
    fn successor_verifier(
        &self,
        predecessor: [u8; 32],
        spend: &[u8],
        vout: u32,
        script_pubkey: Vec<u8>,
    ) -> BitcoinCoreQuorumVerifier {
        use miniscript::bitcoin::{Transaction, consensus::deserialize, hashes::Hash};
        let spend: Transaction = deserialize(spend).unwrap();
        let mut values: Vec<(PoolOutPointV1, u64)> = self
            .store
            .pool_notes(predecessor)
            .unwrap()
            .unwrap()
            .notes
            .iter()
            .map(|note| {
                (
                    PoolOutPointV1 {
                        txid: note.outpoint.txid.to_byte_array(),
                        vout: note.outpoint.vout,
                    },
                    note.value_sats,
                )
            })
            .collect();
        let script = spend.output[vout as usize].script_pubkey.clone();
        for (index, output) in spend.output.iter().enumerate() {
            if output.script_pubkey == script {
                values.push((
                    PoolOutPointV1 {
                        txid: spend.compute_txid().to_byte_array(),
                        vout: index as u32,
                    },
                    output.value.to_sat(),
                ));
            }
        }
        self.note_verifier(1, &values, script_pubkey)
    }

    /// Two agreeing nodes that show every asked-for output at this script,
    /// with the value `values` names for it, or `note_sats` otherwise.
    fn note_verifier(
        &self,
        note_sats: u64,
        values: &[(PoolOutPointV1, u64)],
        script_pubkey: Vec<u8>,
    ) -> BitcoinCoreQuorumVerifier {
        let core = MockCore {
            utxo: CoreUtxo {
                value_sats: note_sats,
                confirmations: 6,
                script_pubkey,
                coinbase: false,
            },
            values: values.to_vec(),
        };
        BitcoinCoreQuorumVerifier::new(
            Arc::new(core.clone()),
            [1; 32],
            Arc::new(core),
            [2; 32],
            self.registry.clone(),
        )
        .unwrap()
    }

    /// Judge order `order` for a refund with four of the five key holders,
    /// then build, fully sign and mark as paid its refund transaction, taken
    /// from the collateral described by `collateral`. Returns the signed
    /// transaction.
    fn pay_refund(
        &self,
        pool_id: [u8; 32],
        order: u8,
        opened_at: u64,
        collateral: &PoolCollateralRequest,
        now: u64,
    ) -> Vec<u8> {
        let draw = self
            .store
            .open_judging(pool_id, [order; 32], [order; 32], now)
            .unwrap();
        assert_eq!(draw.step, JudgeStep::KeyHolders);
        for judge in [31, 32, 33, 34] {
            self.vote(pool_id, order, judge, JudgeOutcome::Refund, now + 10)
                .unwrap();
        }
        self.store
            .record_refund_destination(
                &self.intent(pool_id, PAYER, order, opened_at),
                REFUND_SALT,
                &refund_script(),
            )
            .unwrap();
        // The refund the provider signed in advance at the lowest level;
        // the provider's signature is already on it.
        let _ = collateral;
        let signing = self
            .store
            .open_presigned_refund(pool_id, [order; 32], Some(1), now + 20)
            .unwrap();
        assert!(signing.provider_signed && !signing.complete);
        let mut done = None;
        for seed in [1, 2, 3, 4] {
            done = Some(
                self.store
                    .submit_refund_signature(
                        pool_id,
                        [order; 32],
                        key(seed),
                        sign_refund(seed, signing.sighash),
                    )
                    .unwrap(),
            );
        }
        let done = done.unwrap();
        assert!(
            self.store
                .record_refund_confirmed(
                    pool_id,
                    [order; 32],
                    done.txid,
                    6,
                    6,
                    now + 30,
                    &secret(SEQUENCER),
                )
                .unwrap()
        );
        done.signed_transaction.unwrap()
    }
}

/// The seed of the provider a pool was registered for.
fn provider_seed(store: &SqliteSequencerStore, pool_id: [u8; 32]) -> u8 {
    let provider_key = store
        .pool_registration(pool_id)
        .unwrap()
        .unwrap()
        .record
        .provider_key;
    (1..=u8::MAX)
        .find(|seed| key(*seed) == provider_key)
        .unwrap()
}

/// The collateral description of a pool's successor: the same provider and
/// committee, holding output `vout` of `transaction`.
fn successor_of(
    predecessor: &PoolCollateralRequest,
    transaction: &[u8],
    vout: u32,
) -> PoolCollateralRequest {
    use miniscript::bitcoin::{Transaction, consensus::deserialize, hashes::Hash};
    let transaction: Transaction = deserialize(transaction).unwrap();
    // Every note the transaction did not spend, and the one it created.
    let mut outpoints: Vec<PoolOutPointV1> = predecessor
        .outpoints
        .iter()
        .filter(|point| {
            !transaction.input.iter().any(|input| {
                input.previous_output.txid.to_byte_array() == point.txid
                    && input.previous_output.vout == point.vout
            })
        })
        .copied()
        .collect();
    // The new notes: every output at the same script as output `vout`.
    let script = transaction.output[vout as usize].script_pubkey.clone();
    for (index, output) in transaction.output.iter().enumerate() {
        if output.script_pubkey == script {
            outpoints.push(PoolOutPointV1 {
                txid: transaction.compute_txid().to_byte_array(),
                vout: index as u32,
            });
        }
    }
    PoolCollateralRequest {
        pool_id: PoolRegistrationV1::derive_pool_id(
            &predecessor.chain_genesis_hash,
            &predecessor.provider_key,
            &predecessor.collateral_policy_hash,
            &PoolRegistrationV1::outpoint_set_commitment(&outpoints).unwrap(),
        ),
        outpoints,
        ..predecessor.clone()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(self.path.with_extension("sqlite3-wal"));
        let _ = std::fs::remove_file(self.path.with_extension("sqlite3-shm"));
    }
}

fn signed_vote(
    pool_id: [u8; 32],
    order: u8,
    round: u8,
    judge: u8,
    outcome: JudgeOutcome,
    now: u64,
) -> SignedJudgeVoteV1 {
    SignedJudgeVoteV1::sign(
        JudgeVoteV1 {
            chain_genesis_hash: CHAIN,
            pool_id,
            order_id: [order; 32],
            round,
            judge_key: key(judge),
            outcome,
            reasons_commitment: [0x77; 32],
            issued_at: now,
        },
        &secret(judge),
    )
    .unwrap()
}

/// Which seeds these judge keys belong to.
fn seeds_of(judges: &[([u8; 32], Option<u64>)]) -> Vec<u8> {
    judges
        .iter()
        .map(|(judge, _)| (1..=255_u8).find(|seed| key(*seed) == *judge).unwrap())
        .collect()
}

fn seat(operator: u8, committee: u8, class: SeatHolderClass) -> SignedCommitteeSeatV1 {
    seat_for(10, operator, committee, class)
}

fn seat_for(
    pool_provider: u8,
    operator: u8,
    committee: u8,
    class: SeatHolderClass,
) -> SignedCommitteeSeatV1 {
    SignedCommitteeSeatV1::sign(
        CommitteeSeatV1 {
            chain_genesis_hash: CHAIN,
            pool_provider_key: key(pool_provider),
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

/// Stage one: provider 10's pool with key holders 31, 32 and 33, and payer 22.
fn stage_one(name: &str) -> (Fixture, [u8; 32]) {
    let fixture = Fixture::new(name);
    for seed in [10, 31, 32, 33] {
        fixture.admit_provider(seed);
    }
    fixture.register_payer(PAYER);
    let pool_id = fixture.open_pool(3, 1_000_000, &provider_seats(3)).unwrap();
    (fixture, pool_id)
}

#[test]
fn at_stage_one_two_of_the_three_key_holders_decide_a_case() {
    use JudgeOutcome::{NoRefund, Refund};
    let (fixture, pool_id) = stage_one("stage-one-decision");
    // Plenty of other payers exist; at stage one they are still not asked.
    for seed in 51..=58 {
        fixture.register_payer(seed);
    }
    // Nothing to judge until an order is under appeal.
    assert!(matches!(
        fixture.store.open_judging(pool_id, [99; 32], [1; 32], 200),
        Err(SequencerStoreError::OrderNotAccepted)
    ));
    let appealed_at = fixture.appealed_order(pool_id, 61, 100);
    let opened = appealed_at + 100;
    assert!(matches!(
        fixture.vote(pool_id, 61, 31, Refund, opened),
        Err(SequencerStoreError::JudgingNotOpen)
    ));
    let draw = fixture
        .store
        .open_judging(pool_id, [61; 32], [1; 32], opened)
        .unwrap();
    assert_eq!(draw.step, JudgeStep::KeyHolders);
    let mut judges = seeds_of(&draw.judges);
    judges.sort_unstable();
    assert_eq!(judges, vec![31, 32, 33]);
    // Twelve hours for both sides' evidence, then twelve for the judges.
    assert_eq!(
        draw.deadline,
        opened + EVIDENCE_WINDOW_SECONDS + JUDGE_ANSWER_WINDOW_SECONDS
    );
    assert!(matches!(
        fixture
            .store
            .open_judging(pool_id, [61; 32], [1; 32], opened),
        Err(SequencerStoreError::JudgingAlreadyOpen)
    ));

    // Only a drawn judge can vote, only in the open round, and only once.
    assert!(matches!(
        fixture.vote(pool_id, 61, 51, Refund, opened + 10),
        Err(SequencerStoreError::NotADrawnJudge)
    ));
    assert!(matches!(
        fixture.store.submit_judge_vote(
            &signed_vote(pool_id, 61, 2, 31, Refund, opened + 10),
            opened + 10,
            &secret(SEQUENCER)
        ),
        Err(SequencerStoreError::InvalidJudgeVote)
    ));
    assert_eq!(
        fixture.vote(pool_id, 61, 31, Refund, opened + 10).unwrap(),
        None
    );
    assert_eq!(
        fixture.vote(pool_id, 61, 31, Refund, opened + 10).unwrap(),
        None
    );
    assert!(matches!(
        fixture.vote(pool_id, 61, 31, NoRefund, opened + 20),
        Err(SequencerStoreError::JudgeVoteAlreadyCast)
    ));
    // One each way decides nothing, and no vote is shown yet.
    assert_eq!(
        fixture
            .vote(pool_id, 61, 32, NoRefund, opened + 30)
            .unwrap(),
        None
    );
    assert!(
        fixture
            .store
            .judge_decision(pool_id, [61; 32])
            .unwrap()
            .is_none()
    );
    assert!(
        fixture
            .store
            .decided_votes(pool_id, [61; 32])
            .unwrap()
            .is_empty()
    );

    // The third key holder makes it two of three for a refund.
    let decision = fixture
        .vote(pool_id, 61, 33, Refund, opened + 40)
        .unwrap()
        .unwrap();
    assert_eq!(decision.record.outcome, Refund);
    assert_eq!(decision.record.body, JudgingBody::KeyHolders);
    assert_eq!(
        (decision.record.votes_for, decision.record.panel_size),
        (2, 3)
    );
    assert_eq!(decision.record.sequencer_key, key(SEQUENCER));
    decision.verify().unwrap();
    assert_eq!(
        fixture.store.judge_decision(pool_id, [61; 32]).unwrap(),
        Some(decision.clone())
    );
    // The decision commits to all three votes, the dissent included, and
    // anyone can recount them.
    let votes = fixture.store.decided_votes(pool_id, [61; 32]).unwrap();
    assert_eq!(votes.len(), 3);
    assert_eq!(
        JudgeDecisionV1::votes_commitment_for(&votes).unwrap(),
        decision.record.votes_commitment
    );
    // A decided case takes no more votes and never stalls.
    assert!(matches!(
        fixture.vote(pool_id, 61, 32, Refund, opened + 50),
        Err(SequencerStoreError::CaseAlreadyDecided)
    ));
    assert!(
        fixture
            .store
            .advance_judging(pool_id, [61; 32], draw.deadline + 1)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        fixture
            .store
            .advance_all_due_judging(draw.deadline + 1)
            .unwrap(),
        (0, 0)
    );
}

#[test]
fn a_key_holder_that_ignores_a_case_has_its_own_pool_paused_until_it_votes() {
    use JudgeOutcome::NoRefund;
    let (fixture, pool_id) = stage_one("silent-key-holders");
    // Provider 31, a key holder of pool 10, runs its own pool. Its key
    // holders are providers 10, 32 and 33.
    let seats_31 = [
        seat_for(31, 10, 41, SeatHolderClass::Provider),
        seat_for(31, 32, 42, SeatHolderClass::Provider),
        seat_for(31, 33, 43, SeatHolderClass::Provider),
    ];
    let pool_31 = fixture
        .open_pool_for(31, &[41, 42, 43], 43, 1_000_000, &seats_31)
        .unwrap();

    let appealed_at = fixture.appealed_order(pool_id, 61, 100);
    let draw = fixture
        .store
        .open_judging(pool_id, [61; 32], [1; 32], appealed_at + 100)
        .unwrap();
    // While the key holders still have time, provider 31 trades as usual.
    let before = draw.deadline - 100;
    fixture
        .store
        .submit_intent(&fixture.intent(pool_31, PAYER, 70, before), before + 5)
        .unwrap();
    assert!(!fixture.store.has_judging_hold(key(31)).unwrap());

    // Nobody answers. The case is reported as stalled on every tick, never
    // dropped, and every silent key holder is put on hold.
    let late = draw.deadline + 1;
    for _ in 0..2 {
        assert!(matches!(
            fixture.store.advance_judging(pool_id, [61; 32], late),
            Err(SequencerStoreError::JudgingStalled)
        ));
    }
    assert_eq!(fixture.store.advance_all_due_judging(late).unwrap(), (0, 1));
    for seed in [31, 32, 33] {
        assert!(fixture.store.has_judging_hold(key(seed)).unwrap());
    }
    // Provider 31's own pool takes no new orders, and says so publicly.
    assert!(matches!(
        fixture
            .store
            .submit_intent(&fixture.intent(pool_31, PAYER, 71, late), late + 5),
        Err(SequencerStoreError::ProviderJudgingHold)
    ));
    assert!(
        fixture
            .store
            .pool_status(pool_31, late)
            .unwrap()
            .unwrap()
            .held_for_judging
    );
    // Pool 10's provider ignored nothing, so pool 10 still takes orders.
    fixture
        .store
        .submit_intent(&fixture.intent(pool_id, PAYER, 72, late), late + 5)
        .unwrap();
    assert!(
        !fixture
            .store
            .pool_status(pool_id, late)
            .unwrap()
            .unwrap()
            .held_for_judging
    );

    // Provider 31 votes, late. Its hold lifts at once; the others stay held
    // and the case is still open with one vote of three.
    assert_eq!(
        fixture.vote(pool_id, 61, 31, NoRefund, late + 60).unwrap(),
        None
    );
    assert!(!fixture.store.has_judging_hold(key(31)).unwrap());
    assert!(fixture.store.has_judging_hold(key(32)).unwrap());
    fixture
        .store
        .submit_intent(&fixture.intent(pool_31, PAYER, 71, late + 60), late + 65)
        .unwrap();
    assert!(matches!(
        fixture.store.advance_judging(pool_id, [61; 32], late + 70),
        Err(SequencerStoreError::JudgingStalled)
    ));

    // A second vote decides it. Nobody owes an answer any more, so the last
    // key holder's hold is lifted too.
    let decision = fixture
        .vote(pool_id, 61, 32, NoRefund, late + 120)
        .unwrap()
        .unwrap();
    assert_eq!(decision.record.outcome, NoRefund);
    assert_eq!(
        (decision.record.votes_for, decision.record.panel_size),
        (2, 3)
    );
    for seed in [31, 32, 33] {
        assert!(!fixture.store.has_judging_hold(key(seed)).unwrap());
    }
    assert_eq!(
        fixture.store.advance_all_due_judging(late + 200).unwrap(),
        (0, 0)
    );
    // Key holders here are providers, not payers: no missed-draw count.
    assert_eq!(fixture.store.missed_judging_draws(key(33)).unwrap(), 0);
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
fn at_stage_two_three_outside_judges_are_drawn_and_two_decide() {
    use JudgeOutcome::{NoRefund, Refund};
    let (fixture, pool_id) = stage_two("stage-two-decision");
    for seed in 52..=62 {
        fixture.register_payer(seed);
    }
    let appealed_at = fixture.appealed_order(pool_id, 61, 100);
    let opened = appealed_at + 100;
    let draw = fixture
        .store
        .open_judging(pool_id, [61; 32], [1; 32], opened)
        .unwrap();
    assert_eq!(draw.step, JudgeStep::OutsideJudges { attempt: 1 });
    let judges = seeds_of(&draw.judges);
    assert_eq!(judges.len(), 3);
    // Never the payer in the dispute, the provider, or a seat holder on this
    // pool (wallet 51 holds one).
    assert!(judges.iter().all(|seed| (52..=62).contains(seed)));
    // A key holder is not a judge in this round.
    assert!(matches!(
        fixture.vote(pool_id, 61, 31, Refund, opened + 10),
        Err(SequencerStoreError::NotADrawnJudge)
    ));

    assert_eq!(
        fixture
            .vote(pool_id, 61, judges[0], Refund, opened + 10)
            .unwrap(),
        None
    );
    assert_eq!(
        fixture
            .vote(pool_id, 61, judges[1], NoRefund, opened + 20)
            .unwrap(),
        None
    );
    let decision = fixture
        .vote(pool_id, 61, judges[2], Refund, opened + 30)
        .unwrap()
        .unwrap();
    assert_eq!(decision.record.outcome, Refund);
    assert_eq!(decision.record.body, JudgingBody::OutsideJudges);
    assert_eq!(
        (decision.record.votes_for, decision.record.panel_size),
        (2, 3)
    );
    decision.verify().unwrap();
    // Decided: no redraw, no fallback, nothing counted against anyone.
    assert!(
        fixture
            .store
            .advance_judging(pool_id, [61; 32], draw.deadline + 1)
            .unwrap()
            .is_none()
    );
    for seed in &judges {
        assert_eq!(fixture.store.missed_judging_draws(key(*seed)).unwrap(), 0);
    }
}

#[test]
fn with_no_majority_the_case_is_redrawn_once_then_goes_to_the_key_holders() {
    use JudgeOutcome::Refund;
    let (fixture, pool_id) = stage_two("stage-two-chain");
    // Eleven other registered payers can be asked to judge.
    for seed in 52..=62 {
        fixture.register_payer(seed);
    }
    let appealed_at = fixture.appealed_order(pool_id, 61, 100);
    let opened = appealed_at + 100;
    let first = fixture
        .store
        .open_judging(pool_id, [61; 32], [1; 32], opened)
        .unwrap();
    let first_judges = seeds_of(&first.judges);
    assert_eq!(
        fixture.store.judging(pool_id, [61; 32]).unwrap().unwrap(),
        first
    );
    // One judge votes; one vote of three decides nothing. Nothing moves
    // before the time has passed.
    assert_eq!(
        fixture
            .vote(pool_id, 61, first_judges[0], Refund, opened + 10)
            .unwrap(),
        None
    );
    // Both sides filed at once, so the judges' twelve hours started then.
    let first = fixture.store.judging(pool_id, [61; 32]).unwrap().unwrap();
    assert_eq!(first.deadline, opened + JUDGE_ANSWER_WINDOW_SECONDS);
    assert!(
        fixture
            .store
            .advance_judging(pool_id, [61; 32], first.deadline)
            .unwrap()
            .is_none()
    );

    // Time passes with no majority: a second, different group is drawn. The
    // two who stayed silent each have one missed draw; the one who voted has
    // none.
    let second = fixture
        .store
        .advance_judging(pool_id, [61; 32], first.deadline + 1)
        .unwrap()
        .unwrap();
    assert_eq!(second.step, JudgeStep::OutsideJudges { attempt: 2 });
    assert_eq!(second.round, 2);
    assert_eq!(
        second.deadline,
        first.deadline + 1 + EVIDENCE_WINDOW_SECONDS + JUDGE_ANSWER_WINDOW_SECONDS
    );
    let second_judges = seeds_of(&second.judges);
    assert_eq!(second_judges.len(), 3);
    assert!(
        second_judges
            .iter()
            .all(|seed| !first_judges.contains(seed))
    );
    assert_eq!(
        fixture
            .store
            .missed_judging_draws(key(first_judges[0]))
            .unwrap(),
        0
    );
    for seed in &first_judges[1..] {
        assert_eq!(fixture.store.missed_judging_draws(key(*seed)).unwrap(), 1);
    }
    // The first group's time is over: its members cannot vote any more, in
    // the old round or the new one.
    assert!(matches!(
        fixture.store.submit_judge_vote(
            &signed_vote(pool_id, 61, 1, first_judges[1], Refund, first.deadline + 2),
            first.deadline + 2,
            &secret(SEQUENCER)
        ),
        Err(SequencerStoreError::InvalidJudgeVote)
    ));
    assert!(matches!(
        fixture.vote(pool_id, 61, first_judges[1], Refund, first.deadline + 2),
        Err(SequencerStoreError::NotADrawnJudge)
    ));

    // Nobody in the second group answers: the pool's key holders judge.
    let fallback = fixture
        .store
        .advance_judging(pool_id, [61; 32], second.deadline + 1)
        .unwrap()
        .unwrap();
    assert_eq!(fallback.step, JudgeStep::KeyHolders);
    assert_eq!(fallback.round, 3);
    let mut holders = seeds_of(&fallback.judges);
    holders.sort_unstable();
    assert_eq!(holders, vec![31, 32, 33, 34, 51]);

    // One key holder votes in time; four do not. Past the deadline the four
    // are held, including the wallet, which can send no new orders.
    assert_eq!(
        fixture
            .vote(pool_id, 61, 31, Refund, fallback.opened_at + 60)
            .unwrap(),
        None
    );
    let late = fallback.deadline + 1;
    assert!(matches!(
        fixture.store.advance_judging(pool_id, [61; 32], late),
        Err(SequencerStoreError::JudgingStalled)
    ));
    assert!(!fixture.store.has_judging_hold(key(31)).unwrap());
    for seed in [32, 33, 34, 51] {
        assert!(fixture.store.has_judging_hold(key(seed)).unwrap());
    }
    assert!(matches!(
        fixture
            .store
            .submit_intent(&fixture.intent(pool_id, 51, 80, late), late + 5),
        Err(SequencerStoreError::JudgingDutyHold)
    ));
    // A refund needs four of the five, the number that must sign it. Three
    // are not enough while the other two can still vote.
    assert_eq!(
        fixture.vote(pool_id, 61, 51, Refund, late + 60).unwrap(),
        None
    );
    assert_eq!(
        fixture.vote(pool_id, 61, 33, Refund, late + 90).unwrap(),
        None
    );
    fixture
        .store
        .submit_intent(&fixture.intent(pool_id, 51, 80, late + 60), late + 65)
        .unwrap();
    let decision = fixture
        .vote(pool_id, 61, 32, Refund, late + 120)
        .unwrap()
        .unwrap();
    assert_eq!(decision.record.body, JudgingBody::KeyHolders);
    assert_eq!(decision.record.round, 3);
    assert_eq!(
        (decision.record.votes_for, decision.record.panel_size),
        (4, 5)
    );
    assert!(!fixture.store.has_judging_hold(key(34)).unwrap());
}

#[test]
fn at_stage_three_five_outside_judges_are_drawn_and_three_decide() {
    use JudgeOutcome::{NoRefund, Refund};
    let fixture = Fixture::new("stage-three");
    for seed in std::iter::once(10).chain(31..=39) {
        fixture.admit_provider(seed);
    }
    fixture.register_payer(PAYER);
    for seed in 52..=62 {
        fixture.register_payer(seed);
    }
    let pool_id = fixture.open_pool(9, 2_500_000, &provider_seats(9)).unwrap();
    assert_eq!(
        fixture
            .store
            .pool_status(pool_id, 100)
            .unwrap()
            .unwrap()
            .committee_stage,
        Some(CommitteeStage::Three)
    );
    let appealed_at = fixture.appealed_order(pool_id, 61, 100);
    let opened = appealed_at + 100;
    let draw = fixture
        .store
        .open_judging(pool_id, [61; 32], [1; 32], opened)
        .unwrap();
    assert_eq!(draw.step, JudgeStep::OutsideJudges { attempt: 1 });
    let judges = seeds_of(&draw.judges);
    assert_eq!(judges.len(), 5);
    // Two votes each way decide nothing.
    assert_eq!(
        fixture
            .vote(pool_id, 61, judges[0], NoRefund, opened + 10)
            .unwrap(),
        None
    );
    assert_eq!(
        fixture
            .vote(pool_id, 61, judges[1], Refund, opened + 20)
            .unwrap(),
        None
    );
    assert_eq!(
        fixture
            .vote(pool_id, 61, judges[2], NoRefund, opened + 30)
            .unwrap(),
        None
    );
    assert_eq!(
        fixture
            .vote(pool_id, 61, judges[3], Refund, opened + 40)
            .unwrap(),
        None
    );
    let decision = fixture
        .vote(pool_id, 61, judges[4], NoRefund, opened + 50)
        .unwrap()
        .unwrap();
    assert_eq!(decision.record.outcome, NoRefund);
    assert_eq!(
        (decision.record.votes_for, decision.record.panel_size),
        (3, 5)
    );
}

#[test]
fn the_draw_is_fixed_by_its_entropy_and_falls_back_at_once_when_judges_are_too_few() {
    // Two other payers: one short of the three a stage-two case needs.
    let (fixture, pool_id) = stage_two("too-few-judges");
    for seed in 52..=53 {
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
    // Exactly three other payers, so every case draws all of them.
    for seed in 52..=54 {
        fixture.register_payer(seed);
    }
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
    // Nobody filed evidence either, so the full 24 hours run.
    let after = opened + EVIDENCE_WINDOW_SECONDS + JUDGE_ANSWER_WINDOW_SECONDS + 1;
    // No fourth payer exists for a redraw, so each case goes to the key holders.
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
    for seed in 52..=54 {
        assert_eq!(fixture.store.missed_judging_draws(key(seed)).unwrap(), 3);
        assert!(matches!(
            fixture
                .store
                .submit_intent(&fixture.intent(pool_id, seed, 80 + seed, after), after + 5),
            Err(SequencerStoreError::JudgingDutyHold)
        ));
    }
    // The payer whose cases these were skipped nothing and is not held.
    assert_eq!(fixture.store.missed_judging_draws(key(PAYER)).unwrap(), 0);

    // A fourth case draws the same three. Payer 52 votes and has served: its
    // count is back to zero and its new orders are accepted. Payer 53 is
    // still held.
    let appealed_at = fixture.appealed_order(pool_id, 64, after + 100);
    let draw = fixture
        .store
        .open_judging(pool_id, [64; 32], [64; 32], appealed_at + 100)
        .unwrap();
    assert_eq!(draw.step, JudgeStep::OutsideJudges { attempt: 1 });
    fixture
        .vote(pool_id, 64, 52, JudgeOutcome::NoRefund, draw.opened_at + 60)
        .unwrap();
    assert_eq!(fixture.store.missed_judging_draws(key(52)).unwrap(), 0);
    let now = draw.opened_at + 120;
    fixture
        .store
        .submit_intent(&fixture.intent(pool_id, 52, 200, now), now + 5)
        .unwrap();
    assert!(matches!(
        fixture
            .store
            .submit_intent(&fixture.intent(pool_id, 53, 201, now), now + 5),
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
fn who_can_be_drawn_is_fixed_when_the_appeal_is_seen_and_anyone_can_repeat_the_draw() {
    use absl_engine::committee::draw_outside_judges;
    let (fixture, pool_id) = stage_two("published-candidates");
    for seed in 52..=57 {
        fixture.register_payer(seed);
    }
    let appealed_at = fixture.appealed_order(pool_id, 61, 100);
    let now = appealed_at + 100;
    assert!(
        fixture
            .store
            .judging_candidates(pool_id, [61; 32])
            .unwrap()
            .is_none()
    );
    // First sight of the appeal: nothing is drawn, but the list of who can
    // be drawn is fixed and readable. The payer in the dispute is not on it.
    fixture
        .store
        .open_due_judging(CHAIN, 1_000, [1; 32], now)
        .unwrap();
    let (seen, rounds) = fixture
        .store
        .judging_candidates(pool_id, [61; 32])
        .unwrap()
        .unwrap();
    assert_eq!(seen, Some(1_000));
    assert_eq!(rounds.len(), 1);
    let first_list = rounds[0].1.clone();
    assert_eq!(seeds_of_keys(&first_list), (52..=57).collect::<Vec<u8>>());

    // Payers registered after that cannot be slipped into this draw.
    for seed in 58..=60 {
        fixture.register_payer(seed);
    }
    fixture
        .store
        .open_due_judging(CHAIN, 1_001, [2; 32], now + 120)
        .unwrap();
    let draw = fixture.store.judging(pool_id, [61; 32]).unwrap().unwrap();
    let judges: Vec<[u8; 32]> = draw.judges.iter().map(|(key, _)| *key).collect();
    assert_eq!(judges.len(), 3);
    // Anyone holding the list and the block hash gets the same three.
    assert_eq!(
        draw_outside_judges(&[2; 32], &pool_id, &[61; 32], 1, &first_list, 3),
        judges
    );
    let (_, rounds) = fixture
        .store
        .judging_candidates(pool_id, [61; 32])
        .unwrap()
        .unwrap();
    assert_eq!(rounds, vec![(1, first_list.clone())]);

    // Nobody answers: the second group comes from the same first list, less
    // the three already asked. The late payers are still not on it.
    let second = fixture
        .store
        .advance_judging(pool_id, [61; 32], draw.deadline + 1)
        .unwrap()
        .unwrap();
    assert_eq!(second.step, JudgeStep::OutsideJudges { attempt: 2 });
    let (_, rounds) = fixture
        .store
        .judging_candidates(pool_id, [61; 32])
        .unwrap()
        .unwrap();
    assert_eq!(rounds.len(), 2);
    let second_list = rounds[1].1.clone();
    let mut left: Vec<[u8; 32]> = first_list
        .iter()
        .copied()
        .filter(|key| !judges.contains(key))
        .collect();
    left.sort_unstable();
    assert_eq!(second_list, left);
    let second_judges: Vec<[u8; 32]> = second.judges.iter().map(|(key, _)| *key).collect();
    assert_eq!(
        draw_outside_judges(&[2; 32], &pool_id, &[61; 32], 2, &second_list, 3),
        second_judges
    );
}

fn seeds_of_keys(keys: &[[u8; 32]]) -> Vec<u8> {
    let mut seeds: Vec<u8> = (1..=u8::MAX)
        .filter(|seed| keys.contains(&key(*seed)))
        .collect();
    seeds.sort_unstable();
    seeds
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
            value_sats: 50_000,
            confirmations: 6,
            script_pubkey,
            coinbase: false,
        },
        values: Vec::new(),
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

/// A stage-two pool with no other payers, so a case goes straight to its
/// five key holders: providers 31 to 34 and wallet 51.
fn stage_two_key_holders_judge(name: &str) -> (Fixture, [u8; 32], u64) {
    let (fixture, pool_id) = stage_two(name);
    let appealed_at = fixture.appealed_order(pool_id, 61, 100);
    let opened = appealed_at + 100;
    let draw = fixture
        .store
        .open_judging(pool_id, [61; 32], [1; 32], opened)
        .unwrap();
    assert_eq!(draw.step, JudgeStep::KeyHolders);
    (fixture, pool_id, opened)
}

#[test]
fn a_ruling_of_no_refund_closes_the_order_and_frees_its_capacity() {
    use JudgeOutcome::NoRefund;
    let (fixture, pool_id, opened) = stage_two_key_holders_judge("no-refund-closes");
    let before = fixture.store.pool_status(pool_id, opened).unwrap().unwrap();
    assert_eq!(before.open_exposure_sats, 1_000);
    assert_eq!(before.orders_appealed, 1);

    // No refund needs only the majority: nothing has to be signed.
    assert_eq!(
        fixture
            .vote(pool_id, 61, 31, NoRefund, opened + 10)
            .unwrap(),
        None
    );
    assert_eq!(
        fixture
            .vote(pool_id, 61, 32, NoRefund, opened + 20)
            .unwrap(),
        None
    );
    let decision = fixture
        .vote(pool_id, 61, 51, NoRefund, opened + 30)
        .unwrap()
        .unwrap();
    assert_eq!(decision.record.outcome, NoRefund);
    assert_eq!(
        (decision.record.votes_for, decision.record.panel_size),
        (3, 5)
    );

    // The order is closed with a signed ledger event and no longer counts as
    // exposure. It still counts as an appeal in the provider's record.
    let after = fixture
        .store
        .pool_status(pool_id, opened + 40)
        .unwrap()
        .unwrap();
    assert_eq!(after.open_exposure_sats, 0);
    assert_eq!(after.orders_appealed, 1);
    assert_eq!(after.orders_closed_without_appeal, 0);
    let events = fixture.store.order_events(pool_id, 0).unwrap();
    assert_eq!(
        events.last().unwrap().record.action.kind,
        PoolOrderActionKind::Release
    );
    // Reopening the database replays the ledger to the same state.
    let reopened = SqliteSequencerStore::open(&fixture.path, key(SEQUENCER)).unwrap();
    assert_eq!(
        reopened
            .pool_status(pool_id, opened + 40)
            .unwrap()
            .unwrap()
            .open_exposure_sats,
        0
    );
    // There is nothing to refund, so no refund transaction can be opened.
    fixture
        .store
        .record_refund_destination(
            &fixture.intent(pool_id, PAYER, 61, 100),
            REFUND_SALT,
            &refund_script(),
        )
        .unwrap();
    assert!(matches!(
        fixture.store.open_refund_signing(
            pool_id,
            &request(5).0,
            [61; 32],
            20_000,
            546,
            opened + 50
        ),
        Err(SequencerStoreError::RefundNotDecided)
    ));
}

#[test]
fn a_split_refund_goes_to_a_second_vote_and_then_binds_everyone_to_sign() {
    use JudgeOutcome::{NoRefund, Refund};
    use absl_adapters::{
        bitcoin_tx::{ClaimantPayoutV1, check_p1_refund_transaction_v1},
        sequencer::REFUND_SIGNING_WINDOW_SECONDS,
    };
    use miniscript::bitcoin::{
        OutPoint, ScriptBuf, Transaction, Txid, consensus::deserialize, hashes::Hash,
    };

    let (fixture, pool_id, opened) = stage_two_key_holders_judge("second-vote");
    // Provider 34 runs its own pool, so a hold on it can be seen.
    let seats_34 = [
        seat_for(34, 10, 41, SeatHolderClass::Provider),
        seat_for(34, 31, 42, SeatHolderClass::Provider),
        seat_for(34, 32, 43, SeatHolderClass::Provider),
        seat_for(34, 33, 44, SeatHolderClass::Provider),
        seat_for(34, 35, 45, SeatHolderClass::Provider),
    ];
    let pool_34 = fixture
        .open_pool_for(34, &[41, 42, 43, 44, 45], 43, 2_000_000, &seats_34)
        .unwrap();

    // First vote: three for a refund, two against. A majority, but a refund
    // needs four signatures and only three support it.
    for (judge, outcome) in [(31, Refund), (32, Refund), (33, Refund), (34, NoRefund)] {
        assert_eq!(
            fixture
                .vote(pool_id, 61, judge, outcome, opened + 10)
                .unwrap(),
            None
        );
        assert!(
            fixture
                .store
                .first_key_holder_votes(pool_id, [61; 32])
                .unwrap()
                .is_empty()
        );
    }
    assert_eq!(
        fixture
            .vote(pool_id, 61, 51, NoRefund, opened + 20)
            .unwrap(),
        None
    );
    assert!(
        fixture
            .store
            .judge_decision(pool_id, [61; 32])
            .unwrap()
            .is_none()
    );

    // A second vote is called. The first vote is opened to view, and all
    // five get a fresh 12 hours.
    let second = fixture.store.judging(pool_id, [61; 32]).unwrap().unwrap();
    assert_eq!(second.step, JudgeStep::KeyHoldersSecondVote);
    assert_eq!(second.round, 2);
    assert_eq!(second.deadline, opened + 20 + JUDGE_ANSWER_WINDOW_SECONDS);
    assert!(second.judges.iter().all(|(_, answered)| answered.is_none()));
    assert_eq!(
        fixture
            .store
            .first_key_holder_votes(pool_id, [61; 32])
            .unwrap()
            .len(),
        5
    );
    // A first-round vote is no longer accepted.
    assert!(matches!(
        fixture.store.submit_judge_vote(
            &signed_vote(pool_id, 61, 1, 31, Refund, opened + 30),
            opened + 30,
            &secret(SEQUENCER)
        ),
        Err(SequencerStoreError::InvalidJudgeVote)
    ));

    // Second vote: the same split. The ruling stands and binds.
    for (judge, outcome) in [(31, Refund), (32, Refund), (34, NoRefund), (51, NoRefund)] {
        assert_eq!(
            fixture
                .vote(pool_id, 61, judge, outcome, opened + 40)
                .unwrap(),
            None
        );
    }
    let decision = fixture
        .vote(pool_id, 61, 33, Refund, opened + 50)
        .unwrap()
        .unwrap();
    assert_eq!(decision.record.outcome, Refund);
    assert_eq!(decision.record.body, JudgingBody::KeyHoldersSecondVote);
    assert_eq!(
        (decision.record.votes_for, decision.record.panel_size),
        (3, 5)
    );
    // A refund keeps the order's capacity reserved until it is paid.
    assert_eq!(
        fixture
            .store
            .pool_status(pool_id, opened + 60)
            .unwrap()
            .unwrap()
            .open_exposure_sats,
        1_000
    );

    // The refund goes only where the payer committed when it placed the
    // order: the provider signed it in advance to that script, and no other
    // can be named now.
    let intent = fixture.intent(pool_id, PAYER, 61, 100);
    let mut other_script = refund_script();
    other_script[2] ^= 1;
    for (salt, script) in [(REFUND_SALT, other_script), ([7; 32], refund_script())] {
        assert!(matches!(
            fixture
                .store
                .record_refund_destination(&intent, salt, &script),
            Err(SequencerStoreError::InvalidRefundDestination)
        ));
    }

    let signing_opened = opened + 100;
    let signing = fixture
        .store
        .open_presigned_refund(pool_id, [61; 32], Some(1), signing_opened)
        .unwrap();
    assert_eq!(signing.refund_sats, 1_000);
    assert_eq!(signing.signatures_needed, 4);
    assert_eq!(
        signing.deadline,
        signing_opened + REFUND_SIGNING_WINDOW_SECONDS
    );
    assert!(matches!(
        fixture
            .store
            .open_presigned_refund(pool_id, [61; 32], Some(1), signing_opened),
        Err(SequencerStoreError::RefundSigningAlreadyOpen)
    ));
    // The transaction spends the order's own note, pays the payer the full
    // 1,000 sats and returns the rest of the note, less the fee, to the
    // pool's script. A key holder checks exactly this before signing.
    let payout: Transaction = deserialize(&signing.raw_transaction).unwrap();
    let (_, collateral_script) = request(5);
    let notes = fixture.store.order_notes(pool_id, [61; 32]).unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(payout.input[0].previous_output, notes[0].outpoint);
    assert_eq!(payout.output[0].value.to_sat(), 1_000);
    assert_eq!(
        payout.output[0].script_pubkey.as_bytes(),
        refund_script().as_slice()
    );
    assert_eq!(
        payout.output[1].script_pubkey.as_bytes(),
        collateral_script.as_slice()
    );
    assert_eq!(
        payout.output[1].value.to_sat(),
        100_000 - 1_000 - signing.miner_fee_sats
    );
    // The provider's signature is already on it, as it signed in advance.
    assert!(signing.provider_signed);
    let _ = (
        OutPoint::null(),
        Txid::from_byte_array([0; 32]),
        ClaimantPayoutV1 {
            order_id: [0; 32],
            script_pubkey: ScriptBuf::new(),
            principal_sats: 0,
        },
    );
    let _ = check_p1_refund_transaction_v1;

    // Only a committee key of this pool, signing this transaction, counts.
    let submit = |seed: u8, signature: [u8; 64]| {
        fixture
            .store
            .submit_refund_signature(pool_id, [61; 32], key(seed), signature)
    };
    assert!(matches!(
        submit(1, sign_refund(2, signing.sighash)),
        Err(SequencerStoreError::InvalidRefundSignature)
    ));
    assert!(matches!(
        submit(1, sign_refund(1, [9; 32])),
        Err(SequencerStoreError::InvalidRefundSignature)
    ));
    assert!(matches!(
        submit(41, sign_refund(41, signing.sighash)),
        Err(SequencerStoreError::InvalidRefundSignature)
    ));
    // The three who voted for the refund sign (committee keys 1, 2 and 3).
    for seed in [1, 2, 3] {
        let state = submit(seed, sign_refund(seed, signing.sighash)).unwrap();
        assert!(!state.complete);
        assert!(state.signed_transaction.is_none());
    }
    assert_eq!(
        fixture
            .store
            .refund_signing(pool_id, [61; 32])
            .unwrap()
            .unwrap()
            .signatures
            .len(),
        4
    );

    // Nothing happens to anyone while there is still time.
    assert_eq!(
        fixture
            .store
            .advance_all_due_refund_signing(signing.deadline)
            .unwrap(),
        0
    );
    assert!(!fixture.store.has_judging_hold(key(34)).unwrap());
    // Time passes with three of four signatures. The ruling binds: the two
    // who voted against and have not signed are held. Those who signed are not.
    let late = signing.deadline + 1;
    assert_eq!(
        fixture.store.advance_all_due_refund_signing(late).unwrap(),
        1
    );
    for seed in [31, 32, 33] {
        assert!(!fixture.store.has_judging_hold(key(seed)).unwrap());
    }
    for seed in [34, 51] {
        assert!(fixture.store.has_judging_hold(key(seed)).unwrap());
    }
    // Provider 34's own pool takes no new orders; wallet 51 can send none.
    assert!(matches!(
        fixture
            .store
            .submit_intent(&fixture.intent(pool_34, PAYER, 70, late), late + 5),
        Err(SequencerStoreError::ProviderJudgingHold)
    ));
    assert!(matches!(
        fixture
            .store
            .submit_intent(&fixture.intent(pool_id, 51, 71, late), late + 5),
        Err(SequencerStoreError::JudgingDutyHold)
    ));

    // Provider 34 signs (committee key 4). That is the fourth signature: the
    // refund is ready, and nobody is held for it any more.
    let done = submit(4, sign_refund(4, signing.sighash)).unwrap();
    assert!(done.complete);
    assert_eq!(done.signatures.len(), 5);
    // The finished transaction carries the witness: one item per key of the
    // leaf (the provider's and four key holders' signatures, one empty), the
    // leaf script and its control block. It spends the same outputs that
    // were checked above.
    let signed: Transaction = deserialize(done.signed_transaction.as_deref().unwrap()).unwrap();
    assert_eq!(signed.output, payout.output);
    assert_eq!(signed.input[0].witness.len(), 6 + 2);
    assert_eq!(
        signed.input[0]
            .witness
            .iter()
            .filter(|item| item.len() == 64)
            .count(),
        5
    );
    for seed in [34, 51] {
        assert!(!fixture.store.has_judging_hold(key(seed)).unwrap());
    }
    fixture
        .store
        .submit_intent(&fixture.intent(pool_34, PAYER, 70, late + 60), late + 65)
        .unwrap();
    assert_eq!(
        fixture
            .store
            .advance_all_due_refund_signing(late + 100)
            .unwrap(),
        0
    );

    // The refund goes out but no block takes it. Not yet put out, there is
    // nothing to replace; once out, it is replaced with the next refund the
    // provider signed in advance, at a higher fee, and the key holders sign
    // again.
    let order = [61; 32];
    assert!(fixture
        .store
        .bump_presigned_refund(pool_id, order, late + 200)
        .unwrap()
        .is_none());
    fixture
        .store
        .record_refund_broadcast(pool_id, order, late + 200)
        .unwrap();
    let bumped = fixture
        .store
        .bump_presigned_refund(pool_id, order, late + 4_000)
        .unwrap()
        .unwrap();
    assert_ne!(bumped.txid, done.txid);
    assert!(bumped.miner_fee_sats > done.miner_fee_sats);
    assert!(bumped.provider_signed && !bumped.complete);
    assert!(bumped.broadcast_at.is_none());
    let replacement: Transaction = deserialize(&bumped.raw_transaction).unwrap();
    assert_eq!(replacement.input[0].previous_output, payout.input[0].previous_output);
    assert_eq!(replacement.output[0], payout.output[0]);
    // Not out yet: nothing more to replace until it is.
    assert!(fixture
        .store
        .bump_presigned_refund(pool_id, order, late + 4_001)
        .unwrap()
        .is_none());
    // A signature on the old transaction no longer counts.
    assert!(matches!(
        submit(1, sign_refund(1, signing.sighash)),
        Err(SequencerStoreError::InvalidRefundSignature)
    ));
    let mut state = None;
    for seed in [1, 2, 3, 4] {
        state = Some(submit(seed, sign_refund(seed, bumped.sighash)).unwrap());
    }
    assert!(state.unwrap().complete);
    // The one it replaced confirms after all: that is the refund, and it is
    // what the payment is recorded against.
    assert!(!fixture
        .store
        .restore_replaced_refund(pool_id, order, [5; 32], late + 4_100)
        .unwrap());
    assert!(fixture
        .store
        .restore_replaced_refund(pool_id, order, done.txid, late + 4_100)
        .unwrap());
    let restored = fixture.store.refund_signing(pool_id, order).unwrap().unwrap();
    assert_eq!(restored.txid, done.txid);
    assert_eq!(restored.miner_fee_sats, done.miner_fee_sats);
    assert!(restored.complete);
}

#[test]
fn a_decided_refund_is_put_out_for_signing_at_the_observed_feerate() {
    use JudgeOutcome::Refund;
    let (fixture, pool_id, opened) = stage_two_key_holders_judge("refund-tick");
    for judge in [31, 32, 33] {
        assert_eq!(
            fixture
                .vote(pool_id, 61, judge, Refund, opened + 10)
                .unwrap(),
            None
        );
    }
    // Four of five for a refund: decided at once, no second vote.
    let decision = fixture
        .vote(pool_id, 61, 34, Refund, opened + 20)
        .unwrap()
        .unwrap();
    assert_eq!(decision.record.body, JudgingBody::KeyHolders);
    assert_eq!(
        (decision.record.votes_for, decision.record.panel_size),
        (4, 5)
    );

    let requests = [request(5).0];
    // Both nodes last agreed on 10 sat/vB.
    fixture
        .store
        .record_feerate(CHAIN, 10, 1_000, opened + 25)
        .unwrap();
    // The refund is ready at height 1,000 (its script came with the refund
    // the provider signed in advance): a round of 144 blocks begins, and
    // nothing is put out for signing before it ends.
    for tip in [1_000, 1_001, 1_143] {
        assert_eq!(
            fixture
                .store
                .open_due_refund_signing(&requests, tip, opened + 30)
                .unwrap(),
            0
        );
    }
    assert!(
        fixture
            .store
            .refund_signing(pool_id, [61; 32])
            .unwrap()
            .is_none()
    );
    assert_eq!(
        fixture
            .store
            .open_due_refund_signing(&requests, 1_144, opened + 30)
            .unwrap(),
        1
    );
    // The cheapest of the three refunds signed in advance that covers
    // 10 sat/vB: the one at 15.
    let signing = fixture
        .store
        .refund_signing(pool_id, [61; 32])
        .unwrap()
        .unwrap();
    let levels = fixture.store.presigned_refunds(pool_id, [61; 32]).unwrap();
    assert_eq!(
        levels.iter().map(|level| level.feerate).collect::<Vec<_>>(),
        vec![2, 15, 100]
    );
    assert_eq!(signing.txid, levels[1].txid);
    assert_eq!(signing.miner_fee_sats, levels[1].fee_sats);
    assert_eq!(signing.miner_fee_sats % 15, 0);
    let vbytes = signing.miner_fee_sats / 15;
    assert!((150..400).contains(&vbytes), "{vbytes} vbytes");
    assert_eq!(signing.refund_sats, 1_000);
    assert_eq!(signing.batch_orders, vec![(pool_id, [61; 32])]);
    // Opened once only.
    assert_eq!(
        fixture
            .store
            .open_due_refund_signing(&requests, 1_300, opened + 40)
            .unwrap(),
        0
    );
}

/// A Bitcoin node double for refunds: it remembers what it was sent and
/// reports what spends the collateral. Two handles made with `clone` share
/// one view, like two nodes that agree.
#[derive(Clone)]
struct RefundCore {
    tip_height: Arc<std::sync::Mutex<u32>>,
    /// The transaction spending the collateral and the height it confirmed at.
    spender: Arc<std::sync::Mutex<Option<(Vec<u8>, Option<u32>)>>>,
    sent: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
}

impl RefundCore {
    fn new() -> Self {
        Self {
            tip_height: Arc::new(std::sync::Mutex::new(1_000)),
            spender: Arc::new(std::sync::Mutex::new(None)),
            sent: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    /// The spender is mined at `height` and the chain grows to `tip`.
    fn confirm(&self, height: u32, tip: u32) {
        self.spender.lock().unwrap().as_mut().unwrap().1 = Some(height);
        *self.tip_height.lock().unwrap() = tip;
    }
}

impl BitcoinCoreRpc for RefundCore {
    fn genesis_hash(&self) -> Result<[u8; 32], BitcoinVerificationError> {
        Ok(CHAIN)
    }

    fn chain_snapshot(&self) -> Result<CoreChainSnapshot, BitcoinVerificationError> {
        Ok(CoreChainSnapshot {
            chain: "signet".to_owned(),
            tip_height: *self.tip_height.lock().unwrap(),
            tip_hash: [9; 32],
        })
    }

    fn get_txout(
        &self,
        _outpoint: PoolOutPointV1,
    ) -> Result<Option<CoreUtxo>, BitcoinVerificationError> {
        Ok(None)
    }

    fn get_spending_transaction(
        &self,
        _outpoint: PoolOutPointV1,
    ) -> Result<
        Option<absl_adapters::bitcoin_core::CoreSpendingTransaction>,
        BitcoinVerificationError,
    > {
        use miniscript::bitcoin::{Transaction, consensus::deserialize, hashes::Hash};
        let tip = *self.tip_height.lock().unwrap();
        Ok(self.spender.lock().unwrap().clone().map(|(raw, height)| {
            let transaction: Transaction = deserialize(&raw).unwrap();
            absl_adapters::bitcoin_core::CoreSpendingTransaction {
                txid: transaction.compute_txid().to_byte_array(),
                raw_transaction: raw,
                block_hash: height.map(|_| [8; 32]),
                block_height: height,
                confirmations: height.map_or(0, |height| tip - height + 1),
            }
        }))
    }

    fn send_raw_transaction(
        &self,
        raw_transaction: &[u8],
    ) -> Result<[u8; 32], BitcoinVerificationError> {
        use miniscript::bitcoin::{Transaction, consensus::deserialize, hashes::Hash};
        let transaction: Transaction =
            deserialize(raw_transaction).map_err(|_| BitcoinVerificationError::InvalidRequest)?;
        self.sent.lock().unwrap().push(raw_transaction.to_vec());
        self.spender
            .lock()
            .unwrap()
            .get_or_insert((raw_transaction.to_vec(), None));
        Ok(transaction.compute_txid().to_byte_array())
    }
}

#[test]
fn a_signed_refund_is_broadcast_once_and_closes_the_order_after_six_confirmations() {
    use JudgeOutcome::Refund;
    use absl_adapters::bitcoin_core::{REFUND_CONFIRMATIONS, RefundChainState};
    use miniscript::bitcoin::{
        Transaction,
        consensus::{deserialize, encode::serialize},
    };

    let (fixture, pool_id, opened) = stage_two_key_holders_judge("refund-broadcast");
    for judge in [31, 32, 33] {
        assert_eq!(
            fixture
                .vote(pool_id, 61, judge, Refund, opened + 10)
                .unwrap(),
            None
        );
    }
    fixture
        .vote(pool_id, 61, 34, Refund, opened + 20)
        .unwrap()
        .unwrap();
    let collateral = request(5).0;
    let signing = fixture
        .store
        .open_presigned_refund(pool_id, [61; 32], Some(1), opened + 30)
        .unwrap();
    // The note the refund spends.
    let spent = {
        let note = fixture.store.order_notes(pool_id, [61; 32]).unwrap()[0];
        PoolOutPointV1 {
            txid: miniscript::bitcoin::hashes::Hash::to_byte_array(note.outpoint.txid),
            vout: note.outpoint.vout,
        }
    };
    // Nothing is in flight until the refund is fully signed.
    assert!(fixture.store.refunds_in_flight().unwrap().is_empty());
    assert!(matches!(
        fixture
            .store
            .record_refund_broadcast(pool_id, [61; 32], opened + 35),
        Err(SequencerStoreError::RefundSigningNotOpen)
    ));
    // The provider signed it in advance. Three key holders are not enough;
    // the fourth completes it.
    assert!(signing.provider_signed);
    for seed in [1, 2, 3] {
        let state = fixture
            .store
            .submit_refund_signature(
                pool_id,
                [61; 32],
                key(seed),
                sign_refund(seed, signing.sighash),
            )
            .unwrap();
        assert!(!state.complete && state.signed_transaction.is_none());
    }
    // A key that is neither a key holder nor the provider counts for nothing.
    assert!(matches!(
        fixture.store.submit_refund_signature(
            pool_id,
            [61; 32],
            key(11),
            sign_refund(11, signing.sighash)
        ),
        Err(SequencerStoreError::InvalidRefundSignature)
    ));
    let done = fixture
        .store
        .submit_refund_signature(pool_id, [61; 32], key(4), sign_refund(4, signing.sighash))
        .unwrap();
    assert!(done.complete);
    // The witness holds the provider and exactly the threshold of four.
    let witness: Transaction = deserialize(done.signed_transaction.as_deref().unwrap()).unwrap();
    assert_eq!(
        witness.input[0]
            .witness
            .iter()
            .filter(|item| item.len() == 64)
            .count(),
        5
    );
    let signed = done.signed_transaction.clone().unwrap();
    assert_eq!(done.txid, signing.txid);
    assert_eq!((done.broadcast_at, done.paid_at), (None, None));
    assert_eq!(
        fixture.store.refunds_in_flight().unwrap(),
        vec![(pool_id, [61; 32])]
    );

    let node = RefundCore::new();
    let verifier = BitcoinCoreQuorumVerifier::new(
        Arc::new(node.clone()),
        [1; 32],
        Arc::new(node.clone()),
        [2; 32],
        fixture.registry.clone(),
    )
    .unwrap();
    assert_eq!(
        verifier.spend_chain_state(&collateral, spent, done.txid),
        Ok(RefundChainState::NotSeen)
    );
    // The unsigned transaction is never sent, nor one for other collateral.
    assert_eq!(
        verifier.broadcast_refund(&collateral, &signing.raw_transaction),
        Err(BitcoinVerificationError::InvalidRequest)
    );
    assert_eq!(
        verifier.broadcast_refund(&request_for(10, &[1, 2, 3, 4, 5], 43).0, &signed),
        Err(BitcoinVerificationError::InvalidRequest)
    );
    assert!(node.sent.lock().unwrap().is_empty());

    // Broadcast: both nodes are handed the signed transaction, once.
    assert_eq!(
        verifier.broadcast_refund(&collateral, &signed),
        Ok(RefundChainState::Seen { confirmations: 0 })
    );
    assert_eq!(
        *node.sent.lock().unwrap(),
        vec![signed.clone(), signed.clone()]
    );
    assert_eq!(
        verifier.broadcast_refund(&collateral, &signed),
        Ok(RefundChainState::Seen { confirmations: 0 })
    );
    assert_eq!(node.sent.lock().unwrap().len(), 2);
    fixture
        .store
        .record_refund_broadcast(pool_id, [61; 32], opened + 100)
        .unwrap();

    let confirm = |confirmations: u32, now: u64| {
        fixture.store.record_refund_confirmed(
            pool_id,
            [61; 32],
            done.txid,
            confirmations,
            REFUND_CONFIRMATIONS,
            now,
            &secret(SEQUENCER),
        )
    };
    let exposure = |now: u64| {
        fixture
            .store
            .pool_status(pool_id, now)
            .unwrap()
            .unwrap()
            .open_exposure_sats
    };
    // In the mempool, and then five blocks deep, the order stays open and
    // its capacity stays reserved.
    assert_eq!(confirm(0, opened + 110).unwrap(), false);
    node.confirm(1_001, 1_005);
    assert_eq!(
        verifier.spend_chain_state(&collateral, spent, done.txid),
        Ok(RefundChainState::Seen { confirmations: 5 })
    );
    assert_eq!(confirm(5, opened + 120).unwrap(), false);
    assert_eq!(exposure(opened + 120), 1_000);
    // Another transaction's confirmations do not count for this refund.
    assert!(matches!(
        fixture.store.record_refund_confirmed(
            pool_id,
            [61; 32],
            [7; 32],
            6,
            REFUND_CONFIRMATIONS,
            opened + 125,
            &secret(SEQUENCER),
        ),
        Err(SequencerStoreError::InvalidRefundSignature)
    ));

    // The sixth confirmation closes the order with a signed ledger event.
    node.confirm(1_001, 1_006);
    assert_eq!(
        verifier.spend_chain_state(&collateral, spent, done.txid),
        Ok(RefundChainState::Seen { confirmations: 6 })
    );
    assert_eq!(confirm(6, opened + 130).unwrap(), true);
    let status = fixture
        .store
        .pool_status(pool_id, opened + 140)
        .unwrap()
        .unwrap();
    assert_eq!(status.open_exposure_sats, 0);
    assert_eq!((status.orders_appealed, status.orders_refunded), (1, 1));
    assert_eq!(status.orders_closed_without_appeal, 0);
    assert_eq!(
        fixture
            .store
            .order_events(pool_id, 0)
            .unwrap()
            .last()
            .unwrap()
            .record
            .action
            .kind,
        PoolOrderActionKind::Release
    );
    let paid = fixture
        .store
        .refund_signing(pool_id, [61; 32])
        .unwrap()
        .unwrap();
    assert_eq!(
        (paid.broadcast_at, paid.paid_at),
        (Some(opened + 100), Some(opened + 130))
    );
    // Closing is done once; asking again changes nothing.
    assert_eq!(confirm(7, opened + 150).unwrap(), true);
    assert_eq!(fixture.store.order_events(pool_id, 0).unwrap().len(), 2);
    assert!(fixture.store.refunds_in_flight().unwrap().is_empty());
    // Reopening the database replays the ledger to the same state.
    let reopened = SqliteSequencerStore::open(&fixture.path, key(SEQUENCER)).unwrap();
    let replayed = reopened
        .pool_status(pool_id, opened + 160)
        .unwrap()
        .unwrap();
    assert_eq!(
        (replayed.open_exposure_sats, replayed.orders_refunded),
        (0, 1)
    );

    // If the collateral is spent by some other transaction, the refund can
    // never confirm: the nodes say so and nothing is sent.
    let mut other: Transaction = deserialize(&signed).unwrap();
    other.output[0].value = miniscript::bitcoin::Amount::from_sat(999);
    let taken = RefundCore::new();
    *taken.spender.lock().unwrap() = Some((serialize(&other), Some(1_000)));
    let taken_verifier = BitcoinCoreQuorumVerifier::new(
        Arc::new(taken.clone()),
        [1; 32],
        Arc::new(taken.clone()),
        [2; 32],
        fixture.registry.clone(),
    )
    .unwrap();
    assert!(matches!(
        taken_verifier.broadcast_refund(&collateral, &signed),
        Ok(RefundChainState::SpentByAnotherTransaction { .. })
    ));
    assert!(taken.sent.lock().unwrap().is_empty());
    // Two nodes that do not agree give no answer at all.
    let split_verifier = BitcoinCoreQuorumVerifier::new(
        Arc::new(node.clone()),
        [1; 32],
        Arc::new(RefundCore::new()),
        [2; 32],
        fixture.registry.clone(),
    )
    .unwrap();
    assert_eq!(
        split_verifier.spend_chain_state(&collateral, spent, done.txid),
        Err(BitcoinVerificationError::NodeDisagreement)
    );
}

#[test]
fn after_a_refund_the_leftover_collateral_becomes_the_pool_and_a_top_up_reopens_it() {
    use absl_adapters::sequencer::{SuccessionReason, TOP_UP_SIGNING_WINDOW_SECONDS, TopUpFunding};
    use miniscript::bitcoin::{OutPoint, Transaction, consensus::deserialize, hashes::Hash};

    // A stage-two pool of 2,000,000 sats held as twenty notes of 100,000,
    // with no other payers, so its five key holders judge. Order 61 is
    // disputed; order 62 stays open.
    let (fixture, pool_id) = stage_two("succession");
    let appealed_at = fixture.appealed_order(pool_id, 61, 100);
    let order_62 = fixture.open_order(pool_id, 62, 300);
    let (collateral, script) = request(5);
    let now = appealed_at + 100;
    // Each order was given one note of its own: 1,000 sats and its refund's
    // fee at the ceiling rate fit in 100,000.
    let notes_61 = fixture.store.order_notes(pool_id, [61; 32]).unwrap();
    let notes_62 = fixture.store.order_notes(pool_id, [62; 32]).unwrap();
    assert_eq!((notes_61.len(), notes_62.len()), (1, 1));
    assert_ne!(notes_61, notes_62);

    let refund = fixture.pay_refund(pool_id, 61, 100, &collateral, now);
    let refund_tx: Transaction = deserialize(&refund).unwrap();
    // It spends only order 61's note. The payer gets its 1,000 in full; the
    // rest, less the fee signed in advance, comes back as one note.
    assert_eq!(refund_tx.input.len(), 1);
    assert_eq!(refund_tx.input[0].previous_output, notes_61[0].outpoint);
    assert_eq!(refund_tx.output[0].value.to_sat(), 1_000);
    let short_note = refund_tx.output[1].value.to_sat();
    let fee = 100_000 - 1_000 - short_note;
    assert_eq!(
        fee,
        fixture.store.presigned_refunds(pool_id, [61; 32]).unwrap()[0].fee_sats
    );
    let paid_at = now + 40;

    // Until the successor is registered the old pool still describes itself
    // as the pool; nothing has moved in the ledger.
    assert_eq!(fixture.store.collateral_pool(pool_id).unwrap(), pool_id);

    // The leftover is the refund's last output. Claims that it is anything
    // else are refused: the payer's output, a top-up, or another pool's.
    let leftover = successor_of(&collateral, &refund, 1);
    let short = fixture.successor_verifier(pool_id, &refund, 1, script.clone());
    let register = |request: &PoolCollateralRequest, reason| {
        fixture.store.register_successor_pool(
            pool_id,
            request,
            &refund,
            reason,
            0,
            paid_at,
            &short,
            &secret(SEQUENCER),
        )
    };
    assert!(matches!(
        register(
            &successor_of(&collateral, &refund, 0),
            SuccessionReason::RefundPaid
        ),
        Err(SequencerStoreError::InvalidSuccession)
    ));
    assert!(matches!(
        register(&leftover, SuccessionReason::TopUp),
        Err(SequencerStoreError::InvalidSuccession)
    ));
    let mut renamed = leftover.clone();
    renamed.pool_id = [9; 32];
    assert!(matches!(
        register(&renamed, SuccessionReason::RefundPaid),
        Err(SequencerStoreError::InvalidSuccession)
    ));

    let successor = register(&leftover, SuccessionReason::RefundPaid).unwrap();
    let short_pool = leftover.pool_id;
    let short_total = 2_000_000 - 1_000 - fee;
    assert_ne!(short_pool, pool_id);
    assert_eq!(successor.record.collateral_sats, short_total);
    assert_eq!(successor.record.registry_sequence, 2);
    // Order 62 is still open in the old pool and is backed by this
    // collateral, so the new pool's limit is half its net base less 1,000.
    assert_eq!(successor.record.aggregate_cap_sats, short_total / 2 - 1_000);
    // Twenty notes: nineteen untouched and the change. Order 62's note, and
    // the refund the provider signed for it, are untouched.
    let held = fixture.store.pool_notes(short_pool).unwrap().unwrap();
    assert_eq!(held.notes.len(), 20);
    assert!(held.notes.contains(&notes_62[0]));
    assert!(!held.notes.contains(&notes_61[0]));
    assert!(matches!(
        register(&leftover, SuccessionReason::RefundPaid),
        Err(SequencerStoreError::SuccessorAlreadyRegistered)
    ));

    // The old pool is retired and points at its successor. The successor has
    // the same committee and seats. It is below stage two's size but above
    // half of it, so it keeps running with a smaller order limit.
    let old = fixture
        .store
        .pool_status(pool_id, paid_at)
        .unwrap()
        .unwrap();
    assert_eq!(old.successor_pool_id, Some(short_pool));
    assert_eq!((old.open_exposure_sats, old.orders_refunded), (1_000, 1));
    let new = fixture
        .store
        .pool_status(short_pool, paid_at)
        .unwrap()
        .unwrap();
    assert_eq!(new.committee_stage, Some(CommitteeStage::Two));
    assert!(new.below_stage_size && !new.below_floor && new.collateral_verified);
    assert_eq!(new.successor_pool_id, None);
    assert_eq!(fixture.store.committee_seats(short_pool).unwrap().len(), 5);
    assert_eq!(fixture.store.collateral_pool(pool_id).unwrap(), short_pool);
    assert!(matches!(
        fixture
            .store
            .submit_intent(&fixture.intent(pool_id, PAYER, 70, paid_at), paid_at + 5),
        Err(SequencerStoreError::PoolRetired)
    ));
    // The provider is not asked to top up: the short pool takes a new order.
    fixture
        .store
        .submit_intent(&fixture.intent(short_pool, PAYER, 71, paid_at), paid_at + 5)
        .unwrap();

    // The provider tops the short note back up to a full 100,000, under the
    // same script, paying the difference and the fee from its own input.
    let funding = [TopUpFunding {
        outpoint: PoolOutPointV1 {
            txid: [77; 32],
            vout: 0,
        },
        value_sats: 100_000,
        script_pubkey: refund_script(),
    }];
    let asked_at = paid_at + 100;
    let ask = |request: &PoolCollateralRequest| {
        fixture.store.open_top_up(
            request,
            &funding,
            2_000_000,
            Some(refund_script()),
            5_000,
            546,
            asked_at,
        )
    };
    // Only the pool that holds the collateral now can be topped up.
    assert!(matches!(
        ask(&collateral),
        Err(SequencerStoreError::PoolRetired)
    ));
    assert!(fixture.store.top_up(short_pool).unwrap().is_none());
    let out = ask(&leftover).unwrap();
    let unsigned: Transaction = deserialize(&out.raw_transaction).unwrap();
    // Input 0 is the short note, output 0 a full note at the pool's script,
    // output 1 the provider's change.
    assert_eq!(
        unsigned.input[0].previous_output,
        OutPoint {
            txid: refund_tx.compute_txid(),
            vout: 1
        }
    );
    assert_eq!(unsigned.output[0].value.to_sat(), 100_000);
    assert_eq!(
        unsigned.output[0].script_pubkey.as_bytes(),
        script.as_slice()
    );
    assert_eq!(
        unsigned.output[1].value.to_sat(),
        100_000 - (100_000 - short_note) - 5_000
    );
    assert_eq!(
        (out.collateral_sats, out.new_collateral_sats),
        (short_total, 2_000_000)
    );
    assert_eq!(
        (
            out.signatures_needed,
            out.provider_inputs,
            out.miner_fee_sats
        ),
        (4, 1, 5_000)
    );
    assert_eq!(out.deadline, asked_at + TOP_UP_SIGNING_WINDOW_SECONDS);
    assert!(matches!(
        ask(&leftover),
        Err(SequencerStoreError::TopUpAlreadyOpen)
    ));
    // A signature must be a committee key's over this transaction.
    assert!(matches!(
        fixture
            .store
            .submit_top_up_signature(short_pool, key(99), sign_refund(99, out.sighash)),
        Err(SequencerStoreError::InvalidTopUpSignature)
    ));
    assert!(matches!(
        fixture
            .store
            .submit_top_up_signature(short_pool, key(1), sign_refund(1, [8; 32])),
        Err(SequencerStoreError::InvalidTopUpSignature)
    ));
    // Four of the five key holders sign. Without the provider the
    // transaction is still not complete.
    let mut held = out.clone();
    for seed in 1..=4 {
        held = fixture
            .store
            .submit_top_up_signature(short_pool, key(seed), sign_refund(seed, out.sighash))
            .unwrap();
    }
    assert_eq!(held.signatures.len(), 4);
    assert!(held.signed_transaction.is_none());
    assert!(fixture.store.top_ups_to_broadcast().unwrap().is_empty());
    // The provider's witness goes on its own input, never on the collateral.
    let provider_witness = vec![vec![1_u8; 72], vec![2_u8; 33]];
    for wrong_input in [0, 2] {
        assert!(matches!(
            fixture
                .store
                .submit_top_up_witness(short_pool, wrong_input, &provider_witness),
            Err(SequencerStoreError::InvalidTopUpWitness)
        ));
    }
    let waiting = fixture
        .store
        .submit_top_up_witness(short_pool, 1, &provider_witness)
        .unwrap();
    // Its own input is not enough: the provider signs the note's input too,
    // as nothing moves the pool without it.
    assert!(waiting.signed_transaction.is_none());
    let provider = provider_seed(&fixture.store, short_pool);
    let complete = fixture
        .store
        .submit_top_up_signature(
            short_pool,
            key(provider),
            sign_refund(provider, out.sighash),
        )
        .unwrap();
    let top_up = complete.signed_transaction.clone().unwrap();
    let signed_top_up: Transaction = deserialize(&top_up).unwrap();
    // Same transaction id as the unsigned one; the note's input carries one
    // item per key of the leaf, the script and the control block.
    assert_eq!(signed_top_up.compute_txid().to_byte_array(), out.txid);
    assert_eq!(signed_top_up.input[0].witness.len(), 6 + 2);
    assert_eq!(
        signed_top_up.input[0]
            .witness
            .iter()
            .filter(|item| item.len() == 64)
            .count(),
        5
    );
    assert_eq!(signed_top_up.input[1].witness.to_vec(), provider_witness);
    assert_eq!(
        fixture.store.top_ups_to_broadcast().unwrap(),
        vec![(short_pool, top_up.clone())]
    );
    fixture
        .store
        .record_top_up_broadcast(short_pool, asked_at + 60)
        .unwrap();
    assert!(fixture.store.top_ups_to_broadcast().unwrap().is_empty());
    // Once it is with the Bitcoin nodes nothing about it can be changed.
    assert!(matches!(
        fixture
            .store
            .submit_top_up_witness(short_pool, 1, &provider_witness),
        Err(SequencerStoreError::InvalidTopUpWitness)
    ));
    assert_eq!(
        fixture.store.close_finished_top_ups(asked_at + 70).unwrap(),
        0
    );

    let full = successor_of(&leftover, &top_up, 0);
    let topped_at = paid_at + 1_000;
    let full_verifier = fixture.successor_verifier(short_pool, &top_up, 0, script.clone());
    // A top-up claimed as a refund is refused.
    assert!(matches!(
        fixture.store.register_successor_pool(
            short_pool,
            &full,
            &top_up,
            SuccessionReason::RefundPaid,
            0,
            topped_at,
            &full_verifier,
            &secret(SEQUENCER),
        ),
        Err(SequencerStoreError::InvalidSuccession)
    ));
    let topped = fixture
        .store
        .register_successor_pool(
            short_pool,
            &full,
            &top_up,
            SuccessionReason::TopUp,
            0,
            topped_at,
            &full_verifier,
            &secret(SEQUENCER),
        )
        .unwrap();
    let full_pool = full.pool_id;
    assert_eq!(topped.record.collateral_sats, 2_000_000);
    assert_eq!(topped.record.registry_sequence, 3);
    assert_eq!(topped.record.aggregate_cap_sats, 1_000_000 - 1_000);
    assert_eq!(fixture.store.collateral_pool(pool_id).unwrap(), full_pool);
    assert_eq!(fixture.store.pool_successions().unwrap().len(), 2);
    let full_notes = fixture.store.pool_notes(full_pool).unwrap().unwrap();
    assert_eq!(full_notes.notes.len(), 20);
    assert!(
        full_notes
            .notes
            .iter()
            .all(|note| note.value_sats == 100_000)
    );
    let status = fixture
        .store
        .pool_status(full_pool, topped_at)
        .unwrap()
        .unwrap();
    assert!(!status.below_stage_size);
    // The top-up is finished with once its pool has a successor.
    assert_eq!(fixture.store.close_finished_top_ups(topped_at).unwrap(), 1);
    assert!(fixture.store.top_up(short_pool).unwrap().unwrap().closed);
    // The topped-up pool takes orders again.
    fixture
        .store
        .submit_intent(
            &fixture.intent(full_pool, PAYER, 72, topped_at),
            topped_at + 5,
        )
        .unwrap();

    // Order 62, opened two pools ago, is now disputed. The refund its
    // provider signed in advance still works: it spends order 62's own note,
    // which neither the first refund nor the top-up touched.
    let late = topped_at + 3_000;
    fixture.appeal(pool_id, 62, 300, order_62, late);
    let draw = fixture
        .store
        .open_judging(pool_id, [62; 32], [62; 32], late + 10)
        .unwrap();
    assert_eq!(draw.step, JudgeStep::KeyHolders);
    for judge in [31, 32, 33, 34] {
        fixture
            .vote(pool_id, 62, judge, JudgeOutcome::Refund, late + 20)
            .unwrap();
    }
    let signing = fixture
        .store
        .open_presigned_refund(pool_id, [62; 32], Some(1), late + 30)
        .unwrap();
    let second_refund: Transaction = deserialize(&signing.raw_transaction).unwrap();
    assert_eq!(second_refund.input.len(), 1);
    assert_eq!(second_refund.input[0].previous_output, notes_62[0].outpoint);
    assert_eq!(second_refund.output[0].value.to_sat(), 1_000);
    assert!(signing.provider_signed);
}

#[test]
fn refunds_ready_in_the_same_round_are_paid_one_after_another_from_their_own_notes() {
    use JudgeOutcome::Refund;
    use absl_adapters::sequencer::{REFUND_ROUND_BLOCKS, SuccessionReason};
    use miniscript::bitcoin::{Transaction, consensus::deserialize};

    assert_eq!(REFUND_ROUND_BLOCKS, 144);
    // Three disputed orders in one stage-two pool.
    let (fixture, pool_id) = stage_two("refund-round");
    let mut appealed_at = 0;
    for (index, order) in [61_u8, 62, 63].into_iter().enumerate() {
        appealed_at = fixture.appealed_order(pool_id, order, 100 + 200 * index as u64);
    }
    let now = appealed_at + 100;
    let decide = |order: u8| {
        fixture
            .store
            .open_judging(pool_id, [order; 32], [order; 32], now)
            .unwrap();
        for judge in [31, 32, 33, 34] {
            fixture
                .vote(pool_id, order, judge, Refund, now + 10)
                .unwrap();
        }
    };
    let requests = [request(5).0];
    let open_due = |tip: u32| {
        fixture
            .store
            .open_due_refund_signing(&requests, tip, now + 100)
            .unwrap()
    };

    // Order 61 is ruled a refund first: the round begins at height 1,000.
    // Order 62 is ruled during the round and joins it.
    decide(61);
    assert_eq!(open_due(1_000), 0);
    decide(62);
    assert_eq!(open_due(1_100), 0);
    assert_eq!(open_due(1_143), 0);
    // After 144 blocks the first goes out for signing as its own
    // transaction, over its own notes. With no fee reading, the one signed
    // at the ceiling. The second waits: one move of the pool's collateral at
    // a time.
    assert_eq!(open_due(1_144), 1);
    let first = fixture
        .store
        .refund_signing(pool_id, [61; 32])
        .unwrap()
        .unwrap();
    assert!(
        fixture
            .store
            .refund_signing(pool_id, [62; 32])
            .unwrap()
            .is_none()
    );
    let check_level = |order: u8, signing: &absl_adapters::sequencer::RefundSigning| {
        let tx: Transaction = deserialize(&signing.raw_transaction).unwrap();
        let notes = fixture.store.order_notes(pool_id, [order; 32]).unwrap();
        assert_eq!(
            tx.input
                .iter()
                .map(|input| input.previous_output)
                .collect::<Vec<_>>(),
            notes.iter().map(|note| note.outpoint).collect::<Vec<_>>()
        );
        assert_eq!(tx.output[0].value.to_sat(), 1_000);
        let ceiling = &fixture
            .store
            .presigned_refunds(pool_id, [order; 32])
            .unwrap()[2];
        assert_eq!(ceiling.feerate, 100);
        assert_eq!(signing.txid, ceiling.txid);
        assert_eq!(signing.miner_fee_sats, ceiling.fee_sats);
        // The provider's signatures are already on it.
        assert!(signing.provider_signed && !signing.complete);
    };
    check_level(61, &first);
    // The key holders complete it and it is paid; the pool's successor is
    // registered.
    let mut done = None;
    for seed in [1, 2, 3, 4] {
        done = Some(
            fixture
                .store
                .submit_refund_signature(
                    pool_id,
                    [61; 32],
                    key(seed),
                    sign_refund(seed, first.sighash),
                )
                .unwrap(),
        );
    }
    let done = done.unwrap();
    assert!(done.complete);
    assert_eq!(open_due(1_150), 0);
    assert!(
        fixture
            .store
            .record_refund_confirmed(
                pool_id,
                [61; 32],
                done.txid,
                6,
                6,
                now + 120,
                &secret(SEQUENCER),
            )
            .unwrap()
    );
    let paid = done.signed_transaction.unwrap();
    let (collateral, script) = request(5);
    let successor = successor_of(&collateral, &paid, 1);
    fixture
        .store
        .register_successor_pool(
            pool_id,
            &successor,
            &paid,
            SuccessionReason::RefundPaid,
            0,
            now + 130,
            &fixture.successor_verifier(pool_id, &paid, 1, script),
            &secret(SEQUENCER),
        )
        .unwrap();
    // The round carried over to the successor: order 62's refund goes out at
    // once, from order 62's own note, which the first refund left alone.
    assert_eq!(open_due(1_151), 1);
    let second = fixture
        .store
        .refund_signing(pool_id, [62; 32])
        .unwrap()
        .unwrap();
    check_level(62, &second);
    assert_ne!(first.txid, second.txid);

    // Order 62's refund is paid too, and the pool moves on again.
    for seed in [1, 2, 3, 4] {
        fixture
            .store
            .submit_refund_signature(
                pool_id,
                [62; 32],
                key(seed),
                sign_refund(seed, second.sighash),
            )
            .unwrap();
    }
    assert!(
        fixture
            .store
            .record_refund_confirmed(
                pool_id,
                [62; 32],
                second.txid,
                6,
                6,
                now + 140,
                &secret(SEQUENCER),
            )
            .unwrap()
    );
    let paid = fixture
        .store
        .refund_signing(pool_id, [62; 32])
        .unwrap()
        .unwrap()
        .signed_transaction
        .unwrap();
    let (_, script) = request(5);
    let next = successor_of(&successor, &paid, 1);
    fixture
        .store
        .register_successor_pool(
            successor.pool_id,
            &next,
            &paid,
            SuccessionReason::RefundPaid,
            0,
            now + 150,
            &fixture.successor_verifier(successor.pool_id, &paid, 1, script),
            &secret(SEQUENCER),
        )
        .unwrap();

    // Order 63 is ruled later and starts a round of its own. With a fee
    // reading of 10 sat/vB the cheapest refund that covers it, the one
    // signed at 15, is used.
    fixture
        .store
        .record_feerate(CHAIN, 10, 1_200, now + 90)
        .unwrap();
    decide(63);
    assert_eq!(open_due(1_200), 0);
    assert_eq!(open_due(1_343), 0);
    assert_eq!(open_due(1_344), 1);
    let third = fixture
        .store
        .refund_signing(pool_id, [63; 32])
        .unwrap()
        .unwrap();
    let medium = &fixture.store.presigned_refunds(pool_id, [63; 32]).unwrap()[1];
    assert_eq!((medium.feerate, third.txid), (15, medium.txid));
}

/// A stage-two pool whose first refund (order 61) is paid and whose leftover
/// collateral is registered as the short pool, with order 62 appealed and
/// still to be decided, and a top-up of the short pool out for signing.
struct ShortPoolWithTopUp {
    fixture: Fixture,
    /// The pool the orders were opened in. It is retired.
    first_pool: [u8; 32],
    /// The collateral the short pool holds: output 1 of the first refund.
    leftover: PoolCollateralRequest,
    first_refund_txid: [u8; 32],
    script: Vec<u8>,
    top_up: absl_adapters::sequencer::TopUpSigning,
    /// A time after everything above.
    now: u64,
}

fn short_pool_with_top_up(name: &str) -> ShortPoolWithTopUp {
    use absl_adapters::sequencer::{SuccessionReason, TopUpFunding};
    use miniscript::bitcoin::{Transaction, consensus::deserialize, hashes::Hash};
    let (fixture, first_pool) = stage_two(name);
    fixture.appealed_order(first_pool, 61, 100);
    let appealed_at = fixture.appealed_order(first_pool, 62, 300);
    let (collateral, script) = request(5);
    let now = appealed_at + 100;
    let refund = fixture.pay_refund(first_pool, 61, 100, &collateral, now);
    let refund_tx: Transaction = deserialize(&refund).unwrap();
    let leftover = successor_of(&collateral, &refund, 1);
    fixture
        .store
        .register_successor_pool(
            first_pool,
            &leftover,
            &refund,
            SuccessionReason::RefundPaid,
            0,
            now + 40,
            &fixture.successor_verifier(first_pool, &refund, 1, script.clone()),
            &secret(SEQUENCER),
        )
        .unwrap();
    let top_up = fixture
        .store
        .open_top_up(
            &leftover,
            &[TopUpFunding {
                outpoint: PoolOutPointV1 {
                    txid: [77; 32],
                    vout: 0,
                },
                value_sats: 100_000,
                script_pubkey: refund_script(),
            }],
            2_000_000,
            Some(refund_script()),
            5_000,
            546,
            now + 100,
        )
        .unwrap();
    ShortPoolWithTopUp {
        fixture,
        first_pool,
        leftover,
        first_refund_txid: refund_tx.compute_txid().to_byte_array(),
        script,
        top_up,
        now: now + 200,
    }
}

impl ShortPoolWithTopUp {
    /// Four of the five key holders rule that order 62 is refunded, and the
    /// payer names where the refund goes.
    fn decide_refund_of_order_62(&self) {
        let draw = self
            .fixture
            .store
            .open_judging(self.first_pool, [62; 32], [62; 32], self.now)
            .unwrap();
        assert_eq!(draw.step, JudgeStep::KeyHolders);
        for judge in [31, 32, 33, 34] {
            self.fixture
                .vote(
                    self.first_pool,
                    62,
                    judge,
                    JudgeOutcome::Refund,
                    self.now + 10,
                )
                .unwrap();
        }
        self.fixture
            .store
            .record_refund_destination(
                &self.fixture.intent(self.first_pool, PAYER, 62, 300),
                REFUND_SALT,
                &refund_script(),
            )
            .unwrap();
    }
}

#[test]
fn a_refund_takes_the_collateral_from_a_top_up_that_is_still_out_for_signing() {
    use absl_adapters::sequencer::{SuccessionReason, TopUpFunding};
    use miniscript::bitcoin::{Transaction, consensus::deserialize, hashes::Hash};
    let case = short_pool_with_top_up("refund-before-top-up");
    let short_pool = case.leftover.pool_id;
    let store = &case.fixture.store;
    // Two key holders have already signed the top-up.
    for seed in [1, 2] {
        store
            .submit_top_up_signature(
                short_pool,
                key(seed),
                sign_refund(seed, case.top_up.sighash),
            )
            .unwrap();
    }

    // Order 62 is ruled a refund. The refund, signed in advance over order
    // 62's own note, goes first: the top-up is dropped.
    case.decide_refund_of_order_62();
    let refund = store
        .open_presigned_refund(case.first_pool, [62; 32], Some(1), case.now + 20)
        .unwrap();
    let refund_tx: Transaction = deserialize(&refund.raw_transaction).unwrap();
    let note_62 = store.order_notes(case.first_pool, [62; 32]).unwrap()[0];
    assert_eq!(refund_tx.input[0].previous_output, note_62.outpoint);
    assert_ne!(
        refund_tx.input[0].previous_output.txid.to_byte_array(),
        case.first_refund_txid
    );
    assert_eq!(refund.refund_sats, 1_000);
    let dropped = store.top_up(short_pool).unwrap().unwrap();
    assert!(dropped.closed && dropped.broadcast_at.is_none());
    // Nothing more can be done with the dropped top-up, and it can never
    // reach the Bitcoin nodes.
    assert!(matches!(
        store.submit_top_up_signature(short_pool, key(3), sign_refund(3, case.top_up.sighash)),
        Err(SequencerStoreError::TopUpNotOpen)
    ));
    assert!(matches!(
        store.submit_top_up_witness(short_pool, 1, &[vec![1_u8; 72], vec![2_u8; 33]]),
        Err(SequencerStoreError::TopUpNotOpen)
    ));
    assert!(store.top_ups_to_broadcast().unwrap().is_empty());

    // While the refund is in flight the provider cannot start another top-up
    // of the same collateral.
    let funding = [TopUpFunding {
        outpoint: PoolOutPointV1 {
            txid: [77; 32],
            vout: 0,
        },
        value_sats: 100_000,
        script_pubkey: refund_script(),
    }];
    let ask = |request: &PoolCollateralRequest, now: u64| {
        store.open_top_up(
            request,
            &funding,
            2_000_000,
            Some(refund_script()),
            5_000,
            546,
            now,
        )
    };
    assert!(matches!(
        ask(&case.leftover, case.now + 30),
        Err(SequencerStoreError::TopUpWaitsForRefund)
    ));

    // The refund is signed and paid; what is left becomes the pool.
    let mut done = None;
    for seed in [1, 2, 3, 4] {
        done = Some(
            store
                .submit_refund_signature(
                    case.first_pool,
                    [62; 32],
                    key(seed),
                    sign_refund(seed, refund.sighash),
                )
                .unwrap(),
        );
    }
    let done = done.unwrap();
    assert!(
        store
            .record_refund_confirmed(
                case.first_pool,
                [62; 32],
                done.txid,
                6,
                6,
                case.now + 60,
                &secret(SEQUENCER),
            )
            .unwrap()
    );
    let second_refund = done.signed_transaction.unwrap();
    let shorter = successor_of(&case.leftover, &second_refund, 1);
    let before = store
        .pool_registration(short_pool)
        .unwrap()
        .unwrap()
        .record
        .collateral_sats;
    let registered = store
        .register_successor_pool(
            short_pool,
            &shorter,
            &second_refund,
            SuccessionReason::RefundPaid,
            0,
            case.now + 70,
            &case
                .fixture
                .successor_verifier(short_pool, &second_refund, 1, case.script.clone()),
            &secret(SEQUENCER),
        )
        .unwrap();
    assert_eq!(
        registered.record.collateral_sats,
        before - 1_000 - refund.miner_fee_sats
    );
    // The provider's coins were never spent, so it can ask again, now for
    // the pool that holds the collateral: one short note back to full.
    let again = ask(&shorter, case.now + 100).unwrap();
    let smallest = store
        .pool_notes(shorter.pool_id)
        .unwrap()
        .unwrap()
        .notes
        .iter()
        .map(|note| note.value_sats)
        .min()
        .unwrap();
    assert_eq!(
        (again.collateral_sats, again.new_collateral_sats),
        (
            registered.record.collateral_sats,
            registered.record.collateral_sats + 100_000 - smallest
        )
    );
}

#[test]
fn a_refund_waits_for_a_top_up_that_is_already_with_the_bitcoin_nodes() {
    use absl_adapters::sequencer::SuccessionReason;
    use miniscript::bitcoin::{Transaction, consensus::deserialize};
    let case = short_pool_with_top_up("refund-after-top-up");
    let short_pool = case.leftover.pool_id;
    let store = &case.fixture.store;
    // The top-up is fully signed and broadcast.
    for seed in [provider_seed(store, short_pool), 1, 2, 3, 4] {
        store
            .submit_top_up_signature(
                short_pool,
                key(seed),
                sign_refund(seed, case.top_up.sighash),
            )
            .unwrap();
    }
    let signed = store
        .submit_top_up_witness(short_pool, 1, &[vec![1_u8; 72], vec![2_u8; 33]])
        .unwrap()
        .signed_transaction
        .unwrap();
    store.record_top_up_broadcast(short_pool, case.now).unwrap();

    // Order 62 is ruled a refund. The collateral it would spend is already
    // being moved by a transaction that cannot be taken back, so the refund
    // is not built yet. The top-up is left alone.
    case.decide_refund_of_order_62();
    assert!(matches!(
        store.open_presigned_refund(case.first_pool, [62; 32], Some(1), case.now + 20),
        Err(SequencerStoreError::RefundAlreadyInFlight)
    ));
    // The daemon's timer takes the same answer without failing: it finds
    // nothing it can build, however long the round has run.
    for height in [5_000, 5_144, 5_300] {
        assert_eq!(
            store
                .open_due_refund_signing(
                    std::slice::from_ref(&case.leftover),
                    height,
                    case.now + 30
                )
                .unwrap(),
            0
        );
    }
    let waiting = store.top_up(short_pool).unwrap().unwrap();
    assert!(!waiting.closed && waiting.broadcast_at.is_some());
    assert!(
        store
            .refund_signing(case.first_pool, [62; 32])
            .unwrap()
            .is_none()
    );

    // The top-up confirms and the full pool is registered. The refund is
    // then paid from the full pool's collateral, in full.
    let full = successor_of(&case.leftover, &signed, 0);
    store
        .register_successor_pool(
            short_pool,
            &full,
            &signed,
            SuccessionReason::TopUp,
            0,
            case.now + 600,
            &case
                .fixture
                .successor_verifier(short_pool, &signed, 0, case.script.clone()),
            &secret(SEQUENCER),
        )
        .unwrap();
    // The refund's round already ran while the top-up was out, and it
    // carried over to the full pool: the refund goes out at once.
    let on_timer = |height| {
        store
            .open_due_refund_signing(std::slice::from_ref(&full), height, case.now + 700)
            .unwrap()
    };
    assert_eq!(on_timer(6_000), 1);
    let refund = store
        .refund_signing(case.first_pool, [62; 32])
        .unwrap()
        .unwrap();
    // It spends order 62's own note, which the top-up did not touch.
    let refund_tx: Transaction = deserialize(&refund.raw_transaction).unwrap();
    assert_eq!(
        refund_tx.input[0].previous_output,
        store.order_notes(case.first_pool, [62; 32]).unwrap()[0].outpoint
    );
    assert_eq!(refund.refund_sats, 1_000);
    assert_eq!(refund_tx.output[0].value.to_sat(), 1_000);
    // The rest of the note, less the miner fee, stays in the pool.
    assert_eq!(
        refund_tx.output[1].value.to_sat(),
        100_000 - 1_000 - refund.miner_fee_sats
    );
    assert_eq!(store.close_finished_top_ups(case.now + 700).unwrap(), 1);
}

#[test]
fn no_top_up_can_start_or_be_broadcast_while_a_decided_refund_waits_out_its_round() {
    use absl_adapters::sequencer::TopUpFunding;
    let funding = [TopUpFunding {
        outpoint: PoolOutPointV1 {
            txid: [78; 32],
            vout: 0,
        },
        value_sats: 100_000,
        script_pubkey: refund_script(),
    }];

    // A top-up is fully signed but not yet with the Bitcoin nodes when order
    // 62 is ruled a refund and the payer names its address. The refund's
    // 144-block round starts.
    let case = short_pool_with_top_up("refund-round-blocks-top-up");
    let short_pool = case.leftover.pool_id;
    let store = &case.fixture.store;
    for seed in [provider_seed(store, short_pool), 1, 2, 3, 4] {
        store
            .submit_top_up_signature(
                short_pool,
                key(seed),
                sign_refund(seed, case.top_up.sighash),
            )
            .unwrap();
    }
    store
        .submit_top_up_witness(short_pool, 1, &[vec![1_u8; 72], vec![2_u8; 33]])
        .unwrap();
    assert_eq!(store.top_ups_to_broadcast().unwrap().len(), 1);
    case.decide_refund_of_order_62();

    // The signed top-up is not handed to the nodes: broadcast mid-round it
    // would move the collateral and make the refund start its round again.
    assert!(store.top_ups_to_broadcast().unwrap().is_empty());
    let dropped = store.top_up(short_pool).unwrap().unwrap();
    assert!(dropped.closed && dropped.broadcast_at.is_none());
    // Nor can the provider start another one while the refund waits.
    let ask = |now: u64| {
        store.open_top_up(
            &case.leftover,
            &funding,
            2_000_000,
            Some(refund_script()),
            5_000,
            546,
            now,
        )
    };
    assert!(matches!(
        ask(case.now + 30),
        Err(SequencerStoreError::TopUpWaitsForRefund)
    ));
    let on_timer = |height| {
        store
            .open_due_refund_signing(std::slice::from_ref(&case.leftover), height, case.now + 40)
            .unwrap()
    };
    assert_eq!(on_timer(7_000), 0);
    assert!(matches!(
        ask(case.now + 50),
        Err(SequencerStoreError::TopUpWaitsForRefund)
    ));
    // The round ends on time, 144 blocks after it started, and the refund is
    // built from the short pool's collateral.
    assert_eq!(on_timer(7_143), 0);
    assert_eq!(on_timer(7_144), 1);
    assert!(
        store
            .refund_signing(case.first_pool, [62; 32])
            .unwrap()
            .is_some()
    );
    assert!(matches!(
        ask(case.now + 60),
        Err(SequencerStoreError::TopUpWaitsForRefund)
    ));

    // A top-up dropped by the timer itself: one still being signed when the
    // timer first sees the waiting refund.
    let case = short_pool_with_top_up("refund-round-drops-top-up");
    let short_pool = case.leftover.pool_id;
    let store = &case.fixture.store;
    case.decide_refund_of_order_62();
    assert!(!store.top_up(short_pool).unwrap().unwrap().closed);
    store
        .open_due_refund_signing(std::slice::from_ref(&case.leftover), 7_000, case.now + 40)
        .unwrap();
    assert!(store.top_up(short_pool).unwrap().unwrap().closed);
    assert!(matches!(
        store.submit_top_up_signature(short_pool, key(1), sign_refund(1, case.top_up.sighash)),
        Err(SequencerStoreError::TopUpNotOpen)
    ));
}

#[test]
fn refunds_can_take_a_pool_below_its_floor_and_it_still_pays_what_it_owes() {
    use absl_adapters::sequencer::{SuccessionReason, TopUpFunding};
    let (fixture, first_pool) = stage_one("below-floor");
    let store = &fixture.store;
    let (collateral, script) = request(3);

    // At stage one two of the three key holders rule for a refund and sign
    // the one the provider signed in advance. It is paid from the notes of
    // the order and what is left is registered as the next pool. Returns
    // that pool.
    let refund =
        |order_pool: [u8; 32], order: u8, sats: u64, head: &PoolCollateralRequest, now: u64| {
            store
                .open_judging(order_pool, [order; 32], [order; 32], now)
                .unwrap();
            for judge in [31, 32] {
                fixture
                    .vote(order_pool, order, judge, JudgeOutcome::Refund, now + 10)
                    .unwrap();
            }
            let signing = store
                .open_presigned_refund(order_pool, [order; 32], Some(1), now + 20)
                .unwrap();
            assert_eq!(signing.refund_sats, sats);
            let inputs = signing.sighashes.len();
            let mut done = None;
            for seed in [1, 2] {
                let signatures: Vec<[u8; 64]> = signing
                    .sighashes
                    .iter()
                    .map(|sighash| sign_refund(seed, *sighash))
                    .collect();
                done = Some(
                    store
                        .submit_refund_signatures(order_pool, [order; 32], key(seed), &signatures)
                        .unwrap(),
                );
            }
            let done = done.unwrap();
            assert!(done.complete);
            assert!(
                store
                    .record_refund_confirmed(
                        order_pool,
                        [order; 32],
                        done.txid,
                        6,
                        6,
                        now + 30,
                        &secret(SEQUENCER),
                    )
                    .unwrap()
            );
            let paid = done.signed_transaction.unwrap();
            let before = store
                .pool_registration(head.pool_id)
                .unwrap()
                .unwrap()
                .record
                .collateral_sats;
            let next = successor_of(head, &paid, 1);
            let registered = store
                .register_successor_pool(
                    head.pool_id,
                    &next,
                    &paid,
                    SuccessionReason::RefundPaid,
                    0,
                    now + 40,
                    &fixture.successor_verifier(head.pool_id, &paid, 1, script.clone()),
                    &secret(SEQUENCER),
                )
                .unwrap();
            // The pool loses the refund and its fee, nothing more.
            assert_eq!(
                registered.record.collateral_sats,
                before - sats - signing.miner_fee_sats
            );
            (next, inputs)
        };
    let status = |pool: [u8; 32], now: u64| store.pool_status(pool, now).unwrap().unwrap();

    // Refund one: 200,000 sats. With room for its refund's fee at the
    // ceiling it took more notes than 200,000 / 50,000.
    fixture.order_sats.set(200_000);
    fixture.appealed_order(first_pool, 61, 100);
    let (second, notes_used) = refund(first_pool, 61, 200_000, &collateral, 4_000);
    assert!(notes_used > 4);
    let short = status(second.pool_id, 4_100);
    assert!(short.below_stage_size && !short.below_floor);

    // The short pool keeps taking orders, with a smaller limit. Refund two:
    // 150,000 sats.
    fixture.order_sats.set(150_000);
    fixture.appealed_order(second.pool_id, 62, 5_000);
    let (third, _) = refund(second.pool_id, 62, 150_000, &second, 9_000);
    let shorter = status(third.pool_id, 9_100);
    assert!(shorter.below_stage_size && !shorter.below_floor);
    assert!(shorter.aggregate_cap_sats < short.aggregate_cap_sats);
    assert!(short.aggregate_cap_sats < status(first_pool, 50).aggregate_cap_sats);

    // A small order is opened and stays open, then a third order of 160,000.
    // Both are appealed.
    fixture.order_sats.set(1_000);
    let small = fixture.open_order(third.pool_id, 70, 10_000);
    fixture.order_sats.set(160_000);
    let large = fixture.open_order(third.pool_id, 63, 11_000);
    fixture.order_sats.set(1_000);
    fixture.appeal(third.pool_id, 70, 10_000, small, 10_000 + 3_330);
    fixture.order_sats.set(160_000);
    fixture.appeal(third.pool_id, 63, 11_000, large, 11_000 + 3_330);

    // Refund three takes the pool below half of 1,000,000.
    let (fourth, _) = refund(third.pool_id, 63, 160_000, &third, 15_000);
    let below = status(fourth.pool_id, 15_100);
    assert!(below.below_floor && below.below_stage_size);
    // It is still verified collateral and nothing is halted or paused.
    assert!(below.collateral_verified && !below.halted && !below.paused);
    // It takes no new order, however small.
    fixture.order_sats.set(1_000);
    assert!(matches!(
        store.submit_intent(&fixture.intent(fourth.pool_id, PAYER, 71, 15_100), 15_105),
        Err(SequencerStoreError::PoolBelowFloor)
    ));

    // The order that was already open is still protected: it is judged and
    // refunded in full, from its own note, in the pool below its floor.
    let (fifth, _) = refund(third.pool_id, 70, 1_000, &fourth, 16_000);
    assert!(status(fifth.pool_id, 16_100).below_floor);
    let old = status(third.pool_id, 16_100);
    assert_eq!((old.orders_refunded, old.open_exposure_sats), (2, 0));

    // Only the provider's top-ups reopen it: one short note at a time back
    // to a full 50,000, the first also replacing the notes the refunds
    // spent, until the pool holds twenty full notes, 1,000,000, again.
    let mut head = fifth;
    let mut at = 17_000;
    loop {
        let notes = store.pool_notes(head.pool_id).unwrap().unwrap();
        if notes.notes.iter().all(|note| note.value_sats == 50_000) {
            break;
        }
        let top_up = store
            .open_top_up(
                &head,
                &[TopUpFunding {
                    outpoint: PoolOutPointV1 {
                        txid: [77; 32],
                        vout: at as u32,
                    },
                    value_sats: 600_000,
                    script_pubkey: refund_script(),
                }],
                1_000_000,
                Some(refund_script()),
                1_000,
                546,
                at,
            )
            .unwrap();
        for seed in [provider_seed(store, head.pool_id), 1, 2] {
            store
                .submit_top_up_signature(head.pool_id, key(seed), sign_refund(seed, top_up.sighash))
                .unwrap();
        }
        let signed = store
            .submit_top_up_witness(head.pool_id, 1, &[vec![1_u8; 72], vec![2_u8; 33]])
            .unwrap()
            .signed_transaction
            .unwrap();
        store
            .record_top_up_broadcast(head.pool_id, at + 100)
            .unwrap();
        let next = successor_of(&head, &signed, 0);
        let registered = store
            .register_successor_pool(
                head.pool_id,
                &next,
                &signed,
                SuccessionReason::TopUp,
                0,
                at + 200,
                &fixture.successor_verifier(head.pool_id, &signed, 0, script.clone()),
                &secret(SEQUENCER),
            )
            .unwrap();
        assert_eq!(
            registered.record.collateral_sats,
            top_up.new_collateral_sats
        );
        store.close_finished_top_ups(at + 300).unwrap();
        head = next;
        at += 1_000;
    }
    let reopened = status(head.pool_id, at);
    assert!(!reopened.below_floor && !reopened.below_stage_size);
    assert_eq!(
        reopened.aggregate_cap_sats,
        status(first_pool, 50).aggregate_cap_sats
    );
    store
        .submit_intent(&fixture.intent(head.pool_id, PAYER, 72, at), at + 5)
        .unwrap();
}

#[test]
fn a_head_is_signed_when_the_record_moves_and_only_key_holders_can_countersign_it() {
    use absl_protocol::ledger_head::{JudgeListV1, heads_conflict, judge_lists_commitment};
    let (fixture, pool_id) = stage_two("ledger-heads");
    let store = &fixture.store;
    for seed in 52..=57 {
        fixture.register_payer(seed);
    }
    let sign = |height: u32, now: u64| {
        store
            .advance_ledger_head(pool_id, height, now, &secret(SEQUENCER))
            .unwrap()
    };
    assert!(store.ledger_head(pool_id).unwrap().is_none());

    // The first head: a registered pool with nothing in it yet.
    let empty = sign(1_000, 50).unwrap();
    assert_eq!(
        (
            empty.record.block_sequence,
            empty.record.event_count,
            empty.record.judge_list_count
        ),
        (0, 0, 0)
    );
    // Nothing moved: no new head, however much later it is asked for.
    assert!(sign(1_001, 60).is_none());
    assert!(sign(1_050, 5_000).is_none());

    // An order is accepted and appealed: one block, one event.
    let appealed_at = fixture.appealed_order(pool_id, 61, 100);
    let appealed = sign(1_060, appealed_at + 10).unwrap();
    assert_eq!(
        (appealed.record.block_sequence, appealed.record.event_count),
        (1, 1)
    );
    assert_eq!(heads_conflict(&empty, &appealed), Ok(None));

    // The appeal is seen and the judge list is fixed: the head commits to it
    // at the height it was fixed, before any draw block exists.
    store
        .open_due_judging(CHAIN, 1_060, [1; 32], appealed_at + 20)
        .unwrap();
    let listed = sign(1_060, appealed_at + 30).unwrap();
    let (_, rounds) = store
        .judging_candidates(pool_id, [61; 32])
        .unwrap()
        .unwrap();
    assert_eq!(listed.record.judge_list_count, 1);
    assert_eq!(listed.record.chain_height, 1_060);
    assert_eq!(
        listed.record.judge_lists_commitment,
        judge_lists_commitment(&[JudgeListV1 {
            order_id: [61; 32],
            round: 1,
            candidates: rounds[0].1.clone(),
        }])
    );
    assert_eq!(heads_conflict(&appealed, &listed), Ok(None));
    // Drawing the judges adds no block, event or list: no new head.
    store
        .open_due_judging(CHAIN, 1_061, [2; 32], appealed_at + 40)
        .unwrap();
    assert!(sign(1_061, appealed_at + 50).is_none());

    let (latest, countersigned) = store.ledger_head(pool_id).unwrap().unwrap();
    assert_eq!(latest.head, listed);
    assert!(latest.countersignatures.is_empty() && countersigned.is_none());

    // A key holder countersigns with the operator key of its seat.
    let listed_hash = listed.head_hash().unwrap();
    let submit = |head_hash: [u8; 32], witness: ([u8; 32], [u8; 64])| {
        store.submit_head_countersignature(
            pool_id,
            head_hash,
            witness.0,
            witness.1,
            appealed_at + 60,
        )
    };
    let held = submit(listed_hash, listed.countersign(&secret(31)).unwrap()).unwrap();
    assert_eq!(held.countersignatures.len(), 1);
    // Sent twice it is still one countersignature.
    let held = submit(listed_hash, listed.countersign(&secret(31)).unwrap()).unwrap();
    assert_eq!(held.countersignatures.len(), 1);
    // Refused: a registered payer, the pool's own provider, a signature
    // made over another head, and a head the service never signed.
    for outsider in [52, 10] {
        assert!(matches!(
            submit(listed_hash, listed.countersign(&secret(outsider)).unwrap()),
            Err(SequencerStoreError::InvalidHeadCountersignature)
        ));
    }
    assert!(matches!(
        submit(listed_hash, appealed.countersign(&secret(32)).unwrap()),
        Err(SequencerStoreError::InvalidHeadCountersignature)
    ));
    assert!(matches!(
        submit([9; 32], listed.countersign(&secret(32)).unwrap()),
        Err(SequencerStoreError::UnknownLedgerHead)
    ));
    // An earlier head can still be countersigned by a key holder that is
    // catching up.
    submit(
        appealed.head_hash().unwrap(),
        appealed.countersign(&secret(33)).unwrap(),
    )
    .unwrap();
    let held = submit(listed_hash, listed.countersign(&secret(32)).unwrap()).unwrap();
    assert_eq!(held.countersignatures.len(), 2);

    // The record moves on. The newest head has no countersignature yet; the
    // last countersigned one is still shown beside it.
    fixture.open_order(pool_id, 62, appealed_at + 100);
    let moved = sign(1_070, appealed_at + 200).unwrap();
    assert_eq!(moved.record.block_sequence, 2);
    let (latest, countersigned) = store.ledger_head(pool_id).unwrap().unwrap();
    assert_eq!(latest.head, moved);
    assert!(latest.countersignatures.is_empty());
    let countersigned = countersigned.unwrap();
    assert_eq!(countersigned.head, listed);
    assert_eq!(countersigned.countersignatures.len(), 2);
    assert!(
        fixture
            .store
            .pools_with_a_record()
            .unwrap()
            .contains(&pool_id)
    );
}

/// A stage-two case with three outside judges drawn at `opened`.
fn evidence_case(name: &str) -> (Fixture, [u8; 32], u64, Vec<u8>) {
    let (fixture, pool_id) = stage_two(name);
    for seed in 52..=58 {
        fixture.register_payer(seed);
    }
    let opened = fixture.appealed_order(pool_id, 61, 100) + 100;
    let draw = fixture
        .store
        .open_judging(pool_id, [61; 32], [1; 32], opened)
        .unwrap();
    (fixture, pool_id, opened, seeds_of(&draw.judges))
}

#[test]
fn judges_vote_only_after_both_sides_filed_or_twelve_hours_passed() {
    use EvidenceParty::{Payer, Provider};
    use JudgeOutcome::Refund;
    let (fixture, pool_id, opened, judges) = evidence_case("evidence-two-clocks");
    let status = fixture
        .store
        .evidence_status(pool_id, [61; 32])
        .unwrap()
        .unwrap();
    assert_eq!(status.closes_at, opened + EVIDENCE_WINDOW_SECONDS);
    assert!(matches!(
        fixture.vote_only(pool_id, 61, judges[0], Refund, opened + 10),
        Err(SequencerStoreError::EvidenceWindowOpen)
    ));
    // The provider files. One side is not enough to open the votes.
    let filed = fixture
        .file(pool_id, 61, Provider, &[], opened + 600)
        .unwrap();
    assert_eq!(filed.filed_at, opened + 600);
    assert!(matches!(
        fixture.vote_only(pool_id, 61, judges[0], Refund, opened + 700),
        Err(SequencerStoreError::EvidenceWindowOpen)
    ));
    // Filing the same thing again changes nothing; something else is refused.
    assert_eq!(
        fixture
            .store
            .submit_evidence(&filed.record, &filed.sealed, opened + 650)
            .unwrap(),
        filed
    );
    let mut other = fixture.store.evidence_filings(pool_id, [61; 32]).unwrap();
    assert_eq!(other.len(), 1);
    let mut changed = other.remove(0);
    changed.sealed.push(0);
    assert!(matches!(
        fixture
            .store
            .submit_evidence(&changed.record, &changed.sealed, opened + 650),
        Err(SequencerStoreError::InvalidEvidence)
    ));
    // The payer files: the window closes now and the judges' 12 hours start.
    let closed = opened + 3_600;
    fixture.file(pool_id, 61, Payer, &[], closed).unwrap();
    let status = fixture
        .store
        .evidence_status(pool_id, [61; 32])
        .unwrap()
        .unwrap();
    assert_eq!(status.closes_at, closed);
    assert!(status.provider_filed && status.payer_filed);
    assert_eq!(
        fixture
            .store
            .judging(pool_id, [61; 32])
            .unwrap()
            .unwrap()
            .deadline,
        closed + JUDGE_ANSWER_WINDOW_SECONDS
    );
    assert_eq!(
        fixture
            .vote_only(pool_id, 61, judges[0], Refund, closed + 10)
            .unwrap(),
        None
    );
    // Nothing more can be filed once the window has closed.
    assert!(matches!(
        fixture.file(pool_id, 61, Payer, &[], closed + 20),
        Err(SequencerStoreError::EvidenceAlreadyFiled)
    ));
}

#[test]
fn evidence_must_be_sealed_to_exactly_the_drawn_judges_by_the_right_side() {
    use EvidenceParty::Provider;
    let (fixture, pool_id, opened, judges) = evidence_case("evidence-recipients");
    let keys: Vec<[u8; 32]> = judges.iter().map(|seed| key(*seed)).collect();
    // Missing a judge, or adding someone who was not drawn, is refused.
    assert!(matches!(
        fixture.file(pool_id, 61, Provider, &keys[..2], opened + 10),
        Err(SequencerStoreError::InvalidEvidence)
    ));
    let outsider = (52..=58).find(|seed| !judges.contains(seed)).unwrap();
    let mut wider = keys.clone();
    wider.push(key(outsider));
    assert!(matches!(
        fixture.file(pool_id, 61, Provider, &wider, opened + 10),
        Err(SequencerStoreError::InvalidEvidence)
    ));
    // Signed by someone else than the side it names: refused.
    let filed = fixture
        .file(pool_id, 61, Provider, &[], opened + 20)
        .unwrap();
    let mut record = filed.record.record.clone();
    record.party = EvidenceParty::Payer;
    record.party_key = key(10);
    record.bundle_hash = Sha256::digest(&filed.sealed).into();
    let forged = SignedEvidenceV1::sign(record, &secret(10)).unwrap();
    assert!(matches!(
        fixture
            .store
            .submit_evidence(&forged, &filed.sealed, opened + 30),
        Err(SequencerStoreError::InvalidEvidence)
    ));
    // A drawn judge can open what was filed and check it against the record.
    let opened_statement = open_statement(
        &filed.sealed,
        &filed.record.record.seal_context(),
        &secret(judges[1]),
    )
    .unwrap();
    assert_eq!(
        <[u8; 32]>::from(Sha256::digest(&opened_statement)),
        filed.record.record.statement_hash
    );
    // After twelve hours the window is closed for a side that never filed.
    assert!(matches!(
        fixture.file(
            pool_id,
            61,
            EvidenceParty::Payer,
            &[],
            opened + EVIDENCE_WINDOW_SECONDS
        ),
        Err(SequencerStoreError::EvidenceWindowClosed)
    ));
}

#[test]
fn a_side_that_files_nothing_loses_and_with_no_filings_the_judges_decide() {
    use JudgeOutcome::{NoRefund, Refund};
    // Only the provider files: a vote to refund the payer is refused.
    let (fixture, pool_id, opened, judges) = evidence_case("evidence-silent-payer");
    fixture
        .file(pool_id, 61, EvidenceParty::Provider, &[], opened + 60)
        .unwrap();
    let after = opened + EVIDENCE_WINDOW_SECONDS;
    assert!(matches!(
        fixture.vote_only(pool_id, 61, judges[0], Refund, after),
        Err(SequencerStoreError::VoteForSilentParty)
    ));
    assert_eq!(
        fixture
            .vote_only(pool_id, 61, judges[0], NoRefund, after)
            .unwrap(),
        None
    );
    // Only the payer files: the provider cannot win.
    let (fixture, pool_id, opened, judges) = evidence_case("evidence-silent-provider");
    fixture
        .file(pool_id, 61, EvidenceParty::Payer, &[], opened + 60)
        .unwrap();
    let after = opened + EVIDENCE_WINDOW_SECONDS;
    assert!(matches!(
        fixture.vote_only(pool_id, 61, judges[0], NoRefund, after),
        Err(SequencerStoreError::VoteForSilentParty)
    ));
    assert!(
        fixture
            .vote_only(pool_id, 61, judges[0], Refund, after)
            .is_ok()
    );
    // Neither side files: the judges vote freely after twelve hours.
    let (fixture, pool_id, opened, judges) = evidence_case("evidence-silent-both");
    let after = opened + EVIDENCE_WINDOW_SECONDS;
    assert!(
        fixture
            .vote_only(pool_id, 61, judges[0], NoRefund, after)
            .is_ok()
    );
    let decision = fixture
        .vote_only(pool_id, 61, judges[1], NoRefund, after + 10)
        .unwrap()
        .unwrap();
    assert_eq!(decision.record.outcome, NoRefund);
}

#[test]
fn new_judges_get_the_first_statements_again_and_no_new_side_can_join() {
    use EvidenceParty::{Payer, Provider};
    use JudgeOutcome::Refund;
    let (fixture, pool_id, opened, judges) = evidence_case("evidence-second-round");
    // Only the provider filed in the first round, and nobody voted.
    fixture
        .file(pool_id, 61, Provider, &[], opened + 60)
        .unwrap();
    let first = fixture.store.judging(pool_id, [61; 32]).unwrap().unwrap();
    let redrawn = fixture
        .store
        .advance_judging(pool_id, [61; 32], first.deadline + 1)
        .unwrap()
        .unwrap();
    assert_eq!(redrawn.round, 2);
    let second_opened = redrawn.opened_at;
    // The payer, silent in the first round, cannot file now.
    assert!(matches!(
        fixture.file(pool_id, 61, Payer, &[], second_opened + 10),
        Err(SequencerStoreError::EvidenceWindowClosed)
    ));
    // The provider seals the same statement to the new judges, which opens
    // the votes at once: it was the only side expected.
    fixture
        .file(pool_id, 61, Provider, &[], second_opened + 20)
        .unwrap();
    let status = fixture
        .store
        .evidence_status(pool_id, [61; 32])
        .unwrap()
        .unwrap();
    assert_eq!(status.round, 2);
    assert_eq!(status.closes_at, second_opened + 20);
    let new_judge = seeds_of(&redrawn.judges)[0];
    assert!(!judges.is_empty());
    assert!(matches!(
        fixture.vote_only(pool_id, 61, new_judge, Refund, second_opened + 30),
        Err(SequencerStoreError::VoteForSilentParty)
    ));
}

#[test]
fn an_order_takes_its_own_notes_and_waits_when_none_are_free() {
    // A stage-one pool: twenty notes of 50,000.
    let (fixture, pool_id) = stage_one("notes-run-out");
    let notes = fixture.store.pool_notes(pool_id).unwrap().unwrap();
    assert_eq!(notes.notes.len(), 20);
    assert_eq!(notes.full_note_sats, 50_000);
    assert!(notes.notes.iter().all(|note| note.value_sats == 50_000));
    // Twenty orders of 1,000 sats: each takes one note of its own, as 1,000
    // and its refund's fee at the ceiling fit in 50,000.
    let mut held = std::collections::HashSet::new();
    for order in 0..20_u8 {
        fixture.open_order(pool_id, 100 + order, 100 + 200 * u64::from(order));
        let given = fixture
            .store
            .order_notes(pool_id, [100 + order; 32])
            .unwrap();
        assert_eq!(given.len(), 1);
        // No note is given to two orders.
        assert!(held.insert(given[0].outpoint));
        // The provider signed each order's refund in advance.
        assert_eq!(
            fixture
                .store
                .presigned_refunds(pool_id, [100 + order; 32])
                .unwrap()
                .len(),
            3
        );
    }
    // Every note is held, though the order limit is far from reached. A
    // twenty-first order is not accepted: it waits in the queue for a note
    // to come free.
    let at = 5_000;
    let intent = fixture.intent(pool_id, PAYER, 99, at);
    fixture.store.submit_intent(&intent, at + 10).unwrap();
    assert!(
        fixture
            .store
            .commit_next_block(pool_id, at + 20, at + 20, &secret(SEQUENCER))
            .unwrap()
            .is_none()
    );
    assert!(
        fixture
            .store
            .order_notes(pool_id, [99; 32])
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_refund_signed_in_advance_must_be_the_providers_on_every_input_at_every_level() {
    let (fixture, pool_id) = stage_one("presign-checks");
    fixture.order_sats.set(50_000);
    // Open the order without the fixture's own presigning.
    let at = 100;
    let intent = fixture.intent(pool_id, PAYER, 61, at);
    fixture.store.submit_intent(&intent, at + 10).unwrap();
    fixture
        .store
        .commit_next_block(pool_id, at + 20, at + 20, &secret(SEQUENCER))
        .unwrap()
        .unwrap();
    // 50,000 sats take two notes of 50,000, for the fee room.
    assert_eq!(
        fixture.store.order_notes(pool_id, [61; 32]).unwrap().len(),
        2
    );
    let levels = fixture
        .store
        .refunds_to_presign(&intent, REFUND_SALT, &refund_script())
        .unwrap();
    assert_eq!(levels.len(), 3);
    assert!(levels.iter().all(|level| level.sighashes.len() == 2));
    let sign_all = |seed: u8| -> Vec<Vec<[u8; 64]>> {
        levels
            .iter()
            .map(|level| {
                level
                    .sighashes
                    .iter()
                    .map(|sighash| sign_refund(seed, *sighash))
                    .collect()
            })
            .collect()
    };
    // Another script than the one the payer committed to is refused.
    let mut other = refund_script();
    other[3] ^= 1;
    assert!(matches!(
        fixture
            .store
            .refunds_to_presign(&intent, REFUND_SALT, &other),
        Err(SequencerStoreError::InvalidRefundDestination)
    ));
    // A key holder's signatures, a missing level, a missing input, or one
    // wrong signature are all refused.
    let good = sign_all(10);
    let mut wrong_input = good.clone();
    wrong_input[2][1] = sign_refund(10, [5; 32]);
    let mut short_input = good.clone();
    short_input[0].pop();
    for bad in [sign_all(1), good[..2].to_vec(), short_input, wrong_input] {
        assert!(matches!(
            fixture
                .store
                .presign_refunds(&intent, REFUND_SALT, &refund_script(), &bad),
            Err(SequencerStoreError::InvalidPresignedRefund)
        ));
    }
    assert!(
        fixture
            .store
            .presigned_refunds(pool_id, [61; 32])
            .unwrap()
            .is_empty()
    );
    // The provider's signatures on every input at every level are kept,
    // cheapest first; the same set again changes nothing.
    let kept = fixture
        .store
        .presign_refunds(&intent, REFUND_SALT, &refund_script(), &good)
        .unwrap();
    assert_eq!(
        kept.iter().map(|level| level.feerate).collect::<Vec<_>>(),
        vec![2, 15, 100]
    );
    assert_eq!(
        fixture
            .store
            .presign_refunds(&intent, REFUND_SALT, &refund_script(), &good)
            .unwrap(),
        kept
    );
}

#[test]
fn a_leaving_provider_takes_no_orders_waits_out_the_appeals_and_is_released_with_the_key_holders() {
    use absl_adapters::sequencer::EXIT_APPEAL_WINDOW_SECONDS;
    use miniscript::bitcoin::{Transaction, consensus::deserialize};
    assert_eq!(EXIT_APPEAL_WINDOW_SECONDS, 21 * 24 * 60 * 60);
    let (fixture, pool_id) = stage_one("exit");
    let store = &fixture.store;
    // An order is appealed before the provider asks to leave.
    let appealed_at = fixture.appealed_order(pool_id, 61, 100);
    let asked = appealed_at + 100;
    assert!(matches!(
        store.open_exit_release(pool_id, &refund_script(), 2, asked),
        Err(SequencerStoreError::ExitNotRequested)
    ));
    let exit = store
        .request_exit(pool_id, EXIT_APPEAL_WINDOW_SECONDS, asked)
        .unwrap();
    assert_eq!(exit.release_after, asked + EXIT_APPEAL_WINDOW_SECONDS);
    // Asking again changes nothing.
    assert_eq!(
        store
            .request_exit(pool_id, EXIT_APPEAL_WINDOW_SECONDS, asked + 50)
            .unwrap(),
        exit
    );
    // From now on the pool takes no new orders.
    assert!(matches!(
        store.submit_intent(&fixture.intent(pool_id, PAYER, 70, asked + 10), asked + 15),
        Err(SequencerStoreError::PoolExiting)
    ));
    // Nothing is released while payers can still appeal.
    let after = exit.release_after;
    assert!(matches!(
        store.open_exit_release(pool_id, &refund_script(), 2, after - 1),
        Err(SequencerStoreError::ExitWindowOpen)
    ));
    // Nor while an appeal is open.
    assert!(matches!(
        store.open_exit_release(pool_id, &refund_script(), 2, after),
        Err(SequencerStoreError::ExitBlockedByOpenItems)
    ));
    // The appeal is ruled: no refund. Nothing is open any more.
    store
        .open_judging(pool_id, [61; 32], [61; 32], after + 10)
        .unwrap();
    for judge in [31, 32] {
        fixture
            .vote(pool_id, 61, judge, JudgeOutcome::NoRefund, after + 20)
            .unwrap();
    }
    let opened = store
        .open_exit_release(pool_id, &refund_script(), 2, after + 30)
        .unwrap();
    let release = opened.release.clone().unwrap();
    // Every note of the pool goes to the provider's address in one
    // transaction; the fee comes out of the notes.
    let tx: Transaction = deserialize(&release.raw_transaction).unwrap();
    assert_eq!(tx.input.len(), 20);
    assert_eq!(tx.output.len(), 1);
    assert_eq!(
        tx.output[0].script_pubkey.as_bytes(),
        refund_script().as_slice()
    );
    assert_eq!(release.released_sats + release.miner_fee_sats, 1_000_000);
    assert_eq!(release.sighashes.len(), 20);
    let sign_all = |seed: u8| -> Vec<[u8; 64]> {
        release
            .sighashes
            .iter()
            .map(|sighash| sign_refund(seed, *sighash))
            .collect()
    };
    // Someone who is neither the provider nor a key holder counts for
    // nothing; nor does a signature on only some inputs.
    assert!(matches!(
        store.submit_exit_signatures(pool_id, key(99), &sign_all(99)),
        Err(SequencerStoreError::InvalidExitRelease)
    ));
    assert!(matches!(
        store.submit_exit_signatures(pool_id, key(1), &sign_all(1)[..19]),
        Err(SequencerStoreError::InvalidExitRelease)
    ));
    // The key holders alone do not complete it.
    let mut state = None;
    for seed in [1, 2, 3] {
        state = Some(
            store
                .submit_exit_signatures(pool_id, key(seed), &sign_all(seed))
                .unwrap(),
        );
    }
    assert!(!state.unwrap().release.unwrap().complete);
    assert!(store.exit_releases_to_broadcast().unwrap().is_empty());
    // With the provider's signatures it is complete and goes to the nodes.
    let done = store
        .submit_exit_signatures(pool_id, key(10), &sign_all(10))
        .unwrap()
        .release
        .unwrap();
    assert!(done.complete && done.provider_signed);
    let signed: Transaction = deserialize(done.signed_transaction.as_deref().unwrap()).unwrap();
    // Each input carries the provider and exactly two key holders.
    assert!(
        signed.input.iter().all(|input| input
            .witness
            .iter()
            .filter(|item| item.len() == 64)
            .count()
            == 3)
    );
    assert_eq!(store.exit_releases_to_broadcast().unwrap().len(), 1);
    assert!(
        !store
            .record_exit_release(pool_id, 0, 6, after + 40)
            .unwrap()
    );
    assert!(
        store
            .record_exit_release(pool_id, 6, 6, after + 50)
            .unwrap()
    );
    assert!(store.exit_releases_to_broadcast().unwrap().is_empty());
    let finished = store
        .exit_status(pool_id)
        .unwrap()
        .unwrap()
        .release
        .unwrap();
    assert_eq!(
        (finished.broadcast_at, finished.released_at),
        (Some(after + 40), Some(after + 50))
    );
}

#[test]
fn free_notes_are_renewed_by_the_provider_and_key_holders_and_old_notes_back_no_new_orders() {
    use absl_adapters::sequencer::{
        NOTE_NO_ORDERS_AFTER_BLOCKS, NOTE_RENEW_AFTER_BLOCKS, SuccessionReason,
    };
    use miniscript::bitcoin::{Transaction, consensus::deserialize, hashes::Hash};
    assert_eq!(NOTE_RENEW_AFTER_BLOCKS, 17_520);
    assert_eq!(NOTE_NO_ORDERS_AFTER_BLOCKS, 21_900);
    let (fixture, pool_id) = stage_one("renewal");
    let store = &fixture.store;
    let (request, script) = request_for(10, &[1, 2, 3], 42);
    // Each note's age is known: the mock nodes show it six blocks deep at
    // tip 1,000, so it was made in block 995.
    let ages = store.note_ages(pool_id).unwrap().unwrap();
    assert_eq!(ages.notes.len(), 20);
    assert!(ages.notes.iter().all(|age| age.made_at_height == Some(995)));
    assert_eq!(ages.renew_from_height(), Some(995 + 17_520));
    assert_eq!(ages.no_orders_from_height(), Some(995 + 21_900));
    assert_eq!(ages.door_opens_height(), Some(995 + 26_280));
    store.record_chain_tip(995 + 17_519).unwrap();
    assert!(!store.note_ages(pool_id).unwrap().unwrap().due());
    store.record_chain_tip(995 + 17_520).unwrap();
    assert!(store.note_ages(pool_id).unwrap().unwrap().due());

    // One order holds a note: its refund was signed in advance and spends
    // exactly that note, so it is not renewed.
    fixture.open_order(pool_id, 61, 100);
    let held = store.order_notes(pool_id, [61; 32]).unwrap();
    assert_eq!(held.len(), 1);

    // Five months on, old notes back no new order.
    store.record_chain_tip(995 + 21_900).unwrap();
    let at = 2_000;
    store
        .submit_intent(&fixture.intent(pool_id, PAYER, 62, at), at + 10)
        .unwrap();
    assert!(
        store
            .commit_next_block(pool_id, at + 20, at + 20, &secret(SEQUENCER))
            .unwrap()
            .is_none()
    );
    assert!(store.order_notes(pool_id, [62; 32]).unwrap().is_empty());

    // The provider asks for a renewal: every free note, made again at the
    // pool's script; the fee comes out of the last note.
    assert!(matches!(
        store.submit_renewal_signatures(pool_id, key(1), &[[0; 64]]),
        Err(SequencerStoreError::RenewalNotOpen)
    ));
    let renewal = store.open_note_renewal(pool_id, 2, at + 100).unwrap();
    assert_eq!(
        store.open_note_renewal(pool_id, 2, at + 200).unwrap(),
        renewal
    );
    let tx: Transaction = deserialize(&renewal.raw_transaction).unwrap();
    assert_eq!((tx.input.len(), tx.output.len()), (19, 19));
    assert!(
        tx.input
            .iter()
            .all(|input| input.previous_output != held[0].outpoint)
    );
    assert!(
        tx.output
            .iter()
            .all(|output| output.script_pubkey.as_bytes() == script.as_slice())
    );
    assert!(
        tx.output[..18]
            .iter()
            .all(|output| output.value.to_sat() == 50_000)
    );
    assert_eq!(
        tx.output[18].value.to_sat(),
        50_000 - renewal.miner_fee_sats
    );
    assert_eq!(renewal.renewed_sats + renewal.miner_fee_sats, 19 * 50_000);
    // While it is out, no top-up starts and the provider cannot be
    // released.
    assert!(store.exit_status(pool_id).unwrap().is_none());

    let sign_all = |seed: u8| -> Vec<[u8; 64]> {
        renewal
            .sighashes
            .iter()
            .map(|sighash| sign_refund(seed, *sighash))
            .collect()
    };
    assert!(matches!(
        store.submit_renewal_signatures(pool_id, key(99), &sign_all(99)),
        Err(SequencerStoreError::InvalidRenewal)
    ));
    // The key holders alone do not complete it.
    for seed in [1, 2, 3] {
        assert!(
            !store
                .submit_renewal_signatures(pool_id, key(seed), &sign_all(seed))
                .unwrap()
                .complete
        );
    }
    assert!(store.renewals_to_broadcast().unwrap().is_empty());
    let done = store
        .submit_renewal_signatures(pool_id, key(10), &sign_all(10))
        .unwrap();
    assert!(done.complete && done.provider_signed);
    let signed = done.signed_transaction.clone().unwrap();
    assert_eq!(
        store.renewals_to_broadcast().unwrap(),
        vec![(pool_id, signed.clone())]
    );
    store.record_renewal_broadcast(pool_id, at + 300).unwrap();

    // Six blocks deep: the renewed notes and the held one are the pool.
    let renewed = successor_of(&request, &signed, 0);
    let verifier = fixture.successor_verifier(pool_id, &signed, 0, script.clone());
    // A renewal claimed as a top-up is refused.
    assert!(matches!(
        store.register_successor_pool(
            pool_id,
            &renewed,
            &signed,
            SuccessionReason::TopUp,
            0,
            at + 400,
            &verifier,
            &secret(SEQUENCER),
        ),
        Err(SequencerStoreError::InvalidSuccession)
    ));
    let registered = store
        .register_successor_pool(
            pool_id,
            &renewed,
            &signed,
            SuccessionReason::Renewal,
            0,
            at + 400,
            &verifier,
            &secret(SEQUENCER),
        )
        .unwrap();
    assert_eq!(
        registered.record.collateral_sats,
        1_000_000 - renewal.miner_fee_sats
    );
    assert_eq!(store.collateral_pool(pool_id).unwrap(), renewed.pool_id);
    let notes = store.pool_notes(renewed.pool_id).unwrap().unwrap();
    assert_eq!(notes.notes.len(), 20);
    assert!(notes.notes.contains(&held[0]));
    let txid = deserialize::<Transaction>(&signed)
        .unwrap()
        .compute_txid()
        .to_byte_array();
    assert_eq!(
        notes
            .notes
            .iter()
            .filter(|note| note.outpoint.txid.to_byte_array() == txid)
            .count(),
        19
    );
    // The renewal is done; nothing is left to broadcast.
    assert!(store.note_renewal(renewed.pool_id).unwrap().is_none());
    assert!(store.renewals_to_broadcast().unwrap().is_empty());
}

#[test]
fn a_decided_refund_drops_a_renewal_not_yet_with_the_nodes_and_an_exit_blocks_one() {
    let (fixture, pool_id) = stage_one("renewal-refund");
    let store = &fixture.store;
    let appealed_at = fixture.appealed_order(pool_id, 61, 100);
    store
        .open_note_renewal(pool_id, 2, appealed_at + 10)
        .unwrap();
    // The case is ruled a refund: the round starts, and the renewal is
    // dropped instead of going to the nodes.
    store
        .open_judging(pool_id, [61; 32], [61; 32], appealed_at + 20)
        .unwrap();
    for judge in [31, 32] {
        fixture
            .vote(pool_id, 61, judge, JudgeOutcome::Refund, appealed_at + 30)
            .unwrap();
    }
    let _ = store.renewals_to_broadcast().unwrap();
    assert!(store.renewals_to_broadcast().unwrap().is_empty());
    assert!(matches!(
        store.open_note_renewal(pool_id, 2, appealed_at + 40),
        Err(SequencerStoreError::RenewalBlocked)
    ));

    let (fixture, pool_id) = stage_one("renewal-exit");
    fixture.store.request_exit(pool_id, 60, 1_000).unwrap();
    assert!(matches!(
        fixture.store.open_note_renewal(pool_id, 2, 1_010),
        Err(SequencerStoreError::RenewalBlocked)
    ));
}

fn statement_delay(
    fixture: &Fixture,
    pool_id: [u8; 32],
    order: u8,
    party: EvidenceParty,
    requested_at: u64,
    at: u64,
) -> Result<absl_adapters::sequencer::EvidenceStatus, SequencerStoreError> {
    use absl_protocol::statement_delay::{SignedStatementDelayV1, StatementDelayV1};
    let seed = match party {
        EvidenceParty::Provider => provider_seed(&fixture.store, pool_id),
        EvidenceParty::Payer => PAYER,
    };
    let note = SignedStatementDelayV1::sign(
        StatementDelayV1 {
            chain_genesis_hash: CHAIN,
            pool_id,
            order_id: [order; 32],
            round: 1,
            party,
            party_key: key(seed),
            requested_at,
            issued_at: at,
        },
        &secret(seed),
    )
    .unwrap();
    fixture.store.submit_statement_delay(&note, at)
}

#[test]
fn a_side_whose_statement_was_asked_for_but_not_received_gets_twelve_hours_more_once() {
    use EvidenceParty::{Payer, Provider};
    use JudgeOutcome::{NoRefund, Refund};
    use absl_adapters::sequencer::STATEMENT_DELAY_EXTENSION_SECONDS;
    use absl_protocol::provider_rails::RailGroup;
    let (fixture, pool_id, opened, judges) = evidence_case("evidence-delay");
    // An order with no bank rail is mobile money: 12 hours.
    let status = fixture
        .store
        .evidence_status(pool_id, [61; 32])
        .unwrap()
        .unwrap();
    assert_eq!(status.rail_group, RailGroup::MobileMoney);
    assert_eq!(status.window_seconds, 12 * 60 * 60);
    let deadline = fixture
        .store
        .judging(pool_id, [61; 32])
        .unwrap()
        .unwrap()
        .deadline;
    // The provider files. The payer asked its operator for the statement
    // and has not got it: the window and the judges' deadline move 12 hours.
    fixture
        .file(pool_id, 61, Provider, &[], opened + 600)
        .unwrap();
    let status = statement_delay(&fixture, pool_id, 61, Payer, opened + 300, opened + 700).unwrap();
    assert_eq!(STATEMENT_DELAY_EXTENSION_SECONDS, 12 * 60 * 60);
    assert_eq!(status.window_seconds, 24 * 60 * 60);
    assert_eq!(status.closes_at, opened + 24 * 60 * 60);
    assert!(status.payer_delayed && !status.provider_delayed);
    assert_eq!(
        fixture
            .store
            .judging(pool_id, [61; 32])
            .unwrap()
            .unwrap()
            .deadline,
        deadline + 12 * 60 * 60
    );
    // The same note again changes nothing; a different one is refused.
    assert_eq!(
        statement_delay(&fixture, pool_id, 61, Payer, opened + 300, opened + 700).unwrap(),
        status
    );
    assert!(matches!(
        statement_delay(&fixture, pool_id, 61, Payer, opened + 301, opened + 800),
        Err(SequencerStoreError::StatementAlreadyDelayed)
    ));
    // A side that has filed has nothing to wait for.
    assert!(matches!(
        statement_delay(&fixture, pool_id, 61, Provider, opened + 300, opened + 800),
        Err(SequencerStoreError::EvidenceWindowClosed)
    ));
    // Thirteen hours in, votes still wait: the payer has its extra time.
    assert!(matches!(
        fixture.vote_only(pool_id, 61, judges[0], Refund, opened + 13 * 60 * 60),
        Err(SequencerStoreError::EvidenceWindowOpen)
    ));
    // The statement never comes: the payer files nothing and still loses.
    let after = opened + 24 * 60 * 60 + 10;
    assert!(matches!(
        fixture.file(pool_id, 61, Payer, &[], after),
        Err(SequencerStoreError::EvidenceWindowClosed)
    ));
    assert!(matches!(
        fixture.vote_only(pool_id, 61, judges[0], Refund, after),
        Err(SequencerStoreError::VoteForSilentParty)
    ));
    assert_eq!(
        fixture
            .vote_only(pool_id, 61, judges[0], NoRefund, after)
            .unwrap(),
        None
    );
}

#[test]
fn an_order_on_a_bank_rail_gives_each_side_forty_eight_hours() {
    use JudgeOutcome::Refund;
    use absl_protocol::provider_rails::RailGroup;
    let (fixture, pool_id) = stage_two("evidence-bank");
    for seed in 52..=58 {
        fixture.register_payer(seed);
    }
    let appealed = fixture.appealed_order(pool_id, 61, 100);
    // The order was accepted on a bank rail, whose proof is the bank's
    // statement.
    rusqlite::Connection::open(&fixture.path)
        .unwrap()
        .execute(
            "INSERT INTO sequencer_order_rails(pool_id, order_id, rail_name, rail_id, proof, rails_sequence) VALUES(?1, ?2, 'crdb-tz', ?3, 2, 1)",
            rusqlite::params![pool_id.as_slice(), [61_u8; 32].as_slice(), [7_u8; 32].as_slice()],
        )
        .unwrap();
    let opened = appealed + 100;
    let draw = fixture
        .store
        .open_judging(pool_id, [61; 32], [1; 32], opened)
        .unwrap();
    let judges = seeds_of(&draw.judges);
    let status = fixture
        .store
        .evidence_status(pool_id, [61; 32])
        .unwrap()
        .unwrap();
    assert_eq!(status.rail_group, RailGroup::Bank);
    assert_eq!(status.window_seconds, 48 * 60 * 60);
    assert_eq!(status.closes_at, opened + 48 * 60 * 60);
    assert_eq!(
        draw.deadline,
        opened + 48 * 60 * 60 + JUDGE_ANSWER_WINDOW_SECONDS
    );
    assert!(matches!(
        fixture.vote_only(pool_id, 61, judges[0], Refund, opened + 13 * 60 * 60),
        Err(SequencerStoreError::EvidenceWindowOpen)
    ));
}

/// Two heads the sequencer signed for one pool that cannot both be true.
fn sequencer_fault(signer: u8) -> absl_protocol::sequencer_handover::SequencerFaultV1 {
    use absl_protocol::ledger_head::{LedgerHeadV1, SignedLedgerHeadV1};
    let head = |fork: u8| {
        SignedLedgerHeadV1::sign(
            LedgerHeadV1 {
                chain_genesis_hash: CHAIN,
                pool_id: [0x44; 32],
                sequencer_key: key(signer),
                block_sequence: 3,
                block_hash: [fork; 32],
                event_count: 0,
                event_hash: [0; 32],
                judge_list_count: 0,
                judge_lists_commitment: [5; 32],
                chain_height: 1_000,
                issued_at: 500,
            },
            &secret(signer),
        )
        .unwrap()
    };
    absl_protocol::sequencer_handover::SequencerFaultV1::new(head(1), head(2)).unwrap()
}

fn handover_approval(
    pool_id: [u8; 32],
    committee: u8,
    new_sequencer: u8,
    last_head_hash: [u8; 32],
    fault: &absl_protocol::sequencer_handover::SequencerFaultV1,
) -> absl_protocol::sequencer_handover::SignedSequencerHandoverV1 {
    use absl_protocol::sequencer_handover::{SequencerHandoverV1, SignedSequencerHandoverV1};
    SignedSequencerHandoverV1::sign(
        SequencerHandoverV1 {
            chain_genesis_hash: CHAIN,
            pool_id,
            old_sequencer_key: key(SEQUENCER),
            new_sequencer_key: key(new_sequencer),
            fault_hash: fault.fault_hash().unwrap(),
            last_head_hash,
            committee_key: key(committee),
            issued_at: 9_000,
        },
        &secret(committee),
    )
    .unwrap()
}

#[test]
fn a_proven_fault_freezes_the_key_but_appeals_and_refunds_already_promised_go_on() {
    use JudgeOutcome::Refund;
    let (fixture, pool_id) = stage_one("fault-freeze");
    let appealed_at = fixture.appealed_order(pool_id, 61, 100);
    // Heads signed by another key prove nothing against this one.
    let other = fixture
        .store
        .report_fault(&sequencer_fault(23), 1_000)
        .unwrap();
    assert_eq!(other.sequencer_key, key(23));
    assert_eq!(fixture.store.frozen_key(key(SEQUENCER)).unwrap(), None);
    let frozen = fixture
        .store
        .report_fault(&sequencer_fault(SEQUENCER), 1_000)
        .unwrap();
    assert_eq!(frozen.conflict, "TwoBlocksAtOneSequence");
    // Showing the proof again changes nothing.
    assert_eq!(
        fixture
            .store
            .report_fault(&sequencer_fault(SEQUENCER), 2_000)
            .unwrap(),
        frozen
    );
    // No new orders, no new blocks, no new pools, no new heads.
    let at = appealed_at + 50;
    assert_eq!(
        fixture
            .store
            .advance_ledger_head(pool_id, 1_000, at, &secret(SEQUENCER))
            .unwrap(),
        None
    );
    assert!(matches!(
        fixture
            .store
            .submit_intent(&fixture.intent(pool_id, PAYER, 62, at), at + 10),
        Err(SequencerStoreError::SequencerKeyFrozen)
    ));
    assert_eq!(
        fixture
            .store
            .commit_next_block(pool_id, at + 20, at + 20, &secret(SEQUENCER))
            .unwrap(),
        None
    );
    fixture.admit_provider(12);
    assert!(matches!(
        fixture.open_pool_for(
            12,
            &[1, 2, 3],
            43,
            1_000_000,
            &[
                seat_for(12, 31, 1, SeatHolderClass::Provider),
                seat_for(12, 32, 2, SeatHolderClass::Provider),
                seat_for(12, 33, 3, SeatHolderClass::Provider),
            ]
        ),
        Err(SequencerStoreError::SequencerKeyFrozen)
    ));
    // The order under appeal cannot be handed over yet.
    let fault = sequencer_fault(SEQUENCER);
    let approvals: Vec<_> = [1, 2]
        .into_iter()
        .map(|committee| handover_approval(pool_id, committee, 23, [0; 32], &fault))
        .collect();
    assert!(matches!(
        fixture.store.hand_over_pool(&fault, &approvals, at),
        Err(SequencerStoreError::HandoverBlockedByOpenItems)
    ));
    // The appeal is judged and the refund the provider signed in advance
    // goes out for the key holders to sign, as before.
    let opened = at + 100;
    fixture
        .store
        .open_judging(pool_id, [61; 32], [1; 32], opened)
        .unwrap();
    assert_eq!(
        fixture.vote(pool_id, 61, 31, Refund, opened + 10).unwrap(),
        None
    );
    assert!(
        fixture
            .vote(pool_id, 61, 32, Refund, opened + 20)
            .unwrap()
            .is_some()
    );
    fixture
        .store
        .record_refund_destination(
            &fixture.intent(pool_id, PAYER, 61, 100),
            REFUND_SALT,
            &refund_script(),
        )
        .unwrap();
    let signing = fixture
        .store
        .open_presigned_refund(pool_id, [61; 32], Some(1), opened + 30)
        .unwrap();
    assert!(signing.provider_signed);
    let mut done = None;
    for seed in [1, 2] {
        done = Some(
            fixture
                .store
                .submit_refund_signature(
                    pool_id,
                    [61; 32],
                    key(seed),
                    sign_refund(seed, signing.sighash),
                )
                .unwrap(),
        );
    }
    assert!(done.unwrap().complete);
    // Leaving still works too.
    assert!(fixture.store.request_exit(pool_id, 60, opened + 40).is_ok());
}

#[test]
fn key_holders_hand_a_pool_with_nothing_open_to_a_new_sequencer_key() {
    const NEW_SEQUENCER: u8 = 23;
    let (fixture, pool_id) = stage_one("fault-handover");
    let fault = sequencer_fault(SEQUENCER);
    let approve =
        |committee: u8| handover_approval(pool_id, committee, NEW_SEQUENCER, [0; 32], &fault);
    // One key holder of three is not enough, nor is a key without a seat.
    assert!(matches!(
        fixture.store.hand_over_pool(&fault, &[approve(1)], 1_000),
        Err(SequencerStoreError::InvalidHandover)
    ));
    assert!(matches!(
        fixture
            .store
            .hand_over_pool(&fault, &[approve(1), approve(9)], 1_000),
        Err(SequencerStoreError::InvalidHandover)
    ));
    // The approvals must name the pool's latest head; it has none yet.
    assert!(matches!(
        fixture.store.hand_over_pool(
            &fault,
            &[
                handover_approval(pool_id, 1, NEW_SEQUENCER, [8; 32], &fault),
                handover_approval(pool_id, 2, NEW_SEQUENCER, [8; 32], &fault),
            ],
            1_000
        ),
        Err(SequencerStoreError::InvalidHandover)
    ));
    let approvals = vec![approve(1), approve(3)];
    let moved = fixture
        .store
        .hand_over_pool(&fault, &approvals, 1_000)
        .unwrap();
    assert_eq!(moved.approved.new_sequencer_key, key(NEW_SEQUENCER));
    let mut expected = vec![key(1), key(3)];
    expected.sort_unstable();
    assert_eq!(moved.approved.approved_by, expected);
    assert_eq!(fixture.store.handed_over_pools().unwrap(), vec![pool_id]);
    assert!(fixture.store.frozen_key(key(SEQUENCER)).unwrap().is_some());
    // The old service does nothing more for the pool.
    assert!(matches!(
        fixture.store.request_exit(pool_id, 60, 1_100),
        Err(SequencerStoreError::PoolHandedOver)
    ));

    // The new service takes the pool on with the same approvals. Its notes
    // are as the old service left them: one is short after a fee.
    let path = std::env::temp_dir().join(format!(
        "absl-committee-fault-new-{}.sqlite3",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let store = SqliteSequencerStore::open(&path, key(NEW_SEQUENCER)).unwrap();
    for seed in [10, 31, 32, 33] {
        store
            .admit_provider(
                &SignedProviderAdmissionV1::sign(
                    ProviderAdmissionV1 {
                        chain_genesis_hash: CHAIN,
                        provider_key: key(seed),
                        registrar_key: key(NEW_SEQUENCER),
                        identity_commitment: [seed; 32],
                        registered_at: 1,
                        valid_until: 30 * 86_400 + 1,
                    },
                    &secret(seed),
                    &secret(NEW_SEQUENCER),
                )
                .unwrap(),
                100,
            )
            .unwrap();
    }
    let (request, script_pubkey) = request_for(10, &[1, 2, 3], 42);
    let core = MockCore {
        utxo: CoreUtxo {
            value_sats: 50_000,
            confirmations: 6,
            script_pubkey,
            coinbase: false,
        },
        values: vec![(request.outpoints[0], 42_926)],
    };
    let registry = Arc::new(SqliteOutpointRegistry::open(&path).unwrap());
    let verifier = BitcoinCoreQuorumVerifier::new(
        Arc::new(core.clone()),
        [1; 32],
        Arc::new(core),
        [2; 32],
        registry,
    )
    .unwrap();
    let take = |approvals: &[_]| {
        store.take_over_pool(
            &request,
            0,
            400_000,
            &provider_seats(3),
            &fault,
            approvals,
            1_200,
            &verifier,
            &secret(NEW_SEQUENCER),
        )
    };
    // Approvals for another new key do not count here.
    assert!(matches!(
        take(&[
            handover_approval(pool_id, 1, 24, [0; 32], &fault),
            handover_approval(pool_id, 2, 24, [0; 32], &fault),
        ]),
        Err(SequencerStoreError::InvalidHandover)
    ));
    let (registration, record) = take(&approvals).unwrap();
    assert_eq!(registration.record.sequencer_key, key(NEW_SEQUENCER));
    assert_eq!(registration.record.collateral_sats, 19 * 50_000 + 42_926);
    assert_eq!(record.approved.old_sequencer_key, key(SEQUENCER));
    assert_eq!(store.handover(pool_id).unwrap().unwrap(), record);
    // The new service knows the old key is not to be trusted, and is not
    // frozen itself.
    assert!(store.frozen_key(key(SEQUENCER)).unwrap().is_some());
    assert!(store.frozen_key(key(NEW_SEQUENCER)).unwrap().is_none());
    assert!(store.handed_over_pools().unwrap().is_empty());
    // And it runs the pool: the provider can leave through it.
    assert!(store.request_exit(pool_id, 60, 1_300).is_ok());
    let _ = std::fs::remove_file(&path);
}

fn takeover_confirmation(
    pool_id: [u8; 32],
    committee: u8,
    new_sequencer: u8,
    silence: u64,
) -> absl_protocol::sequencer_takeover::SignedSequencerTakeoverV1 {
    use absl_protocol::sequencer_takeover::{SequencerTakeoverV1, SignedSequencerTakeoverV1};
    SignedSequencerTakeoverV1::sign(
        SequencerTakeoverV1 {
            chain_genesis_hash: CHAIN,
            pool_id,
            old_sequencer_key: key(SEQUENCER),
            new_sequencer_key: key(new_sequencer),
            last_head_hash: [0; 32],
            committee_key: key(committee),
            last_seen_alive_at: 1_000,
            silence_seconds: silence,
            issued_at: 1_000 + silence + u64::from(committee),
        },
        &secret(committee),
    )
    .unwrap()
}

#[test]
fn a_standby_carries_a_silent_pool_on_once_enough_key_holders_confirm() {
    const STANDBY: u8 = 23;
    let (fixture, pool_id) = stage_one("takeover-old");
    fixture
        .store
        .record_standbys(pool_id, &[(key(STANDBY), "127.0.0.1:18091".to_owned())])
        .unwrap();
    // The pool's own key is no standby of it.
    assert!(
        fixture
            .store
            .record_standbys(pool_id, &[(key(SEQUENCER), "x:1".to_owned())])
            .is_err()
    );
    assert_eq!(
        fixture.store.standbys(pool_id).unwrap(),
        vec![(key(STANDBY), "127.0.0.1:18091".to_owned())]
    );
    let confirm = |committee| takeover_confirmation(pool_id, committee, STANDBY, 600);

    // The standby keeps one confirmation per key holder.
    let path = std::env::temp_dir().join(format!(
        "absl-committee-takeover-new-{}.sqlite3",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let store = SqliteSequencerStore::open(&path, key(STANDBY)).unwrap();
    assert_eq!(
        store.add_takeover_confirmation(&confirm(1)).unwrap().len(),
        1
    );
    assert_eq!(
        store.add_takeover_confirmation(&confirm(1)).unwrap().len(),
        1
    );
    // A confirmation for another standby is not kept here.
    assert!(
        store
            .add_takeover_confirmation(&takeover_confirmation(pool_id, 2, 24, 600))
            .is_err()
    );
    let both = store.add_takeover_confirmation(&confirm(3)).unwrap();
    assert_eq!(both.len(), 2);

    for seed in [10, 31, 32, 33] {
        store
            .admit_provider(
                &SignedProviderAdmissionV1::sign(
                    ProviderAdmissionV1 {
                        chain_genesis_hash: CHAIN,
                        provider_key: key(seed),
                        registrar_key: key(STANDBY),
                        identity_commitment: [seed; 32],
                        registered_at: 1,
                        valid_until: 30 * 86_400 + 1,
                    },
                    &secret(seed),
                    &secret(STANDBY),
                )
                .unwrap(),
                100,
            )
            .unwrap();
    }
    // The free notes, at the same script, as the standby copied them.
    let (request, script_pubkey) = request_for(10, &[1, 2, 3], 44);
    let core = MockCore {
        utxo: CoreUtxo {
            value_sats: 50_000,
            confirmations: 6,
            script_pubkey,
            coinbase: false,
        },
        values: Vec::new(),
    };
    let registry = Arc::new(SqliteOutpointRegistry::open(&path).unwrap());
    let verifier = BitcoinCoreQuorumVerifier::new(
        Arc::new(core.clone()),
        [1; 32],
        Arc::new(core),
        [2; 32],
        registry,
    )
    .unwrap();
    let take = |confirmations: &[_], silence| {
        store.take_over_silent_pool(
            pool_id,
            &request,
            0,
            400_000,
            &provider_seats(3),
            &[key(STANDBY)],
            silence,
            confirmations,
            1_700,
            &verifier,
            &secret(STANDBY),
        )
    };
    // One key holder of three is not enough; a pool that wants a longer
    // silence than the key holders waited is not taken.
    assert!(matches!(
        take(&both[..1], 600),
        Err(SequencerStoreError::InvalidTakeover)
    ));
    assert!(matches!(
        take(&both, 900),
        Err(SequencerStoreError::InvalidTakeover)
    ));
    let (registration, record) = take(&both, 600).unwrap();
    assert_eq!(registration.record.sequencer_key, key(STANDBY));
    assert_eq!(record.approved.old_sequencer_key, key(SEQUENCER));
    assert_eq!(record.new_pool_id, Some(request.pool_id));
    assert_eq!(store.takeover(request.pool_id).unwrap().unwrap(), record);
    // The silent service asks by the old pool's id.
    assert_eq!(store.takeover(pool_id).unwrap().unwrap(), record);
    assert!(store.request_exit(request.pool_id, 60, 1_800).is_ok());

    // The silent service, answering again, learns of it and stops.
    assert!(matches!(
        fixture.store.record_takeover_out(&both[..1], 600, 2_000),
        Err(SequencerStoreError::InvalidTakeover)
    ));
    let out = fixture
        .store
        .record_takeover_out(&both, 600, 2_000)
        .unwrap();
    assert_eq!(out.approved.new_sequencer_key, key(STANDBY));
    assert_eq!(fixture.store.handed_over_pools().unwrap(), vec![pool_id]);
    assert!(matches!(
        fixture.store.request_exit(pool_id, 60, 2_100),
        Err(SequencerStoreError::PoolHandedOver)
    ));
    let _ = std::fs::remove_file(&path);
}

/// Provider 10 delivers the order's package and the payer accepts the offer.
fn deliver_and_accept(
    store: &SqliteSequencerStore,
    intent: &SignedOrderIntentV1,
    block_sequence: u64,
    queue_sequence: u64,
    at: u64,
) {
    use absl_adapters::sequencer::ProviderOrderPackage;
    use absl_protocol::{
        fiat_offer::{
            DeliveryClass, DeliveryKind, FiatOfferV1, SignedFiatOfferV1, rail_id,
            recipient_commitment,
        },
        invoice_binding::{InvoiceBindingV1, SignedInvoiceBindingV1},
        terms::TermsV2,
    };
    let order = &intent.intent;
    let block = store
        .block(order.pool_id, block_sequence)
        .unwrap()
        .unwrap();
    let terms = TermsV2 {
        chain_genesis_hash: order.chain_genesis_hash,
        order_id: order.order_id,
        invoice_payment_hash: Sha256::digest([0x42; 32]).into(),
        sats_amount: order.sats_amount,
        invoice_created_at: at,
        invoice_expiry: at + 50,
        window_seconds: 900,
        refund_onchain_commit: order.refund_commitment,
        collateral_set_hash: order.pool_id,
        collateral_policy_hash: store
            .pool_registration(order.pool_id)
            .unwrap()
            .unwrap()
            .record
            .collateral_policy_hash,
        provider_key_epoch: 1,
        log_key_ref: key(10),
        ln_payee_node_id: secp256k1::PublicKey::from_secret_key(&Secp256k1::new(), &secret(24))
            .serialize(),
        parameter_set_hash: [9; 32],
    };
    let binding = SignedInvoiceBindingV1::sign(
        InvoiceBindingV1 {
            chain_genesis_hash: order.chain_genesis_hash,
            pool_id: order.pool_id,
            accepted_block_hash: block.block.block_hash().unwrap(),
            block_sequence,
            queue_sequence,
            order_id: order.order_id,
            sats_amount: order.sats_amount,
            request_commitment: intent.request_commitment().unwrap(),
            terms_digest: terms.digest().unwrap(),
            provider_key: key(10),
        },
        &secret(10),
    )
    .unwrap();
    let rail = rail_id("mpesa-tz").unwrap();
    let offer = SignedFiatOfferV1::sign(
        FiatOfferV1 {
            chain_genesis_hash: order.chain_genesis_hash,
            pool_id: order.pool_id,
            order_id: order.order_id,
            sats_amount: order.sats_amount,
            request_commitment: intent.request_commitment().unwrap(),
            terms_digest: terms.digest().unwrap(),
            provider_key: key(10),
            payer_key: intent.wallet_key,
            currency: *b"TZS",
            local_amount_minor: 150_000,
            rail_id: rail,
            delivery_kind: DeliveryKind::Money,
            delivery_class: DeliveryClass::Fast,
            delivery_window_seconds: 900,
            recipient_commitment: recipient_commitment(&rail, &[0x5a; 32], b"+255700000001")
                .unwrap(),
            issued_at: at,
            expires_at: at + 50,
        },
        &secret(10),
    )
    .unwrap();
    let bolt11 = absl_adapters::bolt11::sign_invoice(
        absl_adapters::bolt11::InvoiceNetwork::Signet,
        terms.sats_amount,
        terms.invoice_created_at,
        u32::try_from(terms.invoice_expiry - terms.invoice_created_at).unwrap(),
        terms.invoice_payment_hash,
        [3; 32],
        "ABSL test order",
        &secret(24),
    )
    .unwrap()
    .bolt11;
    let package = ProviderOrderPackage {
        bolt11,
        terms,
        binding,
        offer,
    };
    store
        .deliver_order_package(order.pool_id, order.order_id, &package, at)
        .unwrap();
    let accepted = package.offer.accept(&secret(PAYER), at + 5).unwrap();
    store
        .accept_order_offer(order.pool_id, order.order_id, &accepted, at + 5)
        .unwrap();
}

#[test]
fn a_standby_finishes_the_orders_open_at_a_silent_service_with_its_own_key() {
    use miniscript::bitcoin::hashes::Hash;

    const STANDBY: u8 = 23;
    let (fixture, pool_id) = stage_one("carry-old");
    {
        use absl_protocol::provider_rails::{
            ListedRail, ProviderRailsV1, RailProof, SignedProviderRailsV1,
        };
        let rails = SignedProviderRailsV1::sign(
            ProviderRailsV1 {
                chain_genesis_hash: CHAIN,
                provider_key: key(10),
                sequence: 1,
                issued_at: 50,
                rails: vec![ListedRail {
                    name: "mpesa-tz".into(),
                    currency: *b"TZS",
                    proof: RailProof::OperatorStatement,
                }],
            },
            &secret(10),
        )
        .unwrap();
        assert!(fixture.store.publish_provider_rails(&rails, 50).unwrap());
    }
    fixture
        .store
        .record_standbys(pool_id, &[(key(STANDBY), "127.0.0.1:18091".to_owned())])
        .unwrap();
    // Two orders are open when the service goes silent: one the provider
    // reported paid, one it never answered.
    let paid = fixture.open_order(pool_id, 51, 2_000);
    let silent = fixture.open_order(pool_id, 52, 2_100);
    // A third the payer accepted, but the provider had not reported yet.
    let accepted = fixture.open_order(pool_id, 53, 2_200);
    deliver_and_accept(
        &fixture.store,
        &fixture.intent(pool_id, PAYER, 53, 2_200),
        accepted.0,
        accepted.1,
        2_230,
    );
    let commitment = |order: u8, at| {
        fixture
            .intent(pool_id, PAYER, order, at)
            .request_commitment()
            .unwrap()
    };
    deliver_and_accept(
        &fixture.store,
        &fixture.intent(pool_id, PAYER, 51, 2_000),
        paid.0,
        paid.1,
        2_030,
    );
    let paid_at = 2_400;
    fixture
        .store
        .append_order_action(
            &PoolOrderActionV1::sign(
                CHAIN,
                pool_id,
                paid.0,
                paid.1,
                [51; 32],
                1_000,
                commitment(51, 2_000),
                PoolOrderActionKind::FiatPaid,
                &secret(10),
            )
            .unwrap(),
            paid_at,
            &secret(SEQUENCER),
        )
        .unwrap();
    let head = fixture
        .store
        .advance_ledger_head(pool_id, 100, 2_500, &secret(SEQUENCER))
        .unwrap()
        .unwrap();
    let head_hash = head.head_hash().unwrap();

    // The standby's copy, as the active service hands it over.
    let snapshot = fixture.store.carry_snapshot(pool_id).unwrap();
    assert_eq!(snapshot.pool_id, pool_id);
    assert_eq!(snapshot.head_hash, head_hash);
    let text = snapshot.to_json().to_string();
    // Nothing of the order relay goes to the standby.
    assert!(!text.contains("sequencer_order_relay"));
    assert!(!text.contains("sequencer_payment_proofs"));

    let path = std::env::temp_dir().join(format!(
        "absl-committee-carry-new-{}.sqlite3",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let store = SqliteSequencerStore::open(&path, key(STANDBY)).unwrap();
    store
        .store_carry_snapshot(
            &absl_adapters::sequencer::CarrySnapshot::from_json(
                &serde_json::from_str(&text).unwrap(),
            )
            .unwrap(),
            2_600,
        )
        .unwrap();
    for seed in [10, 31, 32, 33] {
        store
            .admit_provider(
                &SignedProviderAdmissionV1::sign(
                    ProviderAdmissionV1 {
                        chain_genesis_hash: CHAIN,
                        provider_key: key(seed),
                        registrar_key: key(STANDBY),
                        identity_commitment: [seed; 32],
                        registered_at: 1,
                        valid_until: 30 * 86_400 + 1,
                    },
                    &secret(seed),
                    &secret(STANDBY),
                )
                .unwrap(),
                100,
            )
            .unwrap();
    }
    // The key holders confirm at the head they last countersigned.
    let confirm = |committee: u8| {
        use absl_protocol::sequencer_takeover::{SequencerTakeoverV1, SignedSequencerTakeoverV1};
        SignedSequencerTakeoverV1::sign(
            SequencerTakeoverV1 {
                chain_genesis_hash: CHAIN,
                pool_id,
                old_sequencer_key: key(SEQUENCER),
                new_sequencer_key: key(STANDBY),
                last_head_hash: head_hash,
                committee_key: key(committee),
                last_seen_alive_at: 2_500,
                silence_seconds: 600,
                issued_at: 3_200 + u64::from(committee),
            },
            &secret(committee),
        )
        .unwrap()
    };
    store.add_takeover_confirmation(&confirm(1)).unwrap();
    let confirmations = store.add_takeover_confirmation(&confirm(2)).unwrap();

    // The free notes become the standby's own pool.
    let held: Vec<PoolOutPointV1> = [51_u8, 52, 53]
        .iter()
        .flat_map(|order| fixture.store.order_notes(pool_id, [*order; 32]).unwrap())
        .map(|note| PoolOutPointV1 {
            txid: note.outpoint.txid.to_byte_array(),
            vout: note.outpoint.vout,
        })
        .collect();
    assert_eq!(held.len(), 3);
    let (mut request, script_pubkey) = request_for(10, &[1, 2, 3], 42);
    request.outpoints.retain(|outpoint| !held.contains(outpoint));
    request.pool_id = PoolRegistrationV1::derive_pool_id(
        &CHAIN,
        &request.provider_key,
        &request.collateral_policy_hash,
        &PoolRegistrationV1::outpoint_set_commitment(&request.outpoints).unwrap(),
    );
    let core = MockCore {
        utxo: CoreUtxo {
            value_sats: 50_000,
            confirmations: 6,
            script_pubkey,
            coinbase: false,
        },
        values: Vec::new(),
    };
    let registry = Arc::new(SqliteOutpointRegistry::open(&path).unwrap());
    let verifier = BitcoinCoreQuorumVerifier::new(
        Arc::new(core.clone()),
        [1; 32],
        Arc::new(core),
        [2; 32],
        registry,
    )
    .unwrap();
    // Without a takeover, nothing is adopted.
    assert!(matches!(
        store.adopt_carried_orders(pool_id, 3_300),
        Err(SequencerStoreError::InvalidCarry)
    ));
    store
        .take_over_silent_pool(
            pool_id,
            &request,
            0,
            400_000,
            &provider_seats(3),
            &[key(STANDBY)],
            600,
            &confirmations,
            3_300,
            &verifier,
            &secret(STANDBY),
        )
        .unwrap();
    let carried = store.adopt_carried_orders(pool_id, 3_300).unwrap();
    assert_eq!(carried, vec![[51; 32], [52; 32], [53; 32]]);
    // Only once.
    assert!(store.adopt_carried_orders(pool_id, 3_300).is_err());
    assert_eq!(store.adopted_pools().unwrap(), vec![pool_id]);
    // The adopted pool keeps only the notes its open orders hold.
    let left = store.pool_notes(pool_id).unwrap().unwrap();
    assert_eq!(left.notes.len(), 3);
    assert_eq!(
        store.presigned_refunds(pool_id, [52; 32]).unwrap().len(),
        3
    );

    // It takes no new orders and gets no new blocks here.
    let intent = fixture.intent(pool_id, PAYER, 60, 3_400);
    assert!(matches!(
        store.submit_intent(&intent, 3_410),
        Err(SequencerStoreError::PoolHandedOver)
    ));
    assert!(
        store
            .commit_next_block(pool_id, 3_420, 3_420, &secret(STANDBY))
            .unwrap()
            .is_none()
    );

    // The paid order is released once its appeal window ends, under the
    // standby's key.
    assert!(
        store
            .release_due_orders(pool_id, paid_at + 1_799, &secret(STANDBY))
            .unwrap()
            .is_empty()
    );
    let released = store
        .release_due_orders(pool_id, paid_at + 1_800, &secret(STANDBY))
        .unwrap();
    assert_eq!(released.len(), 1);
    assert_eq!(released[0].record.action.order_id, [51; 32]);
    released[0].verify(&key(STANDBY)).unwrap();

    // The payer of the silent order appeals at the standby.
    let appealed_at = 2_100 + 20 + 600 + 45 * 60 + 10;
    let appeal = PoolOrderActionV1::sign(
        CHAIN,
        pool_id,
        silent.0,
        silent.1,
        [52; 32],
        1_000,
        commitment(52, 2_100),
        PoolOrderActionKind::Appeal,
        &secret(PAYER),
    )
    .unwrap();
    let event = store
        .append_order_action(&appeal, appealed_at, &secret(STANDBY))
        .unwrap();
    event.verify(&key(STANDBY)).unwrap();

    // The provider reports the accepted order paid at the standby, which
    // holds only that the payer accepted, not the offer.
    let reported = store
        .append_order_action(
            &PoolOrderActionV1::sign(
                CHAIN,
                pool_id,
                accepted.0,
                accepted.1,
                [53; 32],
                1_000,
                commitment(53, 2_200),
                PoolOrderActionKind::FiatPaid,
                &secret(10),
            )
            .unwrap(),
            appealed_at + 5,
            &secret(STANDBY),
        )
        .unwrap();
    reported.verify(&key(STANDBY)).unwrap();

    // The whole record reads back: the old key's events, then the standby's.
    let events = store.order_events(pool_id, 0).unwrap();
    assert_eq!(events.len(), 4);
    events[0].verify(&key(SEQUENCER)).unwrap();
    for event in &events[1..] {
        event.verify(&key(STANDBY)).unwrap();
    }
    // The standby signs the pool's next heads.
    let next = store
        .advance_ledger_head(pool_id, 101, 6_000, &secret(STANDBY))
        .unwrap()
        .unwrap();
    assert_eq!(next.record.sequencer_key, key(STANDBY));
    assert_eq!(next.record.event_count, 4);

    // A copy that does not end at the head the key holders named is refused.
    let path2 = std::env::temp_dir().join(format!(
        "absl-committee-carry-stale-{}.sqlite3",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path2);
    let other = SqliteSequencerStore::open(&path2, key(STANDBY)).unwrap();
    let mut stale = absl_adapters::sequencer::CarrySnapshot::from_json(
        &serde_json::from_str(&text).unwrap(),
    )
    .unwrap();
    stale.head_hash = [9; 32];
    other.store_carry_snapshot(&stale, 2_600).unwrap();
    assert!(other.adopt_carried_orders(pool_id, 3_300).is_err());
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&path2);
}

#[test]
fn a_block_counts_only_once_enough_key_holders_sign_it() {
    use absl_protocol::block_signature::{
        BlockSignatureV1, PROPOSAL_RETRY_SECONDS, SignedBlockSignatureV1,
    };
    let (fixture, pool_id) = stage_one("cosign");
    assert!(fixture.store.blocks_need_key_holders(pool_id).unwrap());
    let intent = fixture.intent(pool_id, PAYER, 61, 2_000);
    fixture.store.submit_intent(&intent, 2_010).unwrap();
    // Nothing waits: no proposal.
    let other = fixture.intent(pool_id, PAYER, 62, 2_090);
    let proposal = fixture
        .store
        .propose_block(pool_id, 2_020, 2_020, &secret(SEQUENCER))
        .unwrap()
        .unwrap();
    assert_eq!(proposal.needed, 2);
    assert_eq!(proposal.block.block.entries.len(), 1);
    let hash = proposal.block.block.block_hash().unwrap();
    let sign = |committee: u8, block_hash: [u8; 32]| {
        SignedBlockSignatureV1::sign(
            BlockSignatureV1 {
                chain_genesis_hash: CHAIN,
                pool_id,
                block_sequence: proposal.block.block.sequence,
                block_hash,
                committee_key: key(committee),
                signed_at: 2_030,
                event_count: proposal.event_count,
                event_hash: proposal.event_hash,
            },
            &secret(committee),
        )
        .unwrap()
    };
    // The same proposal comes back while it is young.
    let again = fixture
        .store
        .propose_block(pool_id, 2_040, 2_040, &secret(SEQUENCER))
        .unwrap()
        .unwrap();
    assert_eq!(again.block.block.block_hash().unwrap(), hash);
    // No block is stored before the key holders sign.
    assert!(fixture.store.block(pool_id, 1).unwrap().is_none());
    // A key that holds no seat, or a signature on another block, is refused.
    assert!(matches!(
        fixture.store.add_block_signature(&sign(40, hash)),
        Err(SequencerStoreError::InvalidBlockSignature)
    ));
    assert!(matches!(
        fixture.store.add_block_signature(&sign(1, [7; 32])),
        Err(SequencerStoreError::InvalidBlockSignature)
    ));
    // One key holder is not enough at stage one; the second stores it.
    assert!(fixture.store.add_block_signature(&sign(1, hash)).unwrap().is_none());
    let stored = fixture
        .store
        .add_block_signature(&sign(2, hash))
        .unwrap()
        .unwrap();
    assert_eq!(stored.block.block_hash().unwrap(), hash);
    assert!(fixture.store.block(pool_id, 1).unwrap().is_some());
    assert_eq!(fixture.store.block_signatures(pool_id, 1).unwrap().len(), 2);
    assert!(fixture.store.block_proposal(pool_id).unwrap().is_none());
    assert!(fixture.store.waiting_orders(pool_id).unwrap().is_empty());

    // A proposal nobody completes is made again with the orders waiting then.
    fixture.store.submit_intent(&other, 2_100).unwrap();
    let first = fixture
        .store
        .propose_block(pool_id, 2_110, 2_110, &secret(SEQUENCER))
        .unwrap()
        .unwrap();
    assert_eq!(first.block.block.sequence, 2);
    let later = fixture.intent(pool_id, PAYER, 63, 2_120);
    fixture.store.submit_intent(&later, 2_125).unwrap();
    assert_eq!(fixture.store.waiting_orders(pool_id).unwrap().len(), 2);
    let retried = fixture
        .store
        .propose_block(
            pool_id,
            2_110 + PROPOSAL_RETRY_SECONDS,
            2_110 + PROPOSAL_RETRY_SECONDS,
            &secret(SEQUENCER),
        )
        .unwrap()
        .unwrap();
    assert_eq!(retried.block.block.sequence, 2);
    assert_eq!(retried.block.block.entries.len(), 2);
    assert_ne!(
        retried.block.block.block_hash().unwrap(),
        first.block.block.block_hash().unwrap()
    );
}

#[test]
fn key_holders_pin_order_events_with_blocks_even_with_no_new_orders() {
    use absl_protocol::block_signature::{BlockSignatureV1, SignedBlockSignatureV1};
    let (fixture, pool_id) = stage_one("cosign-events");
    // An order through the block the key holders sign.
    fixture
        .store
        .submit_intent(&fixture.intent(pool_id, PAYER, 71, 2_000), 2_010)
        .unwrap();
    let sign = |proposal: &absl_adapters::sequencer::BlockProposal,
                committee: u8,
                event_count: u64| {
        SignedBlockSignatureV1::sign(
            BlockSignatureV1 {
                chain_genesis_hash: CHAIN,
                pool_id,
                block_sequence: proposal.block.block.sequence,
                block_hash: proposal.block.block.block_hash().unwrap(),
                committee_key: key(committee),
                signed_at: 2_030,
                event_count,
                event_hash: proposal.event_hash,
            },
            &secret(committee),
        )
        .unwrap()
    };
    let first = fixture
        .store
        .propose_block(pool_id, 2_020, 2_020, &secret(SEQUENCER))
        .unwrap()
        .unwrap();
    assert_eq!(first.event_count, 0);
    fixture.store.add_block_signature(&sign(&first, 1, 0)).unwrap();
    let block = fixture.store.add_block_signature(&sign(&first, 2, 0)).unwrap().unwrap();
    fixture.presign(pool_id, 71, 2_000);
    // Nothing waits and no event happened: no block.
    assert!(
        fixture
            .store
            .propose_block(pool_id, 2_100, 2_100, &secret(SEQUENCER))
            .unwrap()
            .is_none()
    );
    // The payer appeals once the provider stays silent: an event, and an
    // empty block that pins it.
    let appealed_at = 2_020 + 600 + 45 * 60 + 10;
    let appeal = PoolOrderActionV1::sign(
        CHAIN,
        pool_id,
        block.block.sequence,
        block.block.entries[0].queue_sequence,
        [71; 32],
        1_000,
        fixture
            .intent(pool_id, PAYER, 71, 2_000)
            .request_commitment()
            .unwrap(),
        PoolOrderActionKind::Appeal,
        &secret(PAYER),
    )
    .unwrap();
    fixture
        .store
        .append_order_action(&appeal, appealed_at, &secret(SEQUENCER))
        .unwrap();
    let pinning = fixture
        .store
        .propose_block(pool_id, appealed_at + 30, appealed_at + 30, &secret(SEQUENCER))
        .unwrap()
        .unwrap();
    assert!(pinning.block.block.entries.is_empty());
    assert_eq!(pinning.event_count, 1);
    // A signature that pins another event position is refused.
    assert!(matches!(
        fixture.store.add_block_signature(&sign(&pinning, 1, 2)),
        Err(SequencerStoreError::InvalidBlockSignature)
    ));
    fixture.store.add_block_signature(&sign(&pinning, 1, 1)).unwrap();
    assert!(
        fixture
            .store
            .add_block_signature(&sign(&pinning, 2, 1))
            .unwrap()
            .is_some()
    );
    // Pinned: no further block until something happens again.
    assert!(
        fixture
            .store
            .propose_block(pool_id, appealed_at + 100, appealed_at + 100, &secret(SEQUENCER))
            .unwrap()
            .is_none()
    );
}
