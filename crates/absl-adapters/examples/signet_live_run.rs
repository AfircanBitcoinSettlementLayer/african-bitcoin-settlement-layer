//! Live run against two Bitcoin Core nodes on a private Signet.
//!
//! One order is taken the whole way on real Bitcoin: a stage-one pool of
//! exactly 1,000,000 sats is funded and registered, a payer opens an order,
//! the provider stays silent, the payer appeals, the three key holders rule
//! for a refund, two of them sign, the refund transaction is broadcast and
//! confirmed six deep, the order is closed, and the leftover collateral is
//! registered as the successor pool.
//!
//! What is real: every Bitcoin fact. Both nodes must agree on each one, the
//! collateral is a real Taproot output, and the refund is a real transaction
//! the nodes validate and mine.
//!
//! What is simulated: the clock. The rules make the payer wait 45 minutes
//! before appealing, so the run passes later timestamps instead of sleeping.
//! The people are also simulated: this one program holds every key.
//!
//! Run from the repository root, with both nodes up and a wallet named
//! `test` holding mature coins on node 1:
//!
//! ```text
//! cargo run --release -p absl-adapters --example signet_live_run
//! ```
//!
//! Settings, all optional:
//!
//! - `ABSL_LIVE_BITCOIN_CLI`  default `$HOME/bitcoin/bin/bitcoin-cli`
//! - `ABSL_LIVE_NODE1_DIR`    default `$HOME/absl-signet/node1`
//! - `ABSL_LIVE_NODE2_DIR`    default `$HOME/absl-signet/node2`
//! - `ABSL_LIVE_NODE1_RPC`    default `127.0.0.1:38332`
//! - `ABSL_LIVE_NODE2_RPC`    default `127.0.0.1:38342`
//! - `ABSL_LIVE_WALLET`       default `test`
//! - `ABSL_LIVE_ORDER_SATS`   default `50000`

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Command,
    str::FromStr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use absl_adapters::{
    bitcoin::{
        BitcoinCollateralVerifier, CollateralState, PoolCollateralRequest, SqliteOutpointRegistry,
    },
    bitcoin_core::{
        BitcoinCoreClient, BitcoinCoreQuorumVerifier, BitcoinCoreRpc, REFUND_CONFIRMATIONS,
        RefundChainState,
    },
    bitcoin_descriptor::build_block7_state_descriptors_v1,
    bitcoin_script::{BLOCK7_POLICY_VERSION_V1, Block7KeyProfileV1},
    sequencer::{
        CommitteeStage, JudgeStep, REFUND_ROUND_BLOCKS, SqliteSequencerStore, SuccessionReason,
    },
};
use absl_engine::capacity::{
    FEE_CEILING_SAT_PER_VB, PAYOUT_SIZE_MODEL_V1, required_fee_reserve_sats,
};
use absl_protocol::{
    committee_seat::{
        CommitteeSeatV1, ProviderAdmissionV1, SeatHolderClass, SignedCommitteeSeatV1,
        SignedProviderAdmissionV1,
    },
    judge_vote::{JudgeOutcome, JudgeVoteV1, SignedJudgeVoteV1},
    order_intent::{OrderIntentV1, SignedOrderIntentV1},
    payer_registration::{PayerRegistrationV1, SignedPayerRegistrationV1},
    pool_lifecycle::{PoolOrderActionKind, PoolOrderActionV1},
    pool_registration::{PoolOutPointV1, PoolRegistrationV1},
    refund::refund_commitment,
};
use miniscript::bitcoin::{
    Address, Network, ScriptBuf, Transaction, Txid, consensus::deserialize, hashes::Hash,
};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use sha2::{Digest, Sha256};

/// Stage one: a pool of exactly this size, three key holders, two sign.
const POOL_SATS: u64 = 1_000_000;
const KEY_HOLDERS: usize = 3;
/// Tries per mining call. Signet blocks need real proof of work.
const MINING_TRIES: &str = "2000000000";

type Step<T> = Result<T, String>;

fn main() {
    match run() {
        Ok(()) => println!("\nLIVE RUN PASSED: every step held."),
        Err(error) => {
            println!("\nLIVE RUN FAILED: {error}");
            std::process::exit(1);
        }
    }
}

fn fail<E: std::fmt::Debug>(what: &'static str) -> impl Fn(E) -> String {
    move |error| format!("{what}: {error:?}")
}

fn setting(name: &str, default: String) -> String {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or(default)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A transaction or block id the way Bitcoin Core prints it.
fn shown(id: &[u8; 32]) -> String {
    hex(&id.iter().rev().copied().collect::<Vec<_>>())
}

fn decode_hex(text: &str) -> Step<Vec<u8>> {
    let text = text.trim();
    if text.len() % 2 != 0 {
        return Err("odd-length hex".to_owned());
    }
    (0..text.len())
        .step_by(2)
        .map(|at| {
            text.get(at..at + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .ok_or_else(|| "invalid hex".to_owned())
        })
        .collect()
}

/// Every key in the run comes from the run's own number, so each run uses a
/// new pool and never collides with an earlier one.
struct Keys {
    run: u64,
}

impl Keys {
    fn secret(&self, label: &str) -> SecretKey {
        let mut counter = 0_u32;
        loop {
            let mut hash = Sha256::new();
            hash.update(b"ABSL/SIGNET-LIVE-RUN/1\0");
            hash.update(self.run.to_be_bytes());
            hash.update(label.as_bytes());
            hash.update(counter.to_be_bytes());
            if let Ok(secret) = SecretKey::from_slice(&hash.finalize()) {
                return secret;
            }
            counter += 1;
        }
    }

    fn public(&self, label: &str) -> [u8; 32] {
        XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(
            &Secp256k1::new(),
            &self.secret(label),
        ))
        .0
        .serialize()
    }

    fn bytes(&self, label: &str) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"ABSL/SIGNET-LIVE-RUN/VALUE/1\0");
        hash.update(self.run.to_be_bytes());
        hash.update(label.as_bytes());
        hash.finalize().into()
    }
}

/// The wallet and miner side: plain `bitcoin-cli` calls to node 1. ABSL
/// itself never uses these; it only reads the two nodes over RPC.
struct Wallet {
    cli: PathBuf,
    node_dir: PathBuf,
    wallet: String,
}

impl Wallet {
    fn call(&self, wallet_call: bool, arguments: &[&str]) -> Step<String> {
        let mut command = Command::new(&self.cli);
        command
            .arg(format!("-datadir={}", self.node_dir.display()))
            .arg("-rpcclienttimeout=0");
        if wallet_call {
            command.arg(format!("-rpcwallet={}", self.wallet));
        }
        let output = command
            .args(arguments)
            .output()
            .map_err(|error| format!("could not run {}: {error}", self.cli.display()))?;
        if !output.status.success() {
            return Err(format!(
                "bitcoin-cli {} failed: {}",
                arguments.first().copied().unwrap_or_default(),
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }

    /// Load the wallet if the node was restarted since it was created.
    fn ensure_loaded(&self) -> Step<()> {
        if self.call(true, &["getwalletinfo"]).is_ok() {
            return Ok(());
        }
        self.call(false, &["loadwallet", &self.wallet])?;
        self.call(true, &["getwalletinfo"]).map(|_| ())
    }

    fn new_address(&self) -> Step<String> {
        self.call(true, &["getnewaddress", "", "bech32"])
    }

    fn raw_transaction(&self, txid: &str) -> Step<Vec<u8>> {
        decode_hex(&self.call(false, &["getrawtransaction", txid])?)
    }
}

struct Chain {
    wallet: Wallet,
    verifier: BitcoinCoreQuorumVerifier,
    mining_address: String,
}

impl Chain {
    /// Mine `blocks` blocks on node 1 and wait until both nodes show them.
    fn mine(&self, blocks: u32) -> Step<(u32, [u8; 32])> {
        let (start, _) = self.verifier.agreed_tip().map_err(fail("chain tip"))?;
        let target = start + blocks;
        let mut left = blocks;
        while left > 0 {
            let batch = left.min(12);
            self.wallet.call(
                false,
                &[
                    "generatetoaddress",
                    &batch.to_string(),
                    &self.mining_address,
                    MINING_TRIES,
                ],
            )?;
            left -= batch;
            if blocks > 12 {
                println!("        mined {} of {blocks} blocks", blocks - left);
            }
        }
        for _ in 0..600 {
            if let Ok((height, hash)) = self.verifier.agreed_tip() {
                if height >= target {
                    return Ok((height, hash));
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        Err(format!(
            "the two nodes did not both reach block {target} within two minutes"
        ))
    }

    /// Wait until both nodes report the same thing for a mempool fact.
    fn settle<T>(&self, mut read: impl FnMut() -> Option<T>) -> Option<T> {
        for _ in 0..150 {
            if let Some(value) = read() {
                return Some(value);
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        None
    }
}

fn check(condition: bool, what: &str) -> Step<()> {
    if condition {
        println!("        ok: {what}");
        Ok(())
    } else {
        Err(format!("check failed: {what}"))
    }
}

fn step(number: u32, title: &str) {
    println!("\n[{number:>2}/12] {title}");
}

#[allow(clippy::too_many_lines)]
fn run() -> Step<()> {
    let home = std::env::var("HOME").map_err(|_| "HOME is not set".to_owned())?;
    let cli = PathBuf::from(setting(
        "ABSL_LIVE_BITCOIN_CLI",
        format!("{home}/bitcoin/bin/bitcoin-cli"),
    ));
    let node1_dir = PathBuf::from(setting(
        "ABSL_LIVE_NODE1_DIR",
        format!("{home}/absl-signet/node1"),
    ));
    let node2_dir = PathBuf::from(setting(
        "ABSL_LIVE_NODE2_DIR",
        format!("{home}/absl-signet/node2"),
    ));
    let node1_rpc = setting("ABSL_LIVE_NODE1_RPC", "127.0.0.1:38332".to_owned());
    let node2_rpc = setting("ABSL_LIVE_NODE2_RPC", "127.0.0.1:38342".to_owned());
    let wallet_name = setting("ABSL_LIVE_WALLET", "test".to_owned());
    let order_sats: u64 = setting("ABSL_LIVE_ORDER_SATS", "50000".to_owned())
        .parse()
        .map_err(|_| "ABSL_LIVE_ORDER_SATS is not a number".to_owned())?;

    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(fail("system clock"))?
        .as_secs();
    let keys = Keys { run: started };
    let secp = Secp256k1::new();

    // ------------------------------------------------------------------
    step(1, "Connect to both nodes");
    let client = |address: &str, directory: &Path| -> Step<Arc<BitcoinCoreClient>> {
        let address = SocketAddr::from_str(address).map_err(fail("RPC address"))?;
        let cookie = directory.join("signet").join(".cookie");
        BitcoinCoreClient::from_cookie_file(address, "/", &cookie)
            .map(Arc::new)
            .map_err(|error| format!("cannot read {}: {error:?}", cookie.display()))
    };
    let node1 = client(&node1_rpc, &node1_dir)?;
    let node2 = client(&node2_rpc, &node2_dir)?;
    let chain_id = node1.genesis_hash().map_err(fail("node 1 genesis"))?;
    check(
        node2.genesis_hash().map_err(fail("node 2 genesis"))? == chain_id,
        "both nodes are on the same chain",
    )?;
    check(
        node1.chain_snapshot().map_err(fail("node 1 tip"))?.chain == "signet",
        "the chain is a Signet",
    )?;

    let database = node1_dir
        .parent()
        .unwrap_or(Path::new("."))
        .join(format!("absl-live-run-{started}.sqlite3"));
    let sequencer = keys.secret("sequencer");
    let sequencer_key = keys.public("sequencer");
    let store = SqliteSequencerStore::open(&database, sequencer_key).map_err(fail("database"))?;
    let registry = Arc::new(SqliteOutpointRegistry::open(&database).map_err(fail("registry"))?);
    let verifier =
        BitcoinCoreQuorumVerifier::new(node1.clone(), [1; 32], node2.clone(), [2; 32], registry)
            .map_err(fail("verifier"))?;
    let wallet = Wallet {
        cli,
        node_dir: node1_dir,
        wallet: wallet_name,
    };
    wallet.ensure_loaded()?;
    let chain = Chain {
        mining_address: wallet.new_address()?,
        wallet,
        verifier,
    };
    let (height, _) = chain.verifier.agreed_tip().map_err(fail("agreed tip"))?;
    check(
        true,
        &format!("both nodes agree on the tip, block {height}"),
    )?;
    println!("        ledger database: {}", database.display());

    // ------------------------------------------------------------------
    step(
        2,
        "Fund the collateral: exactly 1,000,000 sats to the pool's Taproot script",
    );
    let committee: Vec<String> = (1..=KEY_HOLDERS)
        .map(|n| format!("committee-{n}"))
        .collect();
    let operators: Vec<String> = (1..=KEY_HOLDERS).map(|n| format!("operator-{n}")).collect();
    let profile = Block7KeyProfileV1 {
        policy_version: BLOCK7_POLICY_VERSION_V1,
        network: Network::Signet,
        provider_key: keys.public("provider"),
        backup_key: keys.public("provider-backup"),
        committee_keys: committee.iter().map(|label| keys.public(label)).collect(),
    };
    let tweaks = [
        keys.bytes("nums-c"),
        keys.bytes("nums-e"),
        keys.bytes("nums-f"),
    ];
    let descriptors = build_block7_state_descriptors_v1(
        &profile.clone().validate().map_err(fail("key profile"))?,
        tweaks,
    )
    .map_err(fail("collateral descriptors"))?;
    let collateral_script = ScriptBuf::from_bytes(decode_hex(&descriptors.c.script_pubkey_hex)?);
    let collateral_address = Address::from_script(&collateral_script, Network::Signet)
        .map_err(fail("collateral address"))?;
    println!("        collateral address: {collateral_address}");
    let funding_txid = chain.wallet.call(
        true,
        &[
            "sendtoaddress",
            &collateral_address.to_string(),
            "0.01000000",
        ],
    )?;
    let funding: Transaction =
        deserialize(&chain.wallet.raw_transaction(&funding_txid)?).map_err(fail("funding tx"))?;
    let funding_vout = funding
        .output
        .iter()
        .position(|output| {
            output.script_pubkey == collateral_script && output.value.to_sat() == POOL_SATS
        })
        .ok_or("the funding transaction has no 1,000,000 sat collateral output")?;
    println!("        funding transaction: {funding_txid}:{funding_vout}");
    chain.mine(REFUND_CONFIRMATIONS)?;
    check(true, "the funding transaction is six blocks deep")?;

    // ------------------------------------------------------------------
    step(
        3,
        "Admit four providers and a payer, seat three key holders",
    );
    let admit = |label: &str| -> Step<()> {
        store
            .admit_provider(
                &SignedProviderAdmissionV1::sign(
                    ProviderAdmissionV1 {
                        chain_genesis_hash: chain_id,
                        provider_key: keys.public(label),
                        registrar_key: sequencer_key,
                        identity_commitment: keys.bytes(&format!("identity-{label}")),
                        registered_at: started - 60,
                        valid_until: started + 30 * 86_400,
                    },
                    &keys.secret(label),
                    &sequencer,
                )
                .map_err(fail("provider admission"))?,
                started,
            )
            .map_err(fail("admit provider"))
    };
    admit("provider")?;
    for label in &operators {
        admit(label)?;
    }
    store
        .register_payer(
            &SignedPayerRegistrationV1::sign(
                PayerRegistrationV1 {
                    chain_genesis_hash: chain_id,
                    payer_key: keys.public("payer"),
                    registrar_key: sequencer_key,
                    identity_commitment: keys.bytes("identity-payer"),
                    affiliated_provider_key: [0; 32],
                    registered_at: started - 60,
                    valid_until: started + 30 * 86_400,
                },
                &keys.secret("payer"),
                &sequencer,
            )
            .map_err(fail("payer registration"))?,
            started,
        )
        .map_err(fail("register payer"))?;
    let seats: Vec<SignedCommitteeSeatV1> = operators
        .iter()
        .zip(&committee)
        .map(|(operator, committee_key)| {
            SignedCommitteeSeatV1::sign(
                CommitteeSeatV1 {
                    chain_genesis_hash: chain_id,
                    pool_provider_key: profile.provider_key,
                    operator_key: keys.public(operator),
                    committee_key: keys.public(committee_key),
                    class: SeatHolderClass::Provider,
                    issued_at: started - 30,
                },
                &keys.secret(operator),
                &keys.secret(committee_key),
            )
            .map_err(fail("committee seat"))
        })
        .collect::<Step<_>>()?;
    check(
        store
            .admitted_provider_count(chain_id, started)
            .map_err(fail("provider count"))?
            == 4,
        "four providers are admitted, enough for stage one",
    )?;

    // ------------------------------------------------------------------
    step(4, "Register the pool: both nodes must show the collateral");
    let outpoints = vec![PoolOutPointV1 {
        txid: Txid::from_str(&funding_txid)
            .map_err(fail("funding txid"))?
            .to_byte_array(),
        vout: u32::try_from(funding_vout).map_err(fail("funding vout"))?,
    }];
    let request = PoolCollateralRequest {
        chain_genesis_hash: chain_id,
        pool_id: PoolRegistrationV1::derive_pool_id(
            &chain_id,
            &profile.provider_key,
            &descriptors.c.descriptor_hash,
            &PoolRegistrationV1::outpoint_set_commitment(&outpoints)
                .map_err(fail("outpoint commitment"))?,
        ),
        provider_key: profile.provider_key,
        collateral_policy_hash: descriptors.c.descriptor_hash,
        key_profile: profile.clone(),
        nums_tweaks: tweaks,
        state: CollateralState::C,
        outpoints,
        minimum_confirmations: REFUND_CONFIRMATIONS,
    };
    let pool_id = request.pool_id;
    // Enough reserve to refund four orders at the 100 sat/vB ceiling.
    let fee_reserve = required_fee_reserve_sats(PAYOUT_SIZE_MODEL_V1, FEE_CEILING_SAT_PER_VB, 4)
        .ok_or("fee reserve")?;
    let registration = store
        .verify_and_register_pool(
            &request,
            fee_reserve,
            (POOL_SATS - fee_reserve) / 2,
            1,
            [0; 32],
            &seats,
            started,
            &chain.verifier,
            &sequencer,
        )
        .map_err(fail("register pool"))?;
    println!("        pool id: {}", hex(&pool_id));
    check(
        registration.record.collateral_sats == POOL_SATS,
        "the registration records 1,000,000 sats of verified collateral",
    )?;
    let reading = chain
        .verifier
        .observe_feerate()
        .map_err(fail("fee reading"))?;
    store
        .record_feerate(
            chain_id,
            reading.feerate_sat_per_vb,
            reading.tip_height,
            started,
        )
        .map_err(fail("store fee reading"))?;
    let status = store
        .pool_status(pool_id, started)
        .map_err(fail("pool status"))?
        .ok_or("pool status missing")?;
    check(
        status.committee_stage == Some(CommitteeStage::One)
            && status.collateral_verified
            && status.covered
            && !status.halted,
        &format!(
            "the pool is open at stage one (fee reserve {fee_reserve}, order limit {})",
            status.aggregate_cap_sats
        ),
    )?;

    // ------------------------------------------------------------------
    step(5, &format!("The payer opens an order of {order_sats} sats"));
    let refund_address = chain.wallet.new_address()?;
    let refund_script = Address::from_str(&refund_address)
        .map_err(fail("refund address"))?
        .require_network(Network::Signet)
        .map_err(fail("refund address network"))?
        .script_pubkey();
    let refund_salt = keys.bytes("refund-salt");
    let order_id = keys.bytes("order");
    let opened_at = started + 10;
    let intent = SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: chain_id,
            pool_id,
            order_id,
            sats_amount: order_sats,
            refund_commitment: refund_commitment(&chain_id, &refund_salt, refund_script.as_bytes())
                .map_err(fail("refund commitment"))?,
            wallet_nonce: keys.bytes("wallet-nonce"),
        },
        opened_at,
        opened_at + 120,
        &keys.secret("payer"),
    )
    .map_err(fail("order intent"))?;
    let receipt = store
        .submit_intent(&intent, opened_at + 10)
        .map_err(fail("submit intent"))?;
    let block = store
        .commit_next_block(pool_id, opened_at + 20, opened_at + 20, &sequencer)
        .map_err(fail("commit block"))?
        .ok_or("no block was committed")?;
    println!("        payer's refund address (kept secret until needed): {refund_address}");
    check(
        store
            .pool_status(pool_id, opened_at + 20)
            .map_err(fail("pool status"))?
            .is_some_and(|status| status.open_exposure_sats == order_sats),
        "the order is accepted and its sats are reserved against the collateral",
    )?;

    // ------------------------------------------------------------------
    step(
        6,
        "The provider stays silent; 46 minutes later the payer appeals",
    );
    let appealed_at = opened_at + 20 + 60 + 45 * 60 + 10;
    store
        .append_order_action(
            &PoolOrderActionV1::sign(
                chain_id,
                pool_id,
                block.block.sequence,
                receipt.queue_sequence,
                order_id,
                order_sats,
                intent
                    .request_commitment()
                    .map_err(fail("request commitment"))?,
                PoolOrderActionKind::Appeal,
                &keys.secret("payer"),
            )
            .map_err(fail("appeal"))?,
            appealed_at,
            &sequencer,
        )
        .map_err(fail("record appeal"))?;
    check(
        true,
        "the appeal is on the ledger (clock simulated, see the top of this file)",
    )?;

    // ------------------------------------------------------------------
    step(
        7,
        "Judges are drawn from a block mined after the appeal was seen",
    );
    let (tip_height, tip_hash) = chain.verifier.agreed_tip().map_err(fail("agreed tip"))?;
    let drawn_early = store
        .open_due_judging(chain_id, tip_height, tip_hash, appealed_at + 30)
        .map_err(fail("note appeal"))?;
    check(
        drawn_early == 0,
        "nothing is drawn from a block that already existed",
    )?;
    let (tip_height, tip_hash) = chain.mine(1)?;
    let drawn = store
        .open_due_judging(chain_id, tip_height, tip_hash, appealed_at + 60)
        .map_err(fail("open judging"))?;
    let draw = store
        .judging(pool_id, order_id)
        .map_err(fail("read draw"))?
        .ok_or("no draw was opened")?;
    println!("        draw block: {} ({})", tip_height, shown(&tip_hash));
    check(
        drawn == 1 && draw.step == JudgeStep::KeyHolders && draw.judges.len() == KEY_HOLDERS,
        "at stage one the three key holders judge the case",
    )?;

    // ------------------------------------------------------------------
    step(8, "Votes: refund, no refund, refund. Two of three decide");
    let vote = |operator: &str, outcome: JudgeOutcome, at: u64| {
        store
            .submit_judge_vote(
                &SignedJudgeVoteV1::sign(
                    JudgeVoteV1 {
                        chain_genesis_hash: chain_id,
                        pool_id,
                        order_id,
                        round: draw.round,
                        judge_key: keys.public(operator),
                        outcome,
                        reasons_commitment: keys.bytes(&format!("reasons-{operator}")),
                        issued_at: at,
                    },
                    &keys.secret(operator),
                )
                .map_err(fail("sign vote"))?,
                at,
                &sequencer,
            )
            .map_err(fail("submit vote"))
    };
    let voted_at = appealed_at + 120;
    check(
        vote(&operators[0], JudgeOutcome::Refund, voted_at)?.is_none()
            && vote(&operators[1], JudgeOutcome::NoRefund, voted_at + 10)?.is_none(),
        "one vote each way decides nothing",
    )?;
    let decision = vote(&operators[2], JudgeOutcome::Refund, voted_at + 20)?
        .ok_or("the third vote did not decide the case")?;
    decision.verify().map_err(fail("decision signature"))?;
    check(
        decision.record.outcome == JudgeOutcome::Refund
            && (decision.record.votes_for, decision.record.panel_size) == (2, 3),
        "the signed decision is a full refund, two votes of three",
    )?;

    // ------------------------------------------------------------------
    step(
        9,
        &format!("The refund waits its round of {REFUND_ROUND_BLOCKS} blocks, then is built"),
    );
    store
        .record_refund_destination(&intent, refund_salt, refund_script.as_bytes())
        .map_err(fail("refund destination"))?;
    let requests = [request.clone()];
    let ready_at = voted_at + 60;
    let (tip_height, _) = chain.verifier.agreed_tip().map_err(fail("agreed tip"))?;
    check(
        store
            .open_due_refund_signing(&requests, tip_height, ready_at)
            .map_err(fail("start refund round"))?
            == 0,
        "the round starts; nothing is signed yet",
    )?;
    println!("        mining {REFUND_ROUND_BLOCKS} blocks, a few minutes...");
    let (tip_height, _) = chain.mine(REFUND_ROUND_BLOCKS)?;
    // A day of blocks has passed on the simulated clock.
    let signing_at = ready_at + 86_400;
    let reading = chain
        .verifier
        .observe_feerate()
        .map_err(fail("fee reading"))?;
    store
        .record_feerate(
            chain_id,
            reading.feerate_sat_per_vb,
            reading.tip_height,
            signing_at,
        )
        .map_err(fail("store fee reading"))?;
    check(
        store
            .open_due_refund_signing(&requests, tip_height, signing_at)
            .map_err(fail("open refund signing"))?
            == 1,
        "one refund transaction is put out for signing",
    )?;
    let signing = store
        .refund_signing(pool_id, order_id)
        .map_err(fail("read refund"))?
        .ok_or("no refund transaction was opened")?;
    println!(
        "        refund {} sats, miner fee {} sats, {} signatures needed",
        signing.refund_sats, signing.miner_fee_sats, signing.signatures_needed
    );
    check(
        signing.refund_sats == order_sats && signing.signatures_needed == 2,
        "it pays the order's full amount and needs two of the three keys",
    )?;

    // ------------------------------------------------------------------
    step(
        10,
        "Two key holders sign; the transaction is broadcast to both nodes",
    );
    let mut signed = None;
    for label in [&committee[0], &committee[2]] {
        let signature = secp
            .sign_schnorr_no_aux_rand(
                &secp256k1::Message::from_digest(signing.sighash),
                &Keypair::from_secret_key(&secp, &keys.secret(label)),
            )
            .serialize();
        signed = Some(
            store
                .submit_refund_signature(pool_id, order_id, keys.public(label), signature)
                .map_err(fail("refund signature"))?,
        );
    }
    let signed = signed.ok_or("no signature was submitted")?;
    let refund_tx = signed
        .signed_transaction
        .clone()
        .ok_or("two signatures did not complete the refund")?;
    let state = chain
        .verifier
        .broadcast_refund(&request, &refund_tx)
        .map_err(fail("broadcast refund"))?;
    println!("        refund transaction: {}", shown(&signed.txid));
    check(
        state == RefundChainState::Seen { confirmations: 0 },
        "node 1 accepted the refund transaction: the script, signatures and fee are valid",
    )?;
    store
        .record_refund_broadcast(pool_id, order_id, signing_at + 60)
        .map_err(fail("record broadcast"))?;
    let in_both = chain.settle(|| {
        chain
            .verifier
            .refund_chain_state(&request, signed.txid)
            .ok()
            .filter(|state| *state == RefundChainState::Seen { confirmations: 0 })
    });
    check(in_both.is_some(), "both nodes hold it in their mempools")?;
    check(
        !store
            .record_refund_confirmed(
                pool_id,
                order_id,
                signed.txid,
                0,
                REFUND_CONFIRMATIONS,
                signing_at + 70,
                &sequencer,
            )
            .map_err(fail("early confirmation"))?,
        "unconfirmed, it does not close the order",
    )?;

    // ------------------------------------------------------------------
    step(
        11,
        "Six confirmations close the order; the payer has the sats",
    );
    chain.mine(REFUND_CONFIRMATIONS)?;
    let paid_at = signing_at + 3_600;
    let state = chain
        .verifier
        .refund_chain_state(&request, signed.txid)
        .map_err(fail("refund state"))?;
    check(
        state
            == RefundChainState::Seen {
                confirmations: REFUND_CONFIRMATIONS,
            },
        "both nodes show the refund six blocks deep",
    )?;
    check(
        store
            .record_refund_confirmed(
                pool_id,
                order_id,
                signed.txid,
                REFUND_CONFIRMATIONS,
                REFUND_CONFIRMATIONS,
                paid_at,
                &sequencer,
            )
            .map_err(fail("record confirmation"))?,
        "the order is closed as refunded with a signed ledger event",
    )?;
    let payer_output = PoolOutPointV1 {
        txid: signed.txid,
        vout: 0,
    };
    for (name, node) in [("node 1", &node1), ("node 2", &node2)] {
        let output = node
            .get_txout(payer_output)
            .map_err(fail("payer output"))?
            .ok_or("the payer's output is not in the chain")?;
        check(
            output.value_sats == order_sats && output.script_pubkey == refund_script.as_bytes(),
            &format!("{name}: {order_sats} sats sit at the payer's address"),
        )?;
    }
    let status = store
        .pool_status(pool_id, paid_at)
        .map_err(fail("pool status"))?
        .ok_or("pool status missing")?;
    check(
        status.open_exposure_sats == 0 && status.orders_refunded == 1,
        "the pool shows one refunded order and nothing left open",
    )?;

    // ------------------------------------------------------------------
    step(12, "The leftover collateral becomes the successor pool");
    let observation = chain
        .verifier
        .observe_pool_spends(&request)
        .map_err(fail("observe spend"))?
        .into_iter()
        .next()
        .ok_or("the nodes do not report the collateral as spent")?;
    let leftover = observation
        .successor_candidates
        .iter()
        .filter(|candidate| candidate.state == CollateralState::C)
        .max_by_key(|candidate| candidate.outpoint.vout)
        .copied()
        .ok_or("the refund left no collateral output")?;
    let successor_outpoints = vec![leftover.outpoint];
    let successor = PoolCollateralRequest {
        pool_id: PoolRegistrationV1::derive_pool_id(
            &chain_id,
            &request.provider_key,
            &request.collateral_policy_hash,
            &PoolRegistrationV1::outpoint_set_commitment(&successor_outpoints)
                .map_err(fail("successor commitment"))?,
        ),
        outpoints: successor_outpoints,
        ..request.clone()
    };
    let registered = store
        .register_successor_pool(
            pool_id,
            &successor,
            &observation.spender.raw_transaction,
            SuccessionReason::RefundPaid,
            status
                .fee_reserve_sats
                .min(leftover.value_sats.saturating_sub(1)),
            paid_at + 60,
            &chain.verifier,
            &sequencer,
        )
        .map_err(fail("register successor"))?;
    println!("        successor pool id: {}", hex(&successor.pool_id));
    check(
        registered.record.collateral_sats == POOL_SATS - order_sats - signing.miner_fee_sats,
        &format!(
            "its collateral is 1,000,000 less the refund and the fee: {} sats",
            registered.record.collateral_sats
        ),
    )?;
    let old = store
        .pool_status(pool_id, paid_at + 60)
        .map_err(fail("old pool status"))?
        .ok_or("old pool status missing")?;
    let new = store
        .pool_status(successor.pool_id, paid_at + 60)
        .map_err(fail("new pool status"))?
        .ok_or("new pool status missing")?;
    check(
        old.successor_pool_id == Some(successor.pool_id)
            && store
                .collateral_pool(pool_id)
                .map_err(fail("collateral pool"))?
                == successor.pool_id,
        "the old pool is retired and points at its successor",
    )?;
    check(
        new.collateral_verified && new.below_stage_size && !new.below_floor && !new.halted,
        "the successor is verified and short of 1,000,000; above 500,000 it keeps taking orders",
    )?;
    chain
        .verifier
        .verify_successor_collateral(&successor)
        .map_err(fail("recheck successor"))?;

    // The ledger must rebuild to the same state from the file alone.
    drop(store);
    let reopened =
        SqliteSequencerStore::open(&database, sequencer_key).map_err(fail("reopen database"))?;
    let replayed = reopened
        .pool_status(pool_id, paid_at + 120)
        .map_err(fail("replayed status"))?
        .ok_or("replayed status missing")?;
    check(
        replayed.orders_refunded == 1 && replayed.open_exposure_sats == 0,
        "reopening the database replays the ledger to the same state",
    )?;

    println!("\nSummary");
    println!("  funding transaction   {funding_txid}");
    println!("  refund transaction    {}", shown(&signed.txid));
    println!("  refund paid           {order_sats} sats to {refund_address}");
    println!("  miner fee             {} sats", signing.miner_fee_sats);
    println!(
        "  successor collateral  {} sats",
        registered.record.collateral_sats
    );
    println!("  ledger database       {}", database.display());
    Ok(())
}
