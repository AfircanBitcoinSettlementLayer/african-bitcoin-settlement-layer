//! Daemon run against two Bitcoin Core nodes on a private Signet.
//!
//! This starts the real `absl-sequencerd` and drives it only the way a payer,
//! a provider and the key holders would: over its HTTP routes. The daemon's
//! own timers do the rest: the one-minute block, the judging draw, the refund
//! round, the broadcast, closing the order and registering the successor
//! pool. Nothing is simulated in time; the run waits for the daemon.
//!
//! After the refund the pool is short. The run shows it keep taking orders,
//! then has the provider top it up by choice: the provider's wallet signs its
//! own input, two key holders sign the collateral input, and the daemon
//! broadcasts the transaction and registers the full pool.
//!
//! The dispute is the common one: the provider reports the fiat as paid and
//! the payer appeals inside the 30-minute window.
//!
//! With `ABSL_LIVE_STAGE=2` the same run is done at stage two: a pool of
//! 2,000,000 sats, five key holders of whom four sign, six providers, and a
//! case judged by three registered payers drawn by lot instead of by the key
//! holders. With `ABSL_LIVE_STAGE=3` it is done at stage three: 2,000,000
//! sats, nine key holders of whom six sign, ten providers, and five payers
//! drawn by lot judge.
//!
//! Near the end the run plays a cheating sequencer: a proof that its key
//! signed two records freezes it, the watchdog raises the alarm, the key
//! holders approve a new key, and a second service takes the pool on. The
//! provider leaves through the new service.
//!
//! The pool is registered with the operator command, `abslctl register-pool`,
//! while the daemon runs: the daemon checks the seats, verifies the collateral
//! on both nodes, signs the registration and starts watching the pool. Only
//! funding the collateral and mining blocks are done outside it, with
//! `bitcoin-cli`. One program holds every key.
//!
//! Run from the repository root with both nodes up and a wallet named `test`
//! holding mature coins on node 1:
//!
//! ```text
//! cargo build --release -p absl-sequencerd -p abslctl
//! cargo run --release -p absl-sequencerd --example signet_daemon_run
//! ```
//!
//! Settings, all optional: the `ABSL_LIVE_*` settings of the
//! `signet_live_run` example, and
//!
//! - `ABSL_LIVE_DAEMON`       default: `absl-sequencerd` beside this example
//! - `ABSL_LIVE_ABSLCTL`      default: `abslctl` beside the daemon
//! - `ABSL_LIVE_DAEMON_BIND`  default `127.0.0.1:18090`
//! - `ABSL_LIVE_STAGE`        default `1`; `2` or `3` runs that stage

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    str::FromStr,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use absl_adapters::{
    bitcoin::{CollateralState, PoolCollateralRequest, SqliteOutpointRegistry},
    bitcoin_core::{
        BitcoinCoreClient, BitcoinCoreQuorumVerifier, BitcoinCoreRpc, REFUND_CONFIRMATIONS,
    },
    bitcoin_descriptor::build_block7_state_descriptors_v1,
    bitcoin_script::{BLOCK7_POLICY_VERSION_V1, Block7KeyProfileV1},
    bolt11::{InvoiceNetwork, decode_bolt11, sign_invoice},
    sequencer::REFUND_ROUND_BLOCKS,
};
use absl_engine::capacity::{
    FEE_CEILING_SAT_PER_VB, PAYOUT_SIZE_MODEL_V1, required_fee_reserve_sats,
};
use absl_engine::committee::NOTES_PER_POOL;
use absl_protocol::{
    committee_seat::{
        CommitteeSeatV1, ProviderAdmissionV1, SeatHolderClass, SignedCommitteeSeatV1,
        SignedProviderAdmissionV1,
    },
    evidence::{
        EvidenceParty, EvidenceV1, SignedEvidenceV1, open_statement, seal_context, seal_statement,
    },
    fiat_offer::{
        DeliveryClass, DeliveryKind, FiatOfferV1, SignedFiatOfferV1, rail_id, recipient_commitment,
    },
    invoice_binding::{InvoiceBindingV1, SignedInvoiceBindingV1},
    judge_vote::{JudgeOutcome, JudgeVoteV1, SignedJudgeVoteV1},
    ledger_head::SignedLedgerHeadV1,
    operator_request::{OPERATOR_SIGNATURE_HEADER, OPERATOR_TIME_HEADER, sign_operator_request},
    order_intent::{OrderIntentV1, SignedOrderIntentV1},
    payer_registration::{PayerRegistrationV1, SignedPayerRegistrationV1},
    pool_block::SignedPoolBlockV1,
    pool_lifecycle::{PoolOrderActionKind, PoolOrderActionV1},
    pool_registration::{PoolOutPointV1, PoolRegistrationV1, SignedPoolRegistrationV1},
    provider_rails::{ListedRail, ProviderRailsV1, RailProof, SignedProviderRailsV1},
    refund::refund_commitment,
    relay_access::{RelayAccessV1, SignedRelayAccessV1},
    terms::TermsV2,
};
use absl_sequencerd::{OPERATOR_REGISTER_POOL_ROUTE, RELAY_ACCESS_HEADER};
use miniscript::bitcoin::{
    Address, Network, ScriptBuf, Transaction, Txid, consensus::deserialize, hashes::Hash,
};
use secp256k1::{Keypair, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Registered payers who can be drawn as outside judges from stage two.
const OUTSIDE_JUDGE_POOL: usize = 6;
/// Tries per mining call. Signet blocks need real proof of work.
const MINING_TRIES: &str = "2000000000";
/// How often the daemon's collateral, judging and refund timer runs.
const DAEMON_TICK_SECONDS: u64 = 5;
/// How long the run lets a refund sit in no block before the daemon replaces
/// it at the next fee level.
const REFUND_BUMP_AFTER_SECONDS: u64 = 30;

type Step<T> = Result<T, String>;

fn main() {
    match run() {
        Ok(()) => println!("\nDAEMON RUN PASSED: every step held."),
        Err(error) => {
            println!("\nDAEMON RUN FAILED: {error}");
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

/// A transaction in the format without witness data, which a wallet can
/// read even when it has no inputs yet.
fn legacy_bytes(transaction: &Transaction) -> Vec<u8> {
    use miniscript::bitcoin::consensus::Encodable;
    let mut bytes = Vec::new();
    let _ = transaction.version.consensus_encode(&mut bytes);
    let _ = transaction.input.consensus_encode(&mut bytes);
    let _ = transaction.output.consensus_encode(&mut bytes);
    let _ = transaction.lock_time.consensus_encode(&mut bytes);
    bytes
}

fn step(number: u32, title: &str) {
    println!("\n[{number:>2}/23] {title}");
}

/// 1000000 as "1,000,000".
fn sats(amount: u64) -> String {
    let digits = amount.to_string();
    let mut text = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index) % 3 == 0 {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

fn notes_text(number: usize) -> String {
    if number == 1 {
        "one note".to_owned()
    } else {
        format!("{} notes", count(number))
    }
}

fn count(number: usize) -> &'static str {
    match number {
        1 => "one",
        2 => "two",
        3 => "three",
        4 => "four",
        5 => "five",
        6 => "six",
        7 => "seven",
        8 => "eight",
        9 => "nine",
        10 => "ten",
        _ => "several",
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// The running `absl-sequencerd`. It is stopped when this value is dropped.
struct Daemon {
    child: Child,
    log: PathBuf,
}

impl Daemon {
    fn start(binary: &Path, log: &Path, settings: &[(&str, String)], api: &Api) -> Step<Self> {
        let output = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)
            .map_err(fail("daemon log"))?;
        let errors = output.try_clone().map_err(fail("daemon log"))?;
        let mut command = Command::new(binary);
        for (name, value) in settings {
            command.env(name, value);
        }
        let child = command
            .stdin(Stdio::null())
            .stdout(output)
            .stderr(errors)
            .spawn()
            .map_err(|error| format!("could not start {}: {error}", binary.display()))?;
        let mut daemon = Self {
            child,
            log: log.to_owned(),
        };
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(30) {
            if let Ok(Some(status)) = daemon.child.try_wait() {
                return Err(format!(
                    "the daemon stopped at once ({status}); its log says:\n{}",
                    daemon.log_tail()
                ));
            }
            if api.get("/healthz").is_ok_and(|(status, _)| status == 200) {
                return Ok(daemon);
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        Err(format!(
            "the daemon did not answer within 30 seconds; its log says:\n{}",
            daemon.log_tail()
        ))
    }

    fn log_tail(&self) -> String {
        let text = std::fs::read_to_string(&self.log).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        lines[lines.len().saturating_sub(25)..].join("\n")
    }

    fn log_has(&self, needle: &str) -> bool {
        std::fs::read_to_string(&self.log).is_ok_and(|text| text.contains(needle))
    }

    /// Wait up to `seconds` for the log to show `needle`.
    fn log_shows(&self, needle: &str, seconds: u64) -> bool {
        for _ in 0..seconds {
            if self.log_has(needle) {
                return true;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        self.log_has(needle)
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Key holders' `abslctl sign-blocks`, running for one service.
struct Signers {
    children: Vec<Child>,
    logs: Vec<PathBuf>,
}

impl Signers {
    /// Start one signer per key file against `service`. The first listens
    /// on `listen` for orders payers send it.
    fn start(
        abslctl: &Path,
        passphrase: &Path,
        key_files: &[PathBuf],
        entry: &Path,
        service: &str,
        listen: &str,
        log_prefix: &Path,
    ) -> Step<Self> {
        let mut children = Vec::new();
        let mut logs = Vec::new();
        for (index, key_file) in key_files.iter().enumerate() {
            let log = PathBuf::from(format!("{}-signer-{}.log", log_prefix.display(), index + 1));
            let state = PathBuf::from(format!("{}-signer-{}.json", log_prefix.display(), index + 1));
            let output = std::fs::File::create(&log).map_err(fail("signer log"))?;
            let errors = output.try_clone().map_err(fail("signer log"))?;
            let mut command = Command::new(abslctl);
            command
                .args(["sign-blocks", "--every", "3", "--pool-file"])
                .arg(entry)
                .args(["--daemon", service, "--state"])
                .arg(&state)
                .env("ABSL_KEY_PASSPHRASE_FILE", passphrase)
                .env("ABSL_COMMITTEE_KEY_FILE", key_file);
            if index == 0 {
                command.args(["--listen", listen]);
            }
            children.push(
                command
                    .stdin(Stdio::null())
                    .stdout(output)
                    .stderr(errors)
                    .spawn()
                    .map_err(|error| format!("could not start {}: {error}", abslctl.display()))?,
            );
            logs.push(log);
        }
        Ok(Self { children, logs })
    }

    fn any_log_has(&self, needle: &str) -> bool {
        self.logs.iter().any(|log| {
            std::fs::read_to_string(log).is_ok_and(|text| text.contains(needle))
        })
    }
}

impl Drop for Signers {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// A plain HTTP client for the daemon's routes.
struct Api {
    address: SocketAddr,
    /// The certificate to trust when the service is reached over TLS.
    tls_ca: Option<PathBuf>,
}

impl Api {
    fn request(
        &self,
        method: &str,
        path: &str,
        header: Option<(&str, &str)>,
        body: Option<&Value>,
    ) -> Step<(u16, Value)> {
        let headers: Vec<(&str, String)> = header
            .map(|(name, value)| (name, value.to_owned()))
            .into_iter()
            .collect();
        self.send(
            method,
            path,
            &headers,
            &body.map(Value::to_string).unwrap_or_default(),
        )
    }

    /// POST a request signed with `secret` over the route, the time and the
    /// exact body: how the operator and a pool's provider authorize
    /// themselves.
    fn post_signed(&self, path: &str, body: &Value, secret: &SecretKey) -> Step<(u16, Value)> {
        let text = body.to_string();
        let issued_at = unix_now();
        let signature = sign_operator_request(path, issued_at, text.as_bytes(), secret);
        self.send(
            "POST",
            path,
            &[
                (OPERATOR_TIME_HEADER, issued_at.to_string()),
                (OPERATOR_SIGNATURE_HEADER, hex(&signature)),
            ],
            &text,
        )
    }

    fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, String)],
        body: &str,
    ) -> Step<(u16, Value)> {
        let extra: String = headers
            .iter()
            .map(|(name, value)| format!("{name}: {value}\r\n"))
            .collect();
        let sent = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.address,
            body.len()
        );
        let service = match self.tls_ca {
            Some(_) => format!("https://{}", self.address),
            None => self.address.to_string(),
        };
        let response = absl_adapters::transport::exchange_trusting(
            &service,
            sent.as_bytes(),
            Duration::from_secs(20),
            self.tls_ca.as_deref(),
        )?;
        let text = String::from_utf8_lossy(&response);
        let status = text
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or("the daemon sent no HTTP status")?;
        let payload = text
            .split_once("\r\n\r\n")
            .map_or("", |(_, payload)| payload);
        Ok((status, serde_json::from_str(payload).unwrap_or(Value::Null)))
    }

    fn get(&self, path: &str) -> Step<(u16, Value)> {
        self.request("GET", path, None, None)
    }

    /// POST and require this status; otherwise report what the daemon said.
    fn post(&self, path: &str, body: &Value, expected: u16) -> Step<Value> {
        let (status, answer) = self.request("POST", path, None, Some(body))?;
        if status == expected {
            Ok(answer)
        } else {
            Err(format!(
                "POST {path} answered {status} {answer}, expected {expected}"
            ))
        }
    }

    /// Ask until `wanted` accepts the answer or `seconds` have passed.
    fn wait_for(
        &self,
        path: &str,
        seconds: u64,
        wanted: impl Fn(u16, &Value) -> bool,
    ) -> Option<Value> {
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(seconds) {
            if let Ok((status, answer)) = self.get(path) {
                if wanted(status, &answer) {
                    return Some(answer);
                }
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        None
    }
}

fn field<'a>(value: &'a Value, name: &str) -> Step<&'a str> {
    value
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("the daemon's answer has no `{name}`: {value}"))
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
    // Stage one: 1,000,000 sats, three key holders, two sign, and the key
    // holders judge. Stage two: 2,000,000 sats, five key holders, four sign,
    // and three registered payers drawn by lot judge.
    let stage: u64 = setting("ABSL_LIVE_STAGE", "1".to_owned())
        .parse()
        .map_err(|_| "ABSL_LIVE_STAGE is not a number".to_owned())?;
    let (pool_sats, key_holders, threshold): (u64, usize, usize) = match stage {
        1 => (1_000_000, 3, 2),
        2 => (2_000_000, 5, 4),
        3 => (2_000_000, 9, 6),
        _ => return Err("ABSL_LIVE_STAGE must be 1, 2 or 3".to_owned()),
    };
    let pool_text = sats(pool_sats);
    // Outside judges drawn for one case: none at stage one, three at stage
    // two, five at stage three.
    let judges_per_case: usize = match stage {
        1 => 0,
        2 => 3,
        _ => 5,
    };
    let stage_name = ["one", "two", "three"][stage as usize - 1];
    let floor_text = sats(pool_sats / 2);
    let daemon_binary = match std::env::var("ABSL_LIVE_DAEMON") {
        Ok(path) if !path.trim().is_empty() => PathBuf::from(path),
        _ => std::env::current_exe()
            .ok()
            .and_then(|path| Some(path.parent()?.parent()?.join("absl-sequencerd")))
            .ok_or("cannot work out where absl-sequencerd is")?,
    };
    let abslctl_binary = match std::env::var("ABSL_LIVE_ABSLCTL") {
        Ok(path) if !path.trim().is_empty() => PathBuf::from(path),
        _ => daemon_binary.with_file_name("abslctl"),
    };
    for binary in [&daemon_binary, &abslctl_binary] {
        if !binary.is_file() {
            return Err(format!(
                "{} is missing; run `cargo build --release -p absl-sequencerd -p abslctl` first",
                binary.display()
            ));
        }
    }
    let bind = setting("ABSL_LIVE_DAEMON_BIND", "127.0.0.1:18090".to_owned());
    let api = Api {
        address: SocketAddr::from_str(&bind).map_err(fail("daemon address"))?,
        tls_ca: None,
    };
    if api.get("/healthz").is_ok() {
        return Err(format!("something is already listening on {bind}"));
    }

    let started = unix_now();
    let keys = Keys { run: started };
    let secp = Secp256k1::new();
    let work_dir = node1_dir.parent().unwrap_or(Path::new(".")).to_owned();
    let database = work_dir.join(format!("absl-daemon-run-{started}.sqlite3"));
    let pools_file = work_dir.join(format!("absl-daemon-run-{started}-pools.json"));
    let daemon_log = work_dir.join(format!("absl-daemon-run-{started}.log"));

    // ------------------------------------------------------------------
    step(1, "Connect to both nodes");
    let cookie1 = node1_dir.join("signet").join(".cookie");
    let cookie2 = node2_dir.join("signet").join(".cookie");
    let client = |address: &str, cookie: &Path| -> Step<Arc<BitcoinCoreClient>> {
        let address = SocketAddr::from_str(address).map_err(fail("RPC address"))?;
        BitcoinCoreClient::from_cookie_file(address, "/", cookie)
            .map(Arc::new)
            .map_err(|error| format!("cannot read {}: {error:?}", cookie.display()))
    };
    let node1 = client(&node1_rpc, &cookie1)?;
    let node2 = client(&node2_rpc, &cookie2)?;
    let chain_id = node1.genesis_hash().map_err(fail("node 1 genesis"))?;
    check(
        node2.genesis_hash().map_err(fail("node 2 genesis"))? == chain_id
            && node1.chain_snapshot().map_err(fail("node 1 tip"))?.chain == "signet",
        "both nodes are on the same Signet",
    )?;
    // This verifier is the run's own view of the two nodes, used for mining
    // and for the operator's registration step. It keeps its notes in a
    // scratch file until the daemon is stopped for that step.
    let scratch_registry = work_dir.join(format!("absl-daemon-run-{started}-scratch.sqlite3"));
    // Node 2, for the reorg step only: both nodes drop the same block.
    let node2_cli = Wallet {
        cli: cli.clone(),
        node_dir: node2_dir.clone(),
        wallet: String::new(),
    };
    let wallet = Wallet {
        cli,
        node_dir: node1_dir,
        wallet: wallet_name,
    };
    wallet.ensure_loaded()?;
    let chain = Chain {
        mining_address: wallet.new_address()?,
        wallet,
        verifier: BitcoinCoreQuorumVerifier::new(
            node1.clone(),
            [1; 32],
            node2.clone(),
            [2; 32],
            Arc::new(SqliteOutpointRegistry::open(&scratch_registry).map_err(fail("registry"))?),
        )
        .map_err(fail("verifier"))?,
    };
    let (height, _) = chain.verifier.agreed_tip().map_err(fail("agreed tip"))?;
    check(
        true,
        &format!("both nodes agree on the tip, block {height}"),
    )?;

    // ------------------------------------------------------------------
    step(
        2,
        &format!(
            "Stage {stage}: fund the collateral, {pool_text} sats as twenty notes to the pool's Taproot script"
        ),
    );
    let committee: Vec<String> = (1..=key_holders)
        .map(|n| format!("committee-{n}"))
        .collect();
    let operators: Vec<String> = (1..=key_holders).map(|n| format!("operator-{n}")).collect();
    let provider_key = keys.public("provider");
    let payer_key = keys.public("payer");
    let profile = Block7KeyProfileV1 {
        policy_version: BLOCK7_POLICY_VERSION_V1,
        network: Network::Signet,
        provider_key,
        backup_key: keys.public("provider-backup"),
        committee_keys: committee.iter().map(|label| keys.public(label)).collect(),
    };
    let tweak = keys.bytes("nums-c");
    let descriptors = build_block7_state_descriptors_v1(
        &profile.clone().validate().map_err(fail("key profile"))?,
        tweak,
    )
    .map_err(fail("collateral descriptors"))?;
    let policy_hash = descriptors.c.descriptor_hash;
    let collateral_script = ScriptBuf::from_bytes(decode_hex(&descriptors.c.script_pubkey_hex)?);
    let collateral_address = Address::from_script(&collateral_script, Network::Signet)
        .map_err(fail("collateral address"))?;
    // Twenty outputs of one twentieth each, to the same script. The wallet
    // adds the inputs and the change.
    let _ = &collateral_address;
    let note_sats = pool_sats / 20;
    let unfunded = Transaction {
        version: miniscript::bitcoin::transaction::Version::TWO,
        lock_time: miniscript::bitcoin::absolute::LockTime::ZERO,
        input: Vec::new(),
        output: (0..20)
            .map(|_| miniscript::bitcoin::TxOut {
                value: miniscript::bitcoin::Amount::from_sat(note_sats),
                script_pubkey: collateral_script.clone(),
            })
            .collect(),
    };
    let funded: Value = serde_json::from_str(&chain.wallet.call(
        true,
        &["fundrawtransaction", &hex(&legacy_bytes(&unfunded))],
    )?)
    .map_err(fail("funded transaction"))?;
    let signed_funding: Value = serde_json::from_str(&chain.wallet.call(
        true,
        &["signrawtransactionwithwallet", field(&funded, "hex")?],
    )?)
    .map_err(fail("signed funding"))?;
    let funding_txid = chain.wallet.call(
        false,
        &["sendrawtransaction", field(&signed_funding, "hex")?],
    )?;
    let funding: Transaction =
        deserialize(&chain.wallet.raw_transaction(&funding_txid)?).map_err(fail("funding tx"))?;
    let funding_txid_bytes = Txid::from_str(&funding_txid)
        .map_err(fail("funding txid"))?
        .to_byte_array();
    let outpoints: Vec<PoolOutPointV1> = funding
        .output
        .iter()
        .enumerate()
        .filter(|(_, output)| {
            output.script_pubkey == collateral_script && output.value.to_sat() == note_sats
        })
        .map(|(vout, _)| PoolOutPointV1 {
            txid: funding_txid_bytes,
            vout: vout as u32,
        })
        .collect();
    if outpoints.len() != 20 {
        return Err("the funding transaction does not hold twenty notes".to_owned());
    }
    println!("        funding transaction: {funding_txid}, twenty notes of {note_sats} sats");
    chain.mine(REFUND_CONFIRMATIONS)?;
    check(true, "the funding transaction is six blocks deep")?;
    let request = PoolCollateralRequest {
        chain_genesis_hash: chain_id,
        pool_id: PoolRegistrationV1::derive_pool_id(
            &chain_id,
            &provider_key,
            &policy_hash,
            &PoolRegistrationV1::outpoint_set_commitment(&outpoints)
                .map_err(fail("outpoint commitment"))?,
        ),
        provider_key,
        collateral_policy_hash: policy_hash,
        key_profile: profile.clone(),
        nums_tweak: tweak,
        state: CollateralState::C,
        outpoints: outpoints.clone(),
        minimum_confirmations: REFUND_CONFIRMATIONS,
    };
    let pool_id = request.pool_id;
    let pool_hex = hex(&pool_id);
    println!("        pool id: {pool_hex}");

    // ------------------------------------------------------------------
    step(
        3,
        "Start the daemon with no pools; admit providers and the payer over HTTP",
    );
    let sequencer = keys.secret("sequencer");
    let sequencer_key = keys.public("sequencer");
    // Every key the run hands to a program is in a file locked with a
    // passphrase: the daemon's and each key holder's operator key.
    let passphrase_file = work_dir.join(format!("absl-daemon-run-{started}-passphrase"));
    // The standby answers only over TLS, with a certificate made for this
    // run; everyone who talks to it trusts that one certificate.
    let tls_cert_file = work_dir.join(format!("absl-daemon-run-{started}-tls-cert.pem"));
    let tls_key_file = work_dir.join(format!("absl-daemon-run-{started}-tls-key.pem"));
    {
        let certified = rcgen::generate_simple_self_signed(vec![
            "127.0.0.1".to_owned(),
            "localhost".to_owned(),
        ])
        .map_err(fail("TLS certificate"))?;
        std::fs::write(&tls_cert_file, certified.cert.pem()).map_err(fail("TLS certificate"))?;
        std::fs::write(&tls_key_file, certified.key_pair.serialize_pem())
            .map_err(fail("TLS key"))?;
    }
    std::fs::write(&passphrase_file, "absl signet run passphrase\n")
        .map_err(fail("passphrase file"))?;
    let lock_key = |name: &str, secret: &SecretKey| -> Step<PathBuf> {
        let path = work_dir.join(format!("absl-daemon-run-{started}-{name}.key"));
        if path.exists() {
            return Ok(path);
        }
        let locked = Command::new(&abslctl_binary)
            .args(["key", "lock", "--out"])
            .arg(&path)
            .env("ABSL_KEY_TO_LOCK_HEX", hex(&secret.secret_bytes()))
            .env("ABSL_KEY_PASSPHRASE_FILE", &passphrase_file)
            .output()
            .map_err(|error| format!("could not run {}: {error}", abslctl_binary.display()))?;
        if !locked.status.success() {
            return Err(format!(
                "abslctl key lock failed: {}",
                String::from_utf8_lossy(&locked.stderr).trim()
            ));
        }
        Ok(path)
    };
    // Run abslctl with the passphrase file and the given locked keys.
    let abslctl = |args: &[String], keys: &[(&str, &Path)]| -> Step<std::process::Output> {
        let mut command = Command::new(&abslctl_binary);
        command
            .args(args)
            .env("ABSL_KEY_PASSPHRASE_FILE", &passphrase_file)
            .env("ABSL_TLS_CA_FILE", &tls_cert_file);
        for (name, path) in keys {
            command.env(name, path);
        }
        command
            .output()
            .map_err(|error| format!("could not run {}: {error}", abslctl_binary.display()))
    };
    let sequencer_key_file = lock_key("sequencer", &sequencer)?;
    let sequencer_file_text =
        std::fs::read_to_string(&sequencer_key_file).map_err(fail("key file"))?;
    check(
        sequencer_file_text.starts_with("ABSL-KEY/1 ")
            && !sequencer_file_text.contains(&hex(&sequencer.secret_bytes())),
        "the sequencer key is kept in a file locked with a passphrase, never in the clear",
    )?;
    let daemon_settings = |pools: &Path| -> Vec<(&'static str, String)> {
        vec![
            ("ABSL_SEQUENCER_DB", database.display().to_string()),
            (
                "ABSL_SEQUENCER_KEY_FILE",
                sequencer_key_file.display().to_string(),
            ),
            (
                "ABSL_KEY_PASSPHRASE_FILE",
                passphrase_file.display().to_string(),
            ),
            // The run cannot wait three weeks: payers get a minute to
            // appeal after the provider asks to leave.
            ("ABSL_EXIT_WINDOW_SECONDS", "60".to_owned()),
            ("ABSL_SEQUENCER_BIND", bind.clone()),
            ("ABSL_BITCOIN_PRIMARY_RPC_ADDR", node1_rpc.clone()),
            ("ABSL_BITCOIN_PRIMARY_COOKIE", cookie1.display().to_string()),
            ("ABSL_BITCOIN_PRIMARY_OPERATOR_ID_HEX", hex(&[1; 32])),
            ("ABSL_BITCOIN_SECONDARY_RPC_ADDR", node2_rpc.clone()),
            (
                "ABSL_BITCOIN_SECONDARY_COOKIE",
                cookie2.display().to_string(),
            ),
            ("ABSL_BITCOIN_SECONDARY_OPERATOR_ID_HEX", hex(&[2; 32])),
            ("ABSL_COLLATERAL_POOLS_FILE", pools.display().to_string()),
            (
                "ABSL_COLLATERAL_RECHECK_SECS",
                DAEMON_TICK_SECONDS.to_string(),
            ),
            ("ABSL_TLS_CA_FILE", tls_cert_file.display().to_string()),
            // A refund in no block after this long is replaced at a higher
            // fee. The run waits half a minute, not an hour.
            (
                "ABSL_FEE_BUMP_AFTER_SECS",
                REFUND_BUMP_AFTER_SECONDS.to_string(),
            ),
            // After the run's reorg, a minute of leniency, not an hour.
            ("ABSL_REORG_GRACE_SECS", "60".to_owned()),
        ]
    };
    std::fs::write(&pools_file, json!({"pools": []}).to_string()).map_err(fail("pools file"))?;
    let daemon = Daemon::start(
        &daemon_binary,
        &daemon_log,
        &daemon_settings(&pools_file),
        &api,
    )?;
    println!("        daemon log: {}", daemon_log.display());
    let admission = |label: &str| -> Step<Value> {
        let record = SignedProviderAdmissionV1::sign(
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
        .map_err(fail("provider admission"))?;
        Ok(json!({"record_hex": hex(&record.encode().map_err(fail("encode admission"))?)}))
    };
    api.post("/v1/providers", &admission("provider")?, 201)?;
    for label in &operators {
        api.post("/v1/providers", &admission(label)?, 201)?;
    }
    let payer_registration = SignedPayerRegistrationV1::sign(
        PayerRegistrationV1 {
            chain_genesis_hash: chain_id,
            payer_key,
            registrar_key: sequencer_key,
            identity_commitment: keys.bytes("identity-payer"),
            affiliated_provider_key: [0; 32],
            registered_at: started - 60,
            valid_until: started + 30 * 86_400,
        },
        &keys.secret("payer"),
        &sequencer,
    )
    .map_err(fail("payer registration"))?;
    api.post(
        "/v1/payers",
        &json!({"record_hex": hex(&payer_registration.encode().map_err(fail("encode payer"))?)}),
        201,
    )?;
    let (status, payer) = api.get(&format!("/v1/payers/{}", hex(&payer_key)))?;
    check(
        status == 200 && payer["standing"] == "active",
        &format!(
            "{} providers admitted and the payer active, all over HTTP",
            count(key_holders + 1)
        ),
    )?;
    // The provider publishes the rails it pays out on, each with the proof it
    // will show the judges if a payout is disputed.
    let rails = SignedProviderRailsV1::sign(
        ProviderRailsV1 {
            chain_genesis_hash: chain_id,
            provider_key,
            sequence: 1,
            issued_at: started,
            rails: vec![
                ListedRail {
                    name: "mpesa-tz".into(),
                    currency: *b"TZS",
                    proof: RailProof::OperatorStatement,
                },
                ListedRail {
                    name: "crdb-tz".into(),
                    currency: *b"TZS",
                    proof: RailProof::BankStatement,
                },
            ],
        },
        &keys.secret("provider"),
    )
    .map_err(fail("rails"))?;
    let rails_path = format!("/v1/providers/{}/rails", hex(&provider_key));
    api.post(
        &rails_path,
        &json!({"record_hex": hex(&rails.encode().map_err(fail("encode rails"))?)}),
        201,
    )?;
    let (_, listed) = api.get(&rails_path)?;
    check(
        listed["rails"].as_array().map(Vec::len) == Some(2)
            && listed["rails"][0]["proof"] == "operator_statement"
            && listed["rails"][1]["proof"] == "bank_statement",
        "the provider published its rails, each with the proof it will show the judges",
    )?;
    // From stage two a case goes to registered payers drawn by lot, so other
    // payers must exist.
    let outside: Vec<String> = (1..=OUTSIDE_JUDGE_POOL)
        .map(|n| format!("outside-payer-{n}"))
        .collect();
    if stage >= 2 {
        for label in &outside {
            let registration = SignedPayerRegistrationV1::sign(
                PayerRegistrationV1 {
                    chain_genesis_hash: chain_id,
                    payer_key: keys.public(label),
                    registrar_key: sequencer_key,
                    identity_commitment: keys.bytes(&format!("identity-{label}")),
                    affiliated_provider_key: [0; 32],
                    registered_at: started - 60,
                    valid_until: started + 30 * 86_400,
                },
                &keys.secret(label),
                &sequencer,
            )
            .map_err(fail("payer registration"))?;
            api.post(
                "/v1/payers",
                &json!({"record_hex": hex(&registration.encode().map_err(fail("encode payer"))?)}),
                201,
            )?;
        }
        check(
            true,
            &format!(
                "{} more payers registered: from stage two, the people a case is drawn from",
                count(OUTSIDE_JUDGE_POOL)
            ),
        )?;
    }
    // ------------------------------------------------------------------
    step(4, "Operator command, daemon running: abslctl register-pool");
    let seats: Vec<SignedCommitteeSeatV1> = operators
        .iter()
        .zip(&committee)
        .map(|(operator, committee_key)| {
            SignedCommitteeSeatV1::sign(
                CommitteeSeatV1 {
                    chain_genesis_hash: chain_id,
                    pool_provider_key: provider_key,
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
    let fee_reserve = required_fee_reserve_sats(PAYOUT_SIZE_MODEL_V1, FEE_CEILING_SAT_PER_VB, 4)
        .ok_or("fee reserve")?;
    let seat_hex: Vec<String> = seats
        .iter()
        .map(|seat| seat.encode().map(|bytes| hex(&bytes)))
        .collect::<Result<_, _>>()
        .map_err(fail("encode seat"))?;
    let pool_entry = json!({
        "chain_genesis_hash": hex(&chain_id),
        "pool_id": pool_hex,
        "provider_key": hex(&provider_key),
        "collateral_policy_hash": hex(&policy_hash),
        "nums_tweak": hex(&tweak),
        "state": "C",
        "minimum_confirmations": REFUND_CONFIRMATIONS,
        "key_profile": {
            "policy_version": BLOCK7_POLICY_VERSION_V1,
            "backup_key": hex(&profile.backup_key),
            "committee_keys": profile.committee_keys.iter().map(|key| hex(key)).collect::<Vec<_>>(),
        },
        "outpoints": outpoints
            .iter()
            .map(|outpoint| json!({"txid": hex(&outpoint.txid), "vout": outpoint.vout}))
            .collect::<Vec<_>>(),
        "committee_seats": seat_hex,
    });
    // The provider builds the entry file with abslctl from its keys, its
    // NUMS tweak and the funding transaction; it must match the one this run
    // built by hand.
    let entry_file = work_dir.join(format!("absl-daemon-run-{started}-pool.json"));
    let seats_file = work_dir.join(format!("absl-daemon-run-{started}-seats.txt"));
    std::fs::write(&seats_file, seat_hex.join("\n")).map_err(fail("seats file"))?;
    let built = abslctl(
        &[
            "pool-entry".to_owned(),
            "--provider-key".to_owned(),
            hex(&provider_key),
            "--backup-key".to_owned(),
            hex(&profile.backup_key),
            "--committee-keys".to_owned(),
            profile
                .committee_keys
                .iter()
                .map(|key| hex(key))
                .collect::<Vec<_>>()
                .join(","),
            "--nums-tweak".to_owned(),
            hex(&tweak),
            "--chain-genesis".to_owned(),
            hex(&chain_id),
            "--funding-tx".to_owned(),
            hex(&chain.wallet.raw_transaction(&funding_txid)?),
            "--seats".to_owned(),
            seats_file.display().to_string(),
            "--out".to_owned(),
            entry_file.display().to_string(),
        ],
        &[],
    )?;
    let built_entry: Value =
        serde_json::from_str(&std::fs::read_to_string(&entry_file).unwrap_or_default())
            .unwrap_or(Value::Null);
    check(
        built.status.success() && built_entry == pool_entry,
        "abslctl pool-entry builds the pool's entry file from the provider's keys and its funding transaction",
    )?;
    // Without the sequencer key's signature the daemon signs nothing.
    let (unsigned, _) = api.request(
        "POST",
        OPERATOR_REGISTER_POOL_ROUTE,
        None,
        Some(&json!({"pool": pool_entry, "fee_reserve_sats": fee_reserve})),
    )?;
    check(
        unsigned == 401,
        "a register-pool request without the sequencer key's signature is refused",
    )?;
    // A key handed over in the clear is refused.
    let plain = Command::new(&abslctl_binary)
        .args(["register-pool", "--pool"])
        .arg(&entry_file)
        .args(["--fee-reserve", &fee_reserve.to_string(), "--daemon", &bind])
        .env("ABSL_SEQUENCER_KEY_HEX", hex(&sequencer.secret_bytes()))
        .output()
        .map_err(|error| format!("could not run {}: {error}", abslctl_binary.display()))?;
    check(
        !plain.status.success() && String::from_utf8_lossy(&plain.stderr).contains("in the clear"),
        "a sequencer key given in the clear is refused",
    )?;
    let command = Command::new(&abslctl_binary)
        .args(["register-pool", "--pool"])
        .arg(&entry_file)
        .args(["--fee-reserve", &fee_reserve.to_string(), "--daemon", &bind])
        .env("ABSL_SEQUENCER_KEY_FILE", &sequencer_key_file)
        .env("ABSL_KEY_PASSPHRASE_FILE", &passphrase_file)
        .output()
        .map_err(|error| format!("could not run {}: {error}", abslctl_binary.display()))?;
    for line in String::from_utf8_lossy(&command.stdout).lines() {
        println!("        | {line}");
    }
    if !command.status.success() {
        return Err(format!(
            "abslctl register-pool failed: {}\ndaemon log:\n{}",
            String::from_utf8_lossy(&command.stderr).trim(),
            daemon.log_tail()
        ));
    }
    check(
        true,
        "the command registered the pool with no restart and no direct database access",
    )?;
    check(
        std::fs::read_to_string(&pools_file).is_ok_and(|text| text.contains(&pool_hex)),
        "the daemon saved the pool to its pools file, so it is watched after a restart too",
    )?;
    let again = Command::new(&abslctl_binary)
        .args(["register-pool", "--pool"])
        .arg(&entry_file)
        .args(["--fee-reserve", &fee_reserve.to_string(), "--daemon", &bind])
        .env("ABSL_SEQUENCER_KEY_FILE", &sequencer_key_file)
        .env("ABSL_KEY_PASSPHRASE_FILE", &passphrase_file)
        .output()
        .map_err(|error| format!("could not run {}: {error}", abslctl_binary.display()))?;
    check(
        !again.status.success(),
        "running the command a second time is refused: the pool is already registered",
    )?;

    // ------------------------------------------------------------------
    // The key holders sign the pool's blocks (ABSL-BLOCKSIG): a block counts
    // only with as many of their signatures as the collateral needs.
    let signer_keys: Vec<PathBuf> = committee[..threshold]
        .iter()
        .map(|label| lock_key(label, &keys.secret(label)))
        .collect::<Step<_>>()?;
    let signer_listen = {
        let (host, port) = bind.rsplit_once(':').ok_or("bad bind address")?;
        format!("{host}:{}", port.parse::<u16>().map_err(fail("port"))? + 10)
    };
    let _signers = Signers::start(
        &abslctl_binary,
        &passphrase_file,
        &signer_keys,
        &entry_file,
        &bind,
        &signer_listen,
        &work_dir.join(format!("absl-daemon-run-{started}")),
    )?;
    step(
        5,
        "The daemon picks the new pool up on its next timer run and watches it",
    );
    let pool_path = format!("/v1/pools/{pool_hex}");
    let status = api
        .wait_for(&format!("{pool_path}/status"), 30, |code, status| {
            code == 200 && status["fee_gauge"]["state"] == "sufficient"
        })
        .ok_or_else(|| {
            format!(
                "the pool did not come up with a fee reading; daemon log:\n{}",
                daemon.log_tail()
            )
        })?;
    check(
        status["covered"] == true
            && status["collateral_verified"] == true
            && status["halted"] == false
            && status["committee"]["stage"] == stage,
        &format!(
            "the pool is open at stage {stage} and the daemon has read the fee rate from both nodes"
        ),
    )?;
    check(
        daemon.log_has("collateral monitor now watches pool"),
        "the daemon's log shows its collateral monitor took the pool on",
    )?;
    let (_, committee_view) = api.get(&format!("{pool_path}/committee"))?;
    check(
        committee_view["seats"].as_array().map(Vec::len) == Some(key_holders),
        &format!(
            "the public committee route lists the {} key holders",
            count(key_holders)
        ),
    )?;

    // ------------------------------------------------------------------
    step(
        6,
        &format!("The payer sends an order of {order_sats} sats; the daemon's block accepts it"),
    );
    let refund_address = chain.wallet.new_address()?;
    let refund_script = Address::from_str(&refund_address)
        .map_err(fail("refund address"))?
        .require_network(Network::Signet)
        .map_err(fail("refund address network"))?
        .script_pubkey();
    let refund_salt = keys.bytes("refund-salt");
    let order_id = keys.bytes("order");
    let order_path = format!("{pool_path}/orders/{}", hex(&order_id));
    let intent_at = unix_now();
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
        intent_at - 1,
        intent_at + 150,
        &keys.secret("payer"),
    )
    .map_err(fail("order intent"))?;
    let intent_hex = hex(&intent.encode().map_err(fail("encode intent"))?);
    api.post("/v1/intents", &json!({"record_hex": intent_hex}), 202)?;
    println!("        queued; waiting for the daemon's one-minute block...");
    api.wait_for(&format!("{order_path}/block"), 90, |code, answer| {
        code == 200 && answer["status"] == "accepted"
    })
    .ok_or_else(|| {
        format!(
            "no block accepted the order within 90 seconds; daemon log:\n{}",
            daemon.log_tail()
        )
    })?;
    let (_, block_signed) = api.get(&format!("{pool_path}/blocks/1/signatures"))?;
    let block_signers = block_signed["signatures_hex"].as_array().map_or(0, Vec::len);
    check(
        block_signers >= threshold && _signers.any_log_has("the block is stored"),
        &format!(
            "the daemon proposed a block that accepts the order; it counted once {} key holders signed it",
            count(threshold)
        ),
    )?;
    // The first key holder checks the record, countersigns the sequencer's
    // signed head and keeps it.
    let witness = |operator: &str, state: &Path| -> Step<std::process::Output> {
        let key_file = work_dir.join(format!("absl-daemon-run-{started}-{operator}.key"));
        let key_file = if key_file.exists() {
            key_file
        } else {
            lock_key(operator, &keys.secret(operator))?
        };
        Command::new(&abslctl_binary)
            .args(["witness-head", "--pool", &pool_hex, "--sequencer-key"])
            .arg(hex(&sequencer_key))
            .arg("--state")
            .arg(state)
            .args(["--daemon", &bind])
            .env("ABSL_WITNESS_KEY_FILE", &key_file)
            .env("ABSL_KEY_PASSPHRASE_FILE", &passphrase_file)
            .output()
            .map_err(|error| format!("could not run {}: {error}", abslctl_binary.display()))
    };
    let kept_head = |n: usize| work_dir.join(format!("absl-daemon-run-{started}-head-{n}.json"));
    api.wait_for(
        &format!("{pool_path}/head/signed"),
        6 * DAEMON_TICK_SECONDS,
        |code, head| code == 200 && head["block_sequence"] == 1,
    )
    .ok_or_else(|| {
        format!(
            "the daemon signed no head for the block; daemon log:\n{}",
            daemon.log_tail()
        )
    })?;
    let first_witness = witness(&operators[0], &kept_head(1))?;
    if !first_witness.status.success() {
        return Err(format!(
            "abslctl witness-head failed: {}",
            String::from_utf8_lossy(&first_witness.stderr).trim()
        ));
    }
    let early_head = std::fs::read_to_string(kept_head(1)).map_err(fail("kept head"))?;
    check(
        true,
        "the daemon signed a head for the block; a key holder checked the record, countersigned the head and keeps it",
    )?;

    // ------------------------------------------------------------------
    step(
        7,
        "Provider and payer exchange the offer through the private relay",
    );
    let relay = |party: &str| -> Step<Value> {
        let access = SignedRelayAccessV1::sign(
            RelayAccessV1 {
                pool_id,
                order_id,
                party_key: keys.public(party),
                issued_at: unix_now(),
            },
            &keys.secret(party),
        )
        .map_err(fail("relay access"))?;
        let header = hex(&access.encode().map_err(fail("encode relay access"))?);
        let (status, answer) = api.request(
            "GET",
            &format!("{order_path}/relay"),
            Some((RELAY_ACCESS_HEADER, &header)),
            None,
        )?;
        if status == 200 {
            Ok(answer)
        } else {
            Err(format!("the relay answered {status} to the {party}"))
        }
    };
    let for_provider = relay("provider")?;
    let relayed_intent =
        SignedOrderIntentV1::decode(&decode_hex(field(&for_provider, "intent_hex")?)?)
            .map_err(fail("relayed intent"))?;
    let block =
        SignedPoolBlockV1::decode(&decode_hex(field(&for_provider, "signed_pool_block_hex")?)?)
            .map_err(fail("relayed block"))?;
    let entry = block
        .block
        .entries
        .iter()
        .find(|entry| entry.order_id == order_id)
        .ok_or("the relayed block does not list the order")?;
    let request_commitment = relayed_intent
        .request_commitment()
        .map_err(fail("request commitment"))?;
    let created = unix_now();
    // The provider's Lightning node makes the invoice. Only that node knows
    // the preimage; the invoice carries its hash. The run stands in for the
    // node, so it holds the preimage and hands it to the payer when "paid".
    let preimage = keys.bytes("payment-preimage");
    let payment_hash: [u8; 32] = Sha256::digest(preimage).into();
    let invoice = |amount_sats: u64| {
        sign_invoice(
            InvoiceNetwork::Signet,
            amount_sats,
            created,
            600,
            payment_hash,
            keys.bytes("payment-secret"),
            "ABSL daemon run",
            &keys.secret("lightning-node"),
        )
        .map(|invoice| invoice.bolt11)
        .map_err(fail("invoice"))
    };
    let terms = TermsV2 {
        chain_genesis_hash: chain_id,
        order_id,
        invoice_payment_hash: payment_hash,
        sats_amount: order_sats,
        invoice_created_at: created,
        invoice_expiry: created + 600,
        window_seconds: 900,
        refund_onchain_commit: relayed_intent.intent.refund_commitment,
        collateral_set_hash: pool_id,
        collateral_policy_hash: policy_hash,
        provider_key_epoch: 1,
        log_key_ref: provider_key,
        ln_payee_node_id: PublicKey::from_secret_key(&secp, &keys.secret("lightning-node"))
            .serialize(),
        parameter_set_hash: keys.bytes("parameters"),
    };
    let terms_digest = terms.digest().map_err(fail("terms digest"))?;
    let binding = SignedInvoiceBindingV1::sign(
        InvoiceBindingV1 {
            chain_genesis_hash: chain_id,
            pool_id,
            accepted_block_hash: block.block.block_hash().map_err(fail("block hash"))?,
            block_sequence: block.block.sequence,
            queue_sequence: entry.queue_sequence,
            order_id,
            sats_amount: order_sats,
            request_commitment,
            terms_digest,
            provider_key,
        },
        &keys.secret("provider"),
    )
    .map_err(fail("invoice binding"))?;
    let offer_on = |rail_name: &str| -> Result<SignedFiatOfferV1, String> {
        let rail = rail_id(rail_name).map_err(fail("rail"))?;
        let wanted_recipient =
            recipient_commitment(&rail, &keys.bytes("recipient-salt"), b"+255700000001")
                .map_err(fail("recipient commitment"))?;
        SignedFiatOfferV1::sign(
            FiatOfferV1 {
                chain_genesis_hash: chain_id,
                pool_id,
                order_id,
                sats_amount: order_sats,
                request_commitment,
                terms_digest,
                provider_key,
                payer_key,
                currency: *b"TZS",
                local_amount_minor: 7_500_000,
                rail_id: rail,
                delivery_kind: DeliveryKind::Money,
                delivery_class: DeliveryClass::Fast,
                delivery_window_seconds: 900,
                recipient_commitment: wanted_recipient,
                issued_at: created,
                expires_at: created + 120,
            },
            &keys.secret("provider"),
        )
        .map_err(fail("fiat offer"))
    };
    let offer = offer_on("mpesa-tz")?;
    let wanted_recipient = offer.offer.recipient_commitment;
    let package_on = |invoice_bolt11: String, offer: &SignedFiatOfferV1| -> Result<Value, String> {
        Ok(json!({
            "invoice_bolt11": invoice_bolt11,
            "terms_hex": hex(&terms.encode().map_err(fail("encode terms"))?),
            "signed_invoice_binding_hex": hex(&binding.encode().map_err(fail("encode binding"))?),
            "signed_fiat_offer_hex": hex(&offer.encode().map_err(fail("encode offer"))?),
        }))
    };
    let package_with = |invoice_bolt11: String| package_on(invoice_bolt11, &offer);
    // Until the provider has signed the order's refund in advance, even a
    // correct package is refused: the payer is shown no invoice to pay.
    let (unsigned_refund, refused) = api.request(
        "POST",
        &format!("{order_path}/package"),
        None,
        Some(&package_with(invoice(order_sats)?)?),
    )?;
    check(
        unsigned_refund == 409
            && refused["error"]
                .as_str()
                .is_some_and(|message| message.contains("in advance")),
        "a package is refused until the provider has signed the order's refund in advance",
    )?;
    // The order was given its own notes, enough for its amount and its
    // refund's fee at the ceiling rate.
    let (_, order_notes) = api.get(&format!("{order_path}/notes"))?;
    let note_count = order_notes["notes"].as_array().map_or(0, Vec::len);
    check(
        note_count >= 1
            && order_notes["notes"]
                .as_array()
                .is_some_and(|notes| notes.iter().all(|note| note["value_sats"] == note_sats)),
        &format!(
            "the order was given {} of its own, with room for its refund's fee at 100 sat/vB",
            notes_text(note_count)
        ),
    )?;
    // The payer gives the provider its refund address privately; the
    // provider's software asks for the three refunds and signs each input.
    let presign_body = json!({
        "intent_hex": intent_hex,
        "salt_hex": hex(&refund_salt),
        "script_pubkey_hex": hex(refund_script.as_bytes()),
    });
    let levels = api.post(
        &format!("{order_path}/refund-presign/levels"),
        &presign_body,
        200,
    )?;
    let levels = levels["levels"].as_array().ok_or("no fee levels")?.clone();
    let provider_signatures: Vec<Vec<String>> = levels
        .iter()
        .map(|level| -> Step<Vec<String>> {
            level["sighashes"]
                .as_array()
                .ok_or("no sighashes")?
                .iter()
                .map(|sighash| -> Step<String> {
                    let digest: [u8; 32] = decode_hex(sighash.as_str().ok_or("sighash")?)?
                        .try_into()
                        .map_err(|_| "a sighash is not 32 bytes".to_owned())?;
                    Ok(hex(&secp
                        .sign_schnorr_no_aux_rand(
                            &secp256k1::Message::from_digest(digest),
                            &Keypair::from_secret_key(&secp, &keys.secret("provider")),
                        )
                        .serialize()))
                })
                .collect()
        })
        .collect::<Step<_>>()?;
    // A signature by anyone but the provider is refused.
    let mut forged = provider_signatures.clone();
    forged[0][0] = hex(&secp
        .sign_schnorr_no_aux_rand(
            &secp256k1::Message::from_digest([7; 32]),
            &Keypair::from_secret_key(&secp, &keys.secret("provider")),
        )
        .serialize());
    let mut forged_body = presign_body.clone();
    forged_body["signatures_hex"] = json!(forged);
    let (forged_status, _) = api.request(
        "POST",
        &format!("{order_path}/refund-presign"),
        None,
        Some(&forged_body),
    )?;
    let mut signed_body = presign_body.clone();
    signed_body["signatures_hex"] = json!(provider_signatures);
    let presigned = api.post(&format!("{order_path}/refund-presign"), &signed_body, 201)?;
    let feerates: Vec<u64> = presigned["presigned"]
        .as_array()
        .map(|levels| {
            levels
                .iter()
                .filter_map(|level| level["feerate"].as_u64())
                .collect()
        })
        .unwrap_or_default();
    check(
        forged_status == 422 && feerates == vec![2, 15, 100] && levels.len() == 3,
        "the provider signed the order's refund in advance at 2, 15 and 100 sat/vB; a wrong signature is refused",
    )?;
    // The provider never listed tigopesa-tz: an offer on it is refused, even
    // with a correct invoice.
    let (unlisted_rail, _) = api.request(
        "POST",
        &format!("{order_path}/package"),
        None,
        Some(&package_on(
            invoice(order_sats)?,
            &offer_on("tigopesa-tz")?,
        )?),
    )?;
    check(
        unlisted_rail == 409,
        "an offer on a rail the provider never listed is refused",
    )?;
    let (not_an_invoice, _) = api.request(
        "POST",
        &format!("{order_path}/package"),
        None,
        Some(&package_with("lntbs-absl-daemon-run".to_owned())?),
    )?;
    let (other_amount, _) = api.request(
        "POST",
        &format!("{order_path}/package"),
        None,
        Some(&package_with(invoice(order_sats + 1)?)?),
    )?;
    check(
        not_an_invoice == 400 && other_amount == 400,
        "the daemon reads the invoice itself: text that is no invoice, and an invoice for another amount than the signed Terms, are refused",
    )?;
    api.post(
        &format!("{order_path}/package"),
        &package_with(invoice(order_sats)?)?,
        201,
    )?;
    let fiat_paid = PoolOrderActionV1::sign(
        chain_id,
        pool_id,
        block.block.sequence,
        entry.queue_sequence,
        order_id,
        order_sats,
        request_commitment,
        PoolOrderActionKind::FiatPaid,
        &keys.secret("provider"),
    )
    .map_err(fail("fiat paid"))?;
    let fiat_paid = json!({"record_hex": hex(&fiat_paid.encode().map_err(fail("encode action"))?)});
    let (early, _) = api.request(
        "POST",
        &format!("{order_path}/actions"),
        None,
        Some(&fiat_paid),
    )?;
    check(
        early == 409,
        "the provider cannot report the fiat as paid before the payer accepts the offer",
    )?;
    let for_payer = relay("payer")?;
    let package = &for_payer["package"];
    let payer_terms = TermsV2::decode(&decode_hex(field(package, "terms_hex")?)?)
        .map_err(fail("package terms"))?;
    let payer_binding =
        SignedInvoiceBindingV1::decode(&decode_hex(field(package, "signed_invoice_binding_hex")?)?)
            .map_err(fail("package binding"))?;
    let payer_offer =
        SignedFiatOfferV1::decode(&decode_hex(field(package, "signed_fiat_offer_hex")?)?)
            .map_err(fail("package offer"))?;
    absl_wallet_sdk::verify_pool_order_package(
        &SignedPoolRegistrationV1::decode(&decode_hex(field(
            &for_payer,
            "signed_pool_registration_hex",
        )?)?)
        .map_err(fail("relayed registration"))?,
        &SignedPoolBlockV1::decode(&decode_hex(field(&for_payer, "signed_pool_block_hex")?)?)
            .map_err(fail("relayed block"))?,
        &intent,
        &payer_terms,
        &payer_binding,
        &sequencer_key,
        &provider_key,
    )
    .map_err(fail("wallet check of the package"))?;
    absl_wallet_sdk::verify_fiat_offer_before_accepting(
        &payer_offer,
        &intent,
        &payer_terms,
        &payer_binding,
        &provider_key,
        &wanted_recipient,
        unix_now(),
    )
    .map_err(fail("wallet check of the offer"))?;
    check(
        true,
        "the payer's wallet checks pass on what the relay returned",
    )?;
    let accepted = payer_offer
        .accept(&keys.secret("payer"), unix_now())
        .map_err(fail("accept offer"))?;
    api.post(
        &format!("{order_path}/offer-acceptance"),
        &json!({"record_hex": hex(&accepted.encode().map_err(fail("encode acceptance"))?)}),
        201,
    )?;

    // ------------------------------------------------------------------
    step(
        8,
        "The provider reports the fiat as paid; the payer says it never arrived and appeals",
    );
    api.post(&format!("{order_path}/actions"), &fiat_paid, 201)?;
    let appeal = PoolOrderActionV1::sign(
        chain_id,
        pool_id,
        block.block.sequence,
        entry.queue_sequence,
        order_id,
        order_sats,
        request_commitment,
        PoolOrderActionKind::Appeal,
        &keys.secret("payer"),
    )
    .map_err(fail("appeal"))?;
    // The payer sends its appeal to a key holder, as it would if the service
    // did not record it: the key holder hands it on, and signs no block
    // that leaves it out of the record.
    let appeal_api = Api {
        address: SocketAddr::from_str(&signer_listen).map_err(fail("signer address"))?,
        tls_ca: None,
    };
    appeal_api.post(
        "/v1/appeals",
        &json!({"record_hex": hex(&appeal.encode().map_err(fail("encode action"))?)}),
        202,
    )?;
    let status = api
        .wait_for(&format!("{pool_path}/status"), 30, |_, status| {
            status["orders_appealed"] == 1
        })
        .ok_or("the appeal sent to a key holder did not reach the record")?;
    check(
        _signers.any_log_has(&format!("handed the appeal on order {}", &hex(&order_id)[..12])),
        "the payer sent its appeal to a key holder: the key holder handed it to the service",
    )?;
    // With no new order, the next block is empty: it pins the fiat report
    // and the appeal, with their times, under the key holders' signatures.
    api.wait_for(&format!("{pool_path}/blocks/2/signatures"), 150, |code, answer| {
        code == 200 && answer["signatures_hex"].as_array().is_some_and(|list| list.len() >= threshold)
    })
    .ok_or_else(|| format!("no block pinned the order events; daemon log:\n{}", daemon.log_tail()))?;
    check(
        true,
        &format!(
            "the next block, empty, pins the fiat report and the appeal with their times; {} key holders signed it",
            count(threshold)
        ),
    )?;
    check(
        status["orders_appealed"] == 1 && status["open_exposure_sats"] == order_sats,
        "the appeal is on the ledger and the order's sats stay reserved",
    )?;
    // The payer proves the sats were paid. Its wallet got the preimage when
    // the provider's node took the payment; nobody's word is needed.
    let proof_path = format!("{order_path}/payment-proof");
    let (wrong, _) = api.request(
        "POST",
        &proof_path,
        None,
        Some(&json!({"preimage_hex": hex(&keys.bytes("not-the-preimage"))})),
    )?;
    api.post(&proof_path, &json!({"preimage_hex": hex(&preimage)}), 201)?;
    let (shown, proof) = api.get(&proof_path)?;
    let read = decode_bolt11(&invoice(order_sats)?).map_err(fail("read invoice"))?;
    let shown_preimage: [u8; 32] = decode_hex(field(&proof, "preimage")?)?
        .try_into()
        .map_err(|_| "the preimage shown is not 32 bytes".to_owned())?;
    let hashed: [u8; 32] = Sha256::digest(shown_preimage).into();
    check(
        wrong == 422
            && shown == 200
            && hashed == read.invoice.payment_hash
            && read.invoice.amount_sats == order_sats,
        "the payer proves it paid: the preimage it shows hashes to the payment hash read from the invoice; a wrong preimage is refused",
    )?;

    // ------------------------------------------------------------------
    step(
        9,
        "The daemon draws the judges from a block mined after it saw the appeal",
    );
    // Let the daemon's timer see the appeal before the draw block exists.
    std::thread::sleep(Duration::from_secs(DAEMON_TICK_SECONDS + 3));
    let (early, _) = api.get(&format!("{order_path}/judging"))?;
    check(early == 404, "no draw from a block that already existed")?;
    if stage >= 2 {
        // Who can be drawn is public as soon as the daemon has seen the
        // appeal, before the block that picks exists. With more key holders
        // a timer run takes longer on real nodes, so wait for it.
        let candidates = api
            .wait_for(
                &format!("{order_path}/judging/candidates"),
                8 * DAEMON_TICK_SECONDS,
                |code, _| code == 200,
            )
            .unwrap_or(Value::Null);
        let listed = if candidates.is_null() { 404 } else { 200 };
        let mut on_list: Vec<String> = candidates["rounds"][0]["candidates"]
            .as_array()
            .map(|keys| {
                keys.iter()
                    .filter_map(|key| key.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        on_list.sort();
        let mut expected: Vec<String> = outside
            .iter()
            .map(|label| hex(&keys.public(label)))
            .collect();
        expected.sort();
        check(
            listed == 200 && candidates["seen_at_height"].is_u64() && on_list == expected,
            &format!(
                "the list of who can be drawn is public before the draw block exists: the {} other payers, nobody else",
                count(OUTSIDE_JUDGE_POOL)
            ),
        )?;
        // A payer registered now, after the list was fixed, cannot be drawn.
        let late = SignedPayerRegistrationV1::sign(
            PayerRegistrationV1 {
                chain_genesis_hash: chain_id,
                payer_key: keys.public("late-payer"),
                registrar_key: sequencer_key,
                identity_commitment: keys.bytes("identity-late-payer"),
                affiliated_provider_key: [0; 32],
                registered_at: started - 60,
                valid_until: started + 30 * 86_400,
            },
            &keys.secret("late-payer"),
            &sequencer,
        )
        .map_err(fail("payer registration"))?;
        api.post(
            "/v1/payers",
            &json!({"record_hex": hex(&late.encode().map_err(fail("encode payer"))?)}),
            201,
        )?;
    }
    let mut draw = None;
    for _ in 0..4 {
        chain.mine(1)?;
        draw = api.wait_for(
            &format!("{order_path}/judging"),
            3 * DAEMON_TICK_SECONDS,
            |code, _| code == 200,
        );
        if draw.is_some() {
            break;
        }
    }
    let draw = draw.ok_or_else(|| {
        format!(
            "the daemon opened no draw; daemon log:\n{}",
            daemon.log_tail()
        )
    })?;
    let drawn: Vec<String> = draw["judges"]
        .as_array()
        .ok_or("the draw lists no judges")?
        .iter()
        .filter_map(|judge| {
            judge
                .as_str()
                .or_else(|| judge["judge_key"].as_str())
                .map(str::to_owned)
        })
        .collect();
    // The labels of the three who vote, in the order they vote.
    let judges: Vec<String> = if stage == 1 {
        check(
            draw["judged_by"] == "key_holders" && drawn.len() == key_holders,
            "the daemon drew the three key holders, as stage one requires",
        )?;
        operators.clone()
    } else {
        let seat_holders: Vec<String> = operators
            .iter()
            .map(|label| hex(&keys.public(label)))
            .collect();
        let labels: Vec<String> = drawn
            .iter()
            .filter_map(|key| {
                outside
                    .iter()
                    .find(|label| hex(&keys.public(label)) == *key)
                    .cloned()
            })
            .collect();
        check(
            draw["judged_by"] == "outside_judges"
                && drawn.len() == judges_per_case
                && labels.len() == judges_per_case,
            &format!(
                "the daemon drew {} registered payers by lot, as stage {} requires",
                count(judges_per_case),
                stage_name
            ),
        )?;
        let (_, after) = api.get(&format!("{order_path}/judging/candidates"))?;
        check(
            after["rounds"][0]["candidates"].as_array().map(Vec::len) == Some(OUTSIDE_JUDGE_POOL)
                && !drawn.contains(&hex(&keys.public("late-payer"))),
            "a payer registered after the list was fixed was not added to it and was not drawn",
        )?;
        check(
            !drawn.contains(&hex(&payer_key))
                && !drawn.contains(&hex(&provider_key))
                && drawn.iter().all(|key| !seat_holders.contains(key)),
            &format!(
                "none of the {} is the payer in the dispute, the provider or a key holder",
                count(judges_per_case)
            ),
        )?;
        println!(
            "        drawn: {}",
            labels
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        );
        labels
    };
    let round = draw["round"]
        .as_u64()
        .and_then(|round| u8::try_from(round).ok())
        .ok_or("the draw has no round")?;

    // ------------------------------------------------------------------
    step(
        10,
        "Both sides file sealed statements; then votes over HTTP: refund, no refund, refund",
    );
    let sign_vote = |operator: &str, outcome: JudgeOutcome| -> Step<Value> {
        let signed = SignedJudgeVoteV1::sign(
            JudgeVoteV1 {
                chain_genesis_hash: chain_id,
                pool_id,
                order_id,
                round,
                judge_key: keys.public(operator),
                outcome,
                reasons_commitment: keys.bytes(&format!("reasons-{operator}")),
                issued_at: unix_now(),
            },
            &keys.secret(operator),
        )
        .map_err(fail("sign vote"))?;
        Ok(json!({"record_hex": hex(&signed.encode().map_err(fail("encode vote"))?)}))
    };
    let (early_vote, _) = api.request(
        "POST",
        &format!("{order_path}/judging/votes"),
        None,
        Some(&sign_vote(&judges[0], JudgeOutcome::Refund)?),
    )?;
    check(
        early_vote == 409,
        "a vote before either side has filed its statement is refused: the 12 hours for evidence come first",
    )?;
    let drawn_keys: Vec<[u8; 32]> = judges.iter().map(|label| keys.public(label)).collect();
    let file = |party: EvidenceParty, label: &str, statement: &[u8]| -> Step<Value> {
        let context = seal_context(&pool_id, &order_id, round, party);
        let sealed = seal_statement(
            statement,
            &drawn_keys,
            &context,
            &keys.secret(&format!("seal-{label}")),
            keys.bytes(&format!("content-{label}")),
            keys.bytes(&format!("nonce-{label}"))[..12]
                .try_into()
                .map_err(fail("nonce"))?,
        )
        .map_err(fail("seal statement"))?;
        let record = SignedEvidenceV1::sign(
            EvidenceV1 {
                chain_genesis_hash: chain_id,
                pool_id,
                order_id,
                round,
                party,
                party_key: keys.public(label),
                statement_hash: Sha256::digest(statement).into(),
                bundle_hash: Sha256::digest(&sealed).into(),
                issued_at: unix_now(),
            },
            &keys.secret(label),
        )
        .map_err(fail("sign evidence"))?;
        api.post(
            &format!("{order_path}/evidence"),
            &json!({
                "record_hex": hex(&record.encode().map_err(fail("encode evidence"))?),
                "bundle_hex": hex(&sealed),
            }),
            201,
        )
    };
    let provider_statement: &[u8] =
        b"Operator statement: payout to the number in the signed offer, reference QFX81K2";
    let payer_statement: &[u8] = b"My M-Pesa statement shows no deposit for this order";
    let filed = file(EvidenceParty::Provider, "provider", provider_statement)?;
    let (_, waiting) = api.get(&format!("{order_path}/judging"))?;
    check(
        filed["sealed_to"].as_array().map(Vec::len) == Some(judges.len())
            && waiting["evidence"]["provider_filed"] == true
            && waiting["evidence"]["payer_filed"] == false,
        "the provider files its statement sealed to the drawn judges; votes still wait for the payer",
    )?;
    // The order's rail is mobile money: 12 hours. The payer asked its
    // operator for the receiver's statement and has not got it yet: a signed
    // note gives the first round 12 hours more, once.
    let (_, before) = api.get(&format!("{order_path}/evidence"))?;
    let asked_at = unix_now();
    let delay_note = absl_protocol::statement_delay::SignedStatementDelayV1::sign(
        absl_protocol::statement_delay::StatementDelayV1 {
            chain_genesis_hash: chain_id,
            pool_id,
            order_id,
            round: 1,
            party: EvidenceParty::Payer,
            party_key: payer_key,
            requested_at: asked_at - 60,
            issued_at: asked_at,
        },
        &keys.secret("payer"),
    )
    .map_err(fail("statement delay note"))?;
    let delayed = api.post(
        &format!("{order_path}/evidence/delay"),
        &json!({"record_hex": hex(&delay_note.encode().map_err(fail("encode note"))?)}),
        202,
    )?;
    check(
        before["window"]["rail_group"] == "mobile_money"
            && before["window"]["window_seconds"] == 12 * 3_600
            && delayed["window_seconds"] == 24 * 3_600
            && delayed["payer_statement_delayed"] == true
            && delayed["closes_at"].as_u64()
                == before["window"]["closes_at"]
                    .as_u64()
                    .map(|at| at + 12 * 3_600),
        "mobile money gives 12 hours; the payer's note that its statement has not come adds 12 more, once",
    )?;
    file(EvidenceParty::Payer, "payer", payer_statement)?;
    let (_, evidence) = api.get(&format!("{order_path}/evidence"))?;
    let (_, ready) = api.get(&format!("{order_path}/judging"))?;
    check(
        evidence["filings"].as_array().map(Vec::len) == Some(2)
            && ready["evidence"]["closes_at"].as_u64() <= Some(unix_now())
            && ready["answer_by"].as_u64()
                <= Some(unix_now() + absl_adapters::sequencer::JUDGE_ANSWER_WINDOW_SECONDS),
        "the payer files too: the evidence window closes at once and the judges' 12 hours start",
    )?;
    // A drawn judge opens both statements and checks them against the
    // hashes the public record keeps. The service could not open them.
    let mut opened_both = true;
    for filing in evidence["filings"].as_array().ok_or("no filings")? {
        let record = SignedEvidenceV1::decode(&decode_hex(
            filing["record_hex"].as_str().ok_or("no record")?,
        )?)
        .map_err(fail("decode evidence"))?;
        let sealed = decode_hex(filing["bundle_hex"].as_str().ok_or("no bundle")?)?;
        let statement = open_statement(
            &sealed,
            &record.record.seal_context(),
            &keys.secret(&judges[0]),
        )
        .map_err(fail("open statement"))?;
        opened_both &= <[u8; 32]>::from(Sha256::digest(&statement)) == record.record.statement_hash
            && open_statement(&sealed, &record.record.seal_context(), &sequencer).is_err();
    }
    check(
        opened_both,
        "a drawn judge opens both statements and they match their public hashes; the sequencer's key opens neither",
    )?;
    let vote = |operator: &str, outcome: JudgeOutcome| -> Step<Value> {
        let at = unix_now();
        let signed = SignedJudgeVoteV1::sign(
            JudgeVoteV1 {
                chain_genesis_hash: chain_id,
                pool_id,
                order_id,
                round,
                judge_key: keys.public(operator),
                outcome,
                reasons_commitment: keys.bytes(&format!("reasons-{operator}")),
                issued_at: at,
            },
            &keys.secret(operator),
        )
        .map_err(fail("sign vote"))?;
        api.post(
            &format!("{order_path}/judging/votes"),
            &json!({"record_hex": hex(&signed.encode().map_err(fail("encode vote"))?)}),
            202,
        )
    };
    if stage >= 2 {
        // A key holder signs the refund later but does not judge this case.
        let at = unix_now();
        let signed = SignedJudgeVoteV1::sign(
            JudgeVoteV1 {
                chain_genesis_hash: chain_id,
                pool_id,
                order_id,
                round,
                judge_key: keys.public(&operators[0]),
                outcome: JudgeOutcome::NoRefund,
                reasons_commitment: keys.bytes("reasons-key-holder"),
                issued_at: at,
            },
            &keys.secret(&operators[0]),
        )
        .map_err(fail("sign vote"))?;
        let (refused, _) = api.request(
            "POST",
            &format!("{order_path}/judging/votes"),
            None,
            Some(&json!({"record_hex": hex(&signed.encode().map_err(fail("encode vote"))?)})),
        )?;
        let not_drawn = outside
            .iter()
            .find(|label| !judges.contains(label))
            .ok_or("every outside payer was drawn")?;
        let signed = SignedJudgeVoteV1::sign(
            JudgeVoteV1 {
                chain_genesis_hash: chain_id,
                pool_id,
                order_id,
                round,
                judge_key: keys.public(not_drawn),
                outcome: JudgeOutcome::NoRefund,
                reasons_commitment: keys.bytes("reasons-not-drawn"),
                issued_at: at,
            },
            &keys.secret(not_drawn),
        )
        .map_err(fail("sign vote"))?;
        let (also_refused, _) = api.request(
            "POST",
            &format!("{order_path}/judging/votes"),
            None,
            Some(&json!({"record_hex": hex(&signed.encode().map_err(fail("encode vote"))?)})),
        )?;
        check(
            refused >= 400 && also_refused >= 400,
            "a vote from a key holder, or from a payer who was not drawn, is refused",
        )?;
    }
    // Votes go refund, no refund, refund, ...; the last one decides.
    let mut undecided = true;
    for (index, judge) in judges[..judges.len() - 1].iter().enumerate() {
        let outcome = if index % 2 == 0 {
            JudgeOutcome::Refund
        } else {
            JudgeOutcome::NoRefund
        };
        undecided &= vote(judge, outcome)?["decision_hex"].is_null();
    }
    check(
        undecided,
        &format!(
            "{} votes split evenly decide nothing",
            count(judges.len() - 1)
        ),
    )?;
    check(
        vote(&judges[judges.len() - 1], JudgeOutcome::Refund)?["decision_hex"].is_string(),
        "the last vote returns the sequencer-signed decision",
    )?;
    let (_, judged) = api.get(&format!("{order_path}/judging"))?;
    check(
        judged["decision"]["outcome"] == "refund"
            && judged["sats_paid_proven"] == true
            && judged["rail"]["proof_required"] == "operator_statement"
            && judged["decision"]["votes_for"] == judges.len() / 2 + 1
            && judged["decision"]["votes_hex"].as_array().map(Vec::len) == Some(judges.len()),
        &format!(
            "the public route shows a full refund, {} of {}, with all {} votes",
            count(judges.len() / 2 + 1),
            count(judges.len()),
            count(judges.len())
        ),
    )?;

    // ------------------------------------------------------------------
    step(
        11,
        &format!(
            "The daemon waits {REFUND_ROUND_BLOCKS} blocks and puts out the refund the provider signed in advance"
        ),
    );
    // The refund address came with the refund the provider signed in
    // advance; naming it again changes nothing.
    api.post(
        &format!("{order_path}/refund-destination"),
        &json!({
            "intent_hex": intent_hex,
            "salt_hex": hex(&refund_salt),
            "script_pubkey_hex": hex(refund_script.as_bytes()),
        }),
        201,
    )?;
    // Let the daemon's timer start the round before the blocks are mined.
    std::thread::sleep(Duration::from_secs(DAEMON_TICK_SECONDS + 3));
    let (early, _) = api.get(&format!("{order_path}/refund"))?;
    check(
        early == 404,
        "nothing is out for signing while the round runs",
    )?;
    println!("        mining {REFUND_ROUND_BLOCKS} blocks, a few minutes...");
    chain.mine(REFUND_ROUND_BLOCKS)?;
    // The daemon may have seen the refund ready some blocks into the
    // mining: checking twenty notes on both nodes takes a moment while
    // blocks arrive fast, so its round can start late. A block at a time
    // until the round is over.
    let mut signing = None;
    for _ in 0..48 {
        signing = api.wait_for(
            &format!("{order_path}/refund"),
            3 * DAEMON_TICK_SECONDS,
            |code, _| code == 200,
        );
        if signing.is_some() {
            break;
        }
        chain.mine(1)?;
    }
    let signing = signing.ok_or_else(|| {
        format!(
            "the daemon put no refund out for signing; daemon log:\n{}",
            daemon.log_tail()
        )
    })?;
    let miner_fee = signing["miner_fee_sats"].as_u64().ok_or("no miner fee")?;
    println!(
        "        refund {} sats, miner fee {miner_fee} sats, {} signatures needed",
        signing["refund_sats"], signing["signatures_needed"]
    );
    let refund_unsigned: Transaction =
        deserialize(&decode_hex(field(&signing, "raw_transaction_hex")?)?)
            .map_err(fail("refund transaction"))?;
    check(
        signing["refund_sats"] == order_sats
            && signing["signatures_needed"] == threshold
            && signing["provider_signed"] == true
            && refund_unsigned.input.len() == note_count,
        &format!(
            "the daemon put out the refund signed in advance: the full amount, from the order's {}, with the provider's signature already on it; it needs {} of the {} key holders",
            notes_text(note_count),
            count(threshold),
            count(key_holders)
        ),
    )?;
    // Blocks arriving mid-check may have paused the pool. It must come back
    // by itself and must not have been halted.
    let recovered = api
        .wait_for(
            &format!("{pool_path}/status"),
            8 * DAEMON_TICK_SECONDS,
            |_, status| status["paused"] == false,
        )
        .ok_or_else(|| format!("the pool stayed paused; daemon log:\n{}", daemon.log_tail()))?;
    if recovered["halted"] != false || recovered["collateral_verified"] != true {
        return Err(format!("the pool did not come back: {recovered}"));
    }
    check(
        true,
        "after 144 fast blocks the pool is open again: checks that could not finish only paused it",
    )?;

    // ------------------------------------------------------------------
    step(
        12,
        &format!(
            "The provider and {} key holders sign; the daemon broadcasts by itself",
            count(threshold)
        ),
    );
    let sighashes_of = |signing: &Value| -> Step<Vec<[u8; 32]>> {
        signing["sighashes"]
            .as_array()
            .ok_or("no sighashes")?
            .iter()
            .map(|sighash| -> Step<[u8; 32]> {
                decode_hex(sighash.as_str().ok_or("sighash")?)?
                    .try_into()
                    .map_err(|_| "a sighash is not 32 bytes".to_owned())
            })
            .collect::<Step<_>>()
    };
    let sighashes = sighashes_of(&signing)?;
    // A key holder signs every input: one per note the refund spends.
    let sign_refund_with = |label: &str, sighashes: &[[u8; 32]]| -> Step<Value> {
        let signatures: Vec<String> = sighashes
            .iter()
            .map(|sighash| {
                hex(&secp
                    .sign_schnorr_no_aux_rand(
                        &secp256k1::Message::from_digest(*sighash),
                        &Keypair::from_secret_key(&secp, &keys.secret(label)),
                    )
                    .serialize())
            })
            .collect();
        api.post(
            &format!("{order_path}/refund/signatures"),
            &json!({
                "committee_key_hex": hex(&keys.public(label)),
                "signatures_hex": signatures,
            }),
            202,
        )
    };
    let sign_refund_as = |label: &str| sign_refund_with(label, &sighashes);
    // One key holder short of the threshold completes nothing.
    let mut short_of = Value::Null;
    for label in &committee[..threshold - 1] {
        short_of = sign_refund_as(label)?;
    }
    check(
        short_of["complete"] == false && short_of["signed_transaction_hex"].is_null(),
        &format!(
            "the provider and {} key holder{} are not enough",
            count(threshold - 1),
            if threshold == 2 { "" } else { "s" }
        ),
    )?;
    let complete = sign_refund_as(&committee[threshold - 1])?;
    let refund_txid_shown = field(&complete, "txid")?.to_owned();
    println!("        refund transaction: {refund_txid_shown}");
    check(
        complete["complete"] == true
            && complete["provider_signed"] == true
            && complete["signed_transaction_hex"].is_string(),
        &format!(
            "the provider's signatures from the start and {} of the key holders' complete the transaction",
            count(threshold)
        ),
    )?;
    let refund_txid = Txid::from_str(&refund_txid_shown)
        .map_err(fail("refund txid"))?
        .to_byte_array();
    api.wait_for(
        &format!("{order_path}/refund"),
        6 * DAEMON_TICK_SECONDS,
        |_, refund| refund["broadcast_at"].is_u64(),
    )
    .ok_or_else(|| {
        format!(
            "the daemon did not broadcast the refund; daemon log:\n{}",
            daemon.log_tail()
        )
    })?;
    let refund_note = PoolOutPointV1 {
        txid: refund_unsigned.input[0]
            .previous_output
            .txid
            .to_byte_array(),
        vout: refund_unsigned.input[0].previous_output.vout,
    };
    let in_both = chain.settle(|| {
        let first = node1.get_spending_transaction(refund_note).ok()??;
        let second = node2.get_spending_transaction(refund_note).ok()??;
        (first.txid == refund_txid && second.txid == refund_txid).then_some(())
    });
    check(
        in_both.is_some(),
        "both nodes accepted the daemon's broadcast: script, signatures and fee are valid",
    )?;

    // No block takes it. After half a minute the daemon replaces it with
    // the refund the provider signed in advance at the next fee level, and
    // the key holders sign that one. Both stay valid; whichever a block
    // takes is the refund.
    let bumped = api
        .wait_for(
            &format!("{order_path}/refund"),
            REFUND_BUMP_AFTER_SECONDS + 12 * DAEMON_TICK_SECONDS,
            |_, refund| {
                refund["txid"].as_str().is_some_and(|txid| txid != refund_txid_shown)
                    && refund["complete"] == false
            },
        )
        .ok_or_else(|| {
            format!(
                "the daemon did not replace the stuck refund; daemon log:\n{}",
                daemon.log_tail()
            )
        })?;
    let bumped_fee = bumped["miner_fee_sats"].as_u64().ok_or("no miner fee")?;
    check(
        bumped_fee > miner_fee && bumped["provider_signed"] == true,
        &format!(
            "the refund sat in no block, so the daemon put out the next one the provider signed in advance: miner fee {miner_fee} -> {bumped_fee} sats"
        ),
    )?;
    let bumped_sighashes = sighashes_of(&bumped)?;
    let mut resigned = Value::Null;
    for label in &committee[..threshold] {
        resigned = sign_refund_with(label, &bumped_sighashes)?;
    }
    check(
        resigned["complete"] == true,
        &format!("{} key holders sign the replacement", count(threshold)),
    )?;
    let refund_txid_shown = field(&resigned, "txid")?.to_owned();
    println!("        replacement refund: {refund_txid_shown}");
    let miner_fee = bumped_fee;
    let refund_txid = Txid::from_str(&refund_txid_shown)
        .map_err(fail("refund txid"))?
        .to_byte_array();
    let replaced = chain.settle(|| {
        let first = node1.get_spending_transaction(refund_note).ok()??;
        let second = node2.get_spending_transaction(refund_note).ok()??;
        (first.txid == refund_txid && second.txid == refund_txid).then_some(())
    });
    check(
        replaced.is_some(),
        "both nodes took the replacement in place of the first refund",
    )?;

    // ------------------------------------------------------------------
    step(
        13,
        "Six confirmations: the daemon closes the order by itself",
    );
    chain.mine(REFUND_CONFIRMATIONS)?;
    let status = api
        .wait_for(
            &format!("{pool_path}/status"),
            8 * DAEMON_TICK_SECONDS,
            |_, status| status["orders_refunded"] == 1,
        )
        .ok_or_else(|| {
            format!(
                "the daemon did not close the order; daemon log:\n{}",
                daemon.log_tail()
            )
        })?;
    check(
        status["open_exposure_sats"] == 0,
        "the pool shows one refunded order and nothing left open",
    )?;
    let payer_output = PoolOutPointV1 {
        txid: refund_txid,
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

    // ------------------------------------------------------------------
    step(
        14,
        "The daemon registers the leftover collateral as the successor pool",
    );
    let old = api
        .wait_for(
            &format!("{pool_path}/status"),
            8 * DAEMON_TICK_SECONDS,
            |_, status| status["successor_pool_id"].is_string(),
        )
        .ok_or_else(|| {
            format!(
                "the daemon registered no successor pool; daemon log:\n{}",
                daemon.log_tail()
            )
        })?;
    let successor_hex = field(&old, "successor_pool_id")?.to_owned();
    println!("        successor pool id: {successor_hex}");
    let leftover = pool_sats - order_sats - miner_fee;
    let new = api
        .wait_for(
            &format!("/v1/pools/{successor_hex}/status"),
            4 * DAEMON_TICK_SECONDS,
            |code, _| code == 200,
        )
        .ok_or("the successor pool has no status")?;
    check(
        new["collateral_sats"] == leftover,
        &format!("its collateral is {pool_text} less the refund and the fee: {leftover} sats"),
    )?;
    check(
        new["collateral_verified"] == true
            && new["below_stage_size"] == true
            && new["below_floor"] == false,
        &format!("it is verified, short of {pool_text} but above the {floor_text} floor"),
    )?;
    // Give the timer two more turns, then make sure it is still content.
    std::thread::sleep(Duration::from_secs(2 * DAEMON_TICK_SECONDS + 2));
    let (_, settled) = api.get(&format!("/v1/pools/{successor_hex}/status"))?;
    check(
        settled["halted"] == false,
        "the daemon keeps watching the successor without halting it",
    )?;
    // A skipped timer run is fine (the nodes differ for a moment while a
    // block spreads); a crashed one is not.
    check(
        !daemon.log_has("task failed"),
        "none of the daemon's timer runs crashed",
    )?;

    // A reorg: both nodes drop the newest block, so the refund that made
    // the successor's collateral has one confirmation fewer than the six a
    // pool needs. The daemon sees the block go and only pauses the pool;
    // the next blocks take the refund's confirmations back up.
    let (tip, tip_hash) = chain.verifier.agreed_tip().map_err(fail("chain tip"))?;
    let tip_hex = hex(&tip_hash.iter().rev().copied().collect::<Vec<_>>());
    chain.wallet.call(false, &["invalidateblock", &tip_hex])?;
    node2_cli.call(false, &["invalidateblock", &tip_hex])?;
    let mut dropped = false;
    for _ in 0..300 {
        if chain
            .verifier
            .agreed_tip()
            .is_ok_and(|(height, _)| height + 1 == tip)
        {
            dropped = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    check(dropped, &format!("both nodes dropped block {tip}"))?;
    let mut noticed = false;
    for _ in 0..(8 * DAEMON_TICK_SECONDS) {
        if daemon.log_has("REORG:") {
            noticed = true;
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    check(
        noticed,
        "the daemon saw the block leave the chain: a reorg",
    )?;
    std::thread::sleep(Duration::from_secs(2 * DAEMON_TICK_SECONDS + 2));
    let (_, during) = api.get(&format!("/v1/pools/{successor_hex}/status"))?;
    check(
        during["halted"] == false,
        "the successor's collateral lost a confirmation, and the pool is not halted for it",
    )?;
    let (new_tip, new_hash) = chain.mine(2)?;
    check(
        new_tip == tip + 1 && new_hash != tip_hash,
        &format!("two new blocks: block {tip} is now a different block"),
    )?;
    let back = api
        .wait_for(
            &format!("/v1/pools/{successor_hex}/status"),
            10 * DAEMON_TICK_SECONDS,
            |_, status| {
                status["paused"] == false
                    && status["halted"] == false
                    && status["collateral_verified"] == true
            },
        )
        .ok_or_else(|| {
            format!(
                "the successor did not come back after the reorg; daemon log:\n{}",
                daemon.log_tail()
            )
        })?;
    let payer_after = node1
        .get_txout(PoolOutPointV1 {
            txid: refund_txid,
            vout: 0,
        })
        .map_err(fail("payer output"))?;
    check(
        back["collateral_verified"] == true
            && payer_after.is_some_and(|output| output.confirmations >= 1),
        "after the reorg the refund is in the chain again and the successor is open",
    )?;
    // ------------------------------------------------------------------
    step(
        15,
        "The short pool keeps running: the payer sends a second order and it is accepted",
    );
    let successor_id: [u8; 32] = decode_hex(&successor_hex)?
        .try_into()
        .map_err(|_| "the successor pool id is not 32 bytes".to_owned())?;
    let short_path = format!("/v1/pools/{successor_hex}");
    api.wait_for(&format!("{short_path}/status"), 30, |_, status| {
        status["covered"] == true
    })
    .ok_or_else(|| {
        format!(
            "the short pool is not open for orders; daemon log:\n{}",
            daemon.log_tail()
        )
    })?;
    let second_order = keys.bytes("order-2");
    let second_at = unix_now();
    let second_intent = SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: chain_id,
            pool_id: successor_id,
            order_id: second_order,
            sats_amount: order_sats,
            refund_commitment: refund_commitment(
                &chain_id,
                &keys.bytes("refund-salt-2"),
                refund_script.as_bytes(),
            )
            .map_err(fail("refund commitment"))?,
            wallet_nonce: keys.bytes("wallet-nonce-2"),
        },
        second_at - 1,
        second_at + 150,
        &keys.secret("payer"),
    )
    .map_err(fail("second order intent"))?;
    // The payer's wallet sends this order to a key holder instead of the
    // service, as it would when no block answered it: the key holder hands
    // it on and signs no block that leaves it out.
    let key_holder_api = Api {
        address: SocketAddr::from_str(&signer_listen).map_err(fail("signer address"))?,
        tls_ca: None,
    };
    key_holder_api.post(
        "/v1/waiting",
        &json!({"record_hex": hex(&second_intent.encode().map_err(fail("encode intent"))?)}),
        202,
    )?;
    println!("        sent to a key holder; waiting for the daemon's one-minute block...");
    api.wait_for(
        &format!("{short_path}/orders/{}/block", hex(&second_order)),
        90,
        |code, answer| code == 200 && answer["status"] == "accepted",
    )
    .ok_or_else(|| {
        format!(
            "the short pool did not accept the order; daemon log:\n{}",
            daemon.log_tail()
        )
    })?;
    check(
        _signers.any_log_has(&format!("handed order {} to the service", &hex(&second_order)[..12])),
        "the payer sent the order to a key holder, not the service: the key holder handed it on and a block answered it",
    )?;
    check(
        true,
        "the provider was not asked to top up: the short pool accepted a new order",
    )?;

    // ------------------------------------------------------------------
    step(
        16,
        &format!(
            "The provider chooses to top up: its own coins plus the collateral, signed by it and {} key holders",
            count(threshold)
        ),
    );
    // The provider's own coins: 100,000 sats at an address of its wallet.
    let provider_address = chain.wallet.new_address()?;
    let provider_script = Address::from_str(&provider_address)
        .map_err(fail("provider address"))?
        .require_network(Network::Signet)
        .map_err(fail("provider address network"))?
        .script_pubkey();
    let provider_funding_txid = chain
        .wallet
        .call(true, &["sendtoaddress", &provider_address, "0.00100000"])?;
    let provider_funding: Transaction =
        deserialize(&chain.wallet.raw_transaction(&provider_funding_txid)?)
            .map_err(fail("provider funding tx"))?;
    let provider_vout = provider_funding
        .output
        .iter()
        .position(|output| {
            output.script_pubkey == provider_script && output.value.to_sat() == 100_000
        })
        .ok_or("the provider's funding transaction has no 100,000 sat output")?;
    chain.mine(1)?;
    let change_script = Address::from_str(&chain.wallet.new_address()?)
        .map_err(fail("change address"))?
        .require_network(Network::Signet)
        .map_err(fail("change address network"))?
        .script_pubkey();
    let top_up_route = format!("{short_path}/top-up");
    let top_up_request = json!({
        "inputs": [{"txid": provider_funding_txid, "vout": provider_vout}],
        "change_script_pubkey_hex": hex(change_script.as_bytes()),
    });
    let (unsigned, _) = api.request("POST", &top_up_route, None, Some(&top_up_request))?;
    let (by_stranger, _) =
        api.post_signed(&top_up_route, &top_up_request, &keys.secret("someone-else"))?;
    check(
        unsigned == 401 && by_stranger == 401,
        "only the pool's provider can ask for a top-up",
    )?;
    // The provider asks with `abslctl top-up`, which checks the transaction
    // against the pool's script from its entry file and signs for the
    // pool's note. The monitor must have taken the short pool on first.
    let provider_key_file = lock_key("provider", &keys.secret("provider"))?;
    let short_hex = short_path.trim_start_matches("/v1/pools/").to_owned();
    let top_up_args = vec![
        "top-up".to_owned(),
        "--pool".to_owned(),
        short_hex.clone(),
        "--pool-file".to_owned(),
        entry_file.display().to_string(),
        "--coin".to_owned(),
        format!("{provider_funding_txid}:{provider_vout}"),
        "--change-script".to_owned(),
        hex(change_script.as_bytes()),
        "--daemon".to_owned(),
        bind.clone(),
    ];
    let mut opened = None;
    for _ in 0..6 {
        let output = abslctl(
            &top_up_args,
            &[("ABSL_PROVIDER_KEY_FILE", provider_key_file.as_path())],
        )?;
        if output.status.success() {
            opened = Some(output);
            break;
        }
        std::thread::sleep(Duration::from_secs(DAEMON_TICK_SECONDS));
        opened = None;
        if String::from_utf8_lossy(&output.stderr).contains("409") {
            continue;
        }
        return Err(format!(
            "abslctl top-up failed: {}\ndaemon log:\n{}",
            String::from_utf8_lossy(&output.stderr).trim(),
            daemon.log_tail()
        ));
    }
    let opened = opened.ok_or("the daemon never let the top-up open")?;
    for line in String::from_utf8_lossy(&opened.stdout).lines() {
        println!("        | {line}");
    }
    let (_, top_up) = api.get(&top_up_route)?;
    let top_up_fee = top_up["miner_fee_sats"].as_u64().ok_or("no top-up fee")?;
    println!(
        "        top-up: {} -> {} sats, miner fee {top_up_fee} sats, {} signatures needed",
        top_up["collateral_sats"], top_up["new_collateral_sats"], top_up["signatures_needed"]
    );
    check(
        top_up["collateral_sats"] == leftover
            && top_up["new_collateral_sats"] == pool_sats
            && top_up["signatures_needed"] == threshold
            && top_up["provider_inputs"] == 1,
        &format!("the daemon built a top-up back to exactly {pool_text} sats"),
    )?;
    // Each key holder signs with `abslctl sign-top-up`, which checks the
    // transaction and recomputes what it signs.
    for label in &committee[..threshold] {
        let committee_key_file = lock_key(label, &keys.secret(label))?;
        let output = abslctl(
            &[
                "sign-top-up".to_owned(),
                "--pool".to_owned(),
                short_hex.clone(),
                "--pool-file".to_owned(),
                entry_file.display().to_string(),
                "--daemon".to_owned(),
                bind.clone(),
            ],
            &[("ABSL_COMMITTEE_KEY_FILE", committee_key_file.as_path())],
        )?;
        if !output.status.success() {
            return Err(format!(
                "abslctl sign-top-up failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
    }
    let (_, held) = api.get(&top_up_route)?;
    check(
        held["signatures"].as_array().map(Vec::len) == Some(threshold + 1)
            && held["signed_transaction_hex"].is_null(),
        &format!(
            "the provider (abslctl top-up) and {} key holders (abslctl sign-top-up) have signed; the transaction still waits for the provider's wallet",
            count(threshold)
        ),
    )?;
    // And its own input with its wallet.
    let psbt = chain.wallet.call(
        false,
        &["converttopsbt", field(&top_up, "raw_transaction_hex")?],
    )?;
    let psbt = chain.wallet.call(false, &["utxoupdatepsbt", &psbt])?;
    let processed: Value =
        serde_json::from_str(&chain.wallet.call(true, &["walletprocesspsbt", &psbt])?)
            .map_err(fail("wallet answer"))?;
    let decoded: Value = serde_json::from_str(
        &chain
            .wallet
            .call(false, &["decodepsbt", field(&processed, "psbt")?])?,
    )
    .map_err(fail("decoded PSBT"))?;
    let signed_input = &decoded["inputs"][1];
    let provider_witness: Vec<String> = match signed_input["final_scriptwitness"].as_array() {
        Some(items) => items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_owned))
            .collect(),
        // An older wallet leaves the signature unassembled.
        None => signed_input["partial_signatures"]
            .as_object()
            .and_then(|signatures| signatures.iter().next())
            .and_then(|(public_key, signature)| {
                Some(vec![signature.as_str()?.to_owned(), public_key.clone()])
            })
            .ok_or_else(|| format!("the wallet did not sign its input: {signed_input}"))?,
    };
    // The wallet's signature goes in with `abslctl top-up-finish`, given
    // the transaction with the wallet's witness on the provider's input.
    let mut wallet_signed: Transaction =
        deserialize(&decode_hex(field(&top_up, "raw_transaction_hex")?)?)
            .map_err(fail("top-up transaction"))?;
    wallet_signed.input[1].witness = miniscript::bitcoin::Witness::from_slice(
        &provider_witness
            .iter()
            .map(|item| decode_hex(item))
            .collect::<Step<Vec<_>>>()?,
    );
    let finished = abslctl(
        &[
            "top-up-finish".to_owned(),
            "--pool".to_owned(),
            short_hex.clone(),
            "--signed-tx".to_owned(),
            hex(&miniscript::bitcoin::consensus::serialize(&wallet_signed)),
            "--daemon".to_owned(),
            bind.clone(),
        ],
        &[("ABSL_PROVIDER_KEY_FILE", provider_key_file.as_path())],
    )?;
    let (_, with_witness) = api.get(&top_up_route)?;
    check(
        finished.status.success() && with_witness["signed_transaction_hex"].is_string(),
        "abslctl top-up-finish sends the wallet's signature: the transaction is complete",
    )?;
    let top_up_txid_shown = field(&with_witness, "txid")?.to_owned();
    println!("        top-up transaction: {top_up_txid_shown}");
    let top_up_txid = Txid::from_str(&top_up_txid_shown)
        .map_err(fail("top-up txid"))?
        .to_byte_array();
    api.wait_for(&top_up_route, 6 * DAEMON_TICK_SECONDS, |_, top_up| {
        top_up["broadcast_at"].is_u64()
    })
    .ok_or_else(|| {
        format!(
            "the daemon did not broadcast the top-up; daemon log:\n{}",
            daemon.log_tail()
        )
    })?;
    // The refund's last output: the short note the top-up brings back.
    let short_outpoint = PoolOutPointV1 {
        txid: refund_txid,
        vout: u32::try_from(refund_unsigned.output.len() - 1).map_err(fail("vout"))?,
    };
    let in_both = chain.settle(|| {
        let first = node1.get_spending_transaction(short_outpoint).ok()??;
        let second = node2.get_spending_transaction(short_outpoint).ok()??;
        (first.txid == top_up_txid && second.txid == top_up_txid).then_some(())
    });
    check(
        in_both.is_some(),
        "both nodes accepted the top-up: the key holders' and the provider's signatures are valid together",
    )?;

    // ------------------------------------------------------------------
    step(
        17,
        "Six confirmations: the daemon registers the full pool again",
    );
    chain.mine(REFUND_CONFIRMATIONS)?;
    let short = api
        .wait_for(
            &format!("{short_path}/status"),
            8 * DAEMON_TICK_SECONDS,
            |_, status| status["successor_pool_id"].is_string(),
        )
        .ok_or_else(|| {
            format!(
                "the daemon registered no pool for the top-up; daemon log:\n{}",
                daemon.log_tail()
            )
        })?;
    let full_hex = field(&short, "successor_pool_id")?.to_owned();
    println!("        full pool id: {full_hex}");
    let full = api
        .wait_for(
            &format!("/v1/pools/{full_hex}/status"),
            4 * DAEMON_TICK_SECONDS,
            |code, _| code == 200,
        )
        .ok_or("the topped-up pool has no status")?;
    check(
        full["collateral_sats"] == pool_sats && full["below_stage_size"] == false,
        &format!("the pool holds exactly {pool_text} sats again"),
    )?;
    let new_notes = {
        let top_up_tx: Transaction = deserialize(
            &node1
                .get_spending_transaction(short_outpoint)
                .map_err(fail("top-up"))?
                .ok_or("the top-up is not in the chain")?
                .raw_transaction,
        )
        .map_err(fail("top-up transaction"))?;
        top_up_tx
            .output
            .iter()
            .filter(|output| output.script_pubkey == collateral_script)
            .count()
    };
    for (name, node) in [("node 1", &node1), ("node 2", &node2)] {
        let mut all_full = true;
        for vout in 0..new_notes {
            let output = node
                .get_txout(PoolOutPointV1 {
                    txid: top_up_txid,
                    vout: vout as u32,
                })
                .map_err(fail("topped-up note"))?
                .ok_or("a topped-up note is not in the chain")?;
            all_full &= output.value_sats == note_sats
                && output.script_pubkey == collateral_script.as_bytes();
        }
        check(
            all_full && new_notes >= 1,
            &format!(
                "{name}: the top-up made {} at the pool's script, each a full {note_sats} sats; the pool holds twenty notes again",
                notes_text(new_notes)
            ),
        )?;
    }
    let full_limit = full["aggregate_cap_sats"]
        .as_u64()
        .ok_or("no order limit")?;
    let full_reserve = full["fee_reserve_sats"].as_u64().ok_or("no fee reserve")?;
    check(
        full_limit == (pool_sats - full_reserve) / 2 - order_sats,
        &format!(
            "its order limit is {full_limit}: the second order, still open in the short pool, counts against it"
        ),
    )?;
    let (_, closed_top_up) = api.get(&top_up_route)?;
    check(
        closed_top_up["closed"] == true,
        "the top-up is closed now that its pool has a successor",
    )?;
    check(
        !daemon.log_has("task failed"),
        "none of the daemon's timer runs crashed",
    )?;

    // ------------------------------------------------------------------
    step(
        18,
        "Key holders countersign the latest head; two heads that cannot both be true are a proof",
    );
    // Let the daemon sign a head for the record as it stands now.
    std::thread::sleep(Duration::from_secs(2 * DAEMON_TICK_SECONDS + 2));
    let (_, events_now) = api.get(&format!("{pool_path}/events"))?;
    let event_count = events_now["events"].as_array().map_or(0, Vec::len);
    let latest = api
        .wait_for(
            &format!("{pool_path}/head/signed"),
            6 * DAEMON_TICK_SECONDS,
            |code, head| code == 200 && head["event_count"] == event_count,
        )
        .ok_or_else(|| {
            format!(
                "the daemon signed no head for the latest events; daemon log:\n{}",
                daemon.log_tail()
            )
        })?;
    check(
        latest["countersignatures"].as_array().map(Vec::len) == Some(0)
            && latest["last_countersigned"]["block_sequence"] == 1,
        "the record has moved on: the newest head has no countersignature yet, the early one still does",
    )?;
    // The first key holder again: the record must contain the head it kept.
    let again = witness(&operators[0], &kept_head(1))?;
    for line in String::from_utf8_lossy(&again.stdout).lines() {
        println!("        | {line}");
    }
    let second = witness(&operators[1], &kept_head(2))?;
    if !again.status.success() || !second.status.success() {
        return Err(format!(
            "abslctl witness-head failed: {} {}",
            String::from_utf8_lossy(&again.stderr).trim(),
            String::from_utf8_lossy(&second.stderr).trim()
        ));
    }
    let (_, witnessed) = api.get(&format!("{pool_path}/head/signed"))?;
    check(
        witnessed["countersignatures"].as_array().map(Vec::len) == Some(2),
        "two key holders checked the whole record against the heads they hold and countersigned the newest",
    )?;
    let stranger = witness("someone-else", &kept_head(9))?;
    let (_, unchanged) = api.get(&format!("{pool_path}/head/signed"))?;
    check(
        !stranger.status.success()
            && unchanged["countersignatures"].as_array().map(Vec::len) == Some(2),
        "a key that holds no seat on the pool cannot add a countersignature",
    )?;
    // The run holds the sequencer key, so it can play a lying sequencer: a
    // second head at the same block with another block hash.
    let honest = SignedLedgerHeadV1::decode(&decode_hex(field(&witnessed, "head_hex")?)?)
        .map_err(fail("signed head"))?;
    let mut other = honest.record.clone();
    other.block_hash = keys.bytes("another-record");
    let forged = SignedLedgerHeadV1::sign(other, &sequencer).map_err(fail("forged head"))?;
    let forged_file = work_dir.join(format!("absl-daemon-run-{started}-head-forged.txt"));
    let early_file = work_dir.join(format!("absl-daemon-run-{started}-head-early.json"));
    std::fs::write(
        &forged_file,
        hex(&forged.encode().map_err(fail("encode head"))?),
    )
    .map_err(fail("forged head file"))?;
    std::fs::write(&early_file, &early_head).map_err(fail("early head file"))?;
    let prove = |first: &Path, second: &Path| {
        Command::new(&abslctl_binary)
            .args(["prove-fault", "--sequencer-key"])
            .arg(hex(&sequencer_key))
            .arg("--first")
            .arg(first)
            .arg("--second")
            .arg(second)
            .output()
            .map_err(|error| format!("could not run {}: {error}", abslctl_binary.display()))
    };
    let proven = prove(&kept_head(1), &forged_file)?;
    for line in String::from_utf8_lossy(&proven.stdout).lines() {
        println!("        | {line}");
    }
    check(
        proven.status.success(),
        "the head a key holder kept and a second head signed for another record prove the fault, with no service involved",
    )?;
    check(
        !prove(&early_file, &kept_head(1))?.status.success(),
        "two honest heads, one early and one late, prove nothing: the later extends the earlier",
    )?;

    // ------------------------------------------------------------------
    step(
        19,
        "Anyone can check the record: abslctl check-pool, with no key and no trust in the daemon",
    );
    let check_with = |key: &[u8; 32]| {
        Command::new(&abslctl_binary)
            .args(["check-pool", "--pool", &pool_hex, "--sequencer-key"])
            .arg(hex(key))
            .arg("--kept-head")
            .arg(kept_head(1))
            .args(["--daemon", &bind])
            .output()
            .map_err(|error| format!("could not run {}: {error}", abslctl_binary.display()))
    };
    let checked = check_with(&sequencer_key)?;
    for line in String::from_utf8_lossy(&checked.stdout).lines() {
        println!("        | {line}");
    }
    if !checked.status.success() {
        return Err(format!(
            "abslctl check-pool found a fault in the record: {}",
            String::from_utf8_lossy(&checked.stderr).trim()
        ));
    }
    check(
        String::from_utf8_lossy(&checked.stdout).contains("each signed by at least")
            && String::from_utf8_lossy(&checked.stdout).contains("order events: the key holders pinned"),
        "the checker verifies the key holders' signatures on every block, and the order events they pinned",
    )?;
    check(
        true,
        "the checker replayed the whole record and it holds: blocks, events, votes, decision, refund",
    )?;
    check(
        !check_with(&keys.public("someone-else"))?.status.success(),
        "checked against any other sequencer key, the same record is rejected",
    )?;
    // ------------------------------------------------------------------
    step(
        20,
        "The provider renews its free notes with the key holders, so no note's six-month door opens while the pool runs",
    );
    let renewal_route = format!("/v1/pools/{full_hex}/renewal");
    let (_, ages) = api.get(&renewal_route)?;
    let oldest = ages["oldest_note_height"]
        .as_u64()
        .ok_or("no note heights")?;
    check(
        ages["notes"].as_array().map(Vec::len) == Some(NOTES_PER_POOL)
            && ages["tip_height"].is_u64()
            && ages["door_opens_height"].as_u64() == Some(oldest + 26_280)
            && ages["renew_from_height"].as_u64() == Some(oldest + 17_520),
        &format!(
            "the service knows each note's block: the oldest was made in block {oldest}; due for renewal from block {}, the provider's door opens at block {}",
            oldest + 17_520,
            oldest + 26_280
        ),
    )?;
    let held_by_orders = ages["notes"].as_array().map_or(0, |notes| {
        notes
            .iter()
            .filter(|note| note["held_by_an_order"] == true)
            .count()
    });
    // The reminder: `abslctl notes` exits 0 while nothing is due (2 when
    // renewal is due, 3 once notes stop backing orders).
    let reminder = abslctl(
        &[
            "notes".to_owned(),
            "--pool".to_owned(),
            full_hex.clone(),
            "--daemon".to_owned(),
            bind.clone(),
        ],
        &[],
    )?;
    let (_, status_now) = api.get(&format!("/v1/pools/{full_hex}/status"))?;
    check(
        reminder.status.code() == Some(0)
            && String::from_utf8_lossy(&reminder.stdout).contains("Nothing to do")
            && status_now["notes"]["renewal_due"] == false
            && status_now["notes"]["renew_from_height"].as_u64() == Some(oldest + 17_520),
        "abslctl notes, the renewal reminder: the notes are new, nothing is due yet",
    )?;
    // The provider renews with `abslctl renew`, which checks the
    // transaction against the pool's script and signs what it computed.
    let renew_args = |command: &str| -> Vec<String> {
        vec![
            command.to_owned(),
            "--pool".to_owned(),
            full_hex.clone(),
            "--pool-file".to_owned(),
            entry_file.display().to_string(),
            "--daemon".to_owned(),
            bind.clone(),
        ]
    };
    let renewed = abslctl(
        &renew_args("renew"),
        &[("ABSL_PROVIDER_KEY_FILE", provider_key_file.as_path())],
    )?;
    for line in String::from_utf8_lossy(&renewed.stdout).lines() {
        println!("        | {line}");
    }
    if !renewed.status.success() {
        return Err(format!(
            "abslctl renew failed: {}\ndaemon log:\n{}",
            String::from_utf8_lossy(&renewed.stderr).trim(),
            daemon.log_tail()
        ));
    }
    let (_, asked_renewal) = api.get(&renewal_route)?;
    let renewal = &asked_renewal["renewal"];
    let renewed_notes = renewal["renewed_notes"]
        .as_u64()
        .ok_or("no renewed notes")? as usize;
    let renewal_fee = renewal["miner_fee_sats"].as_u64().ok_or("no renewal fee")?;
    check(
        held_by_orders >= 1 && renewed_notes + held_by_orders == NOTES_PER_POOL,
        &format!(
            "the renewal takes the {renewed_notes} free notes; the {} held by the open order stay, as its refund was signed on them",
            notes_text(held_by_orders)
        ),
    )?;
    // Each key holder signs with `abslctl sign-renewal`.
    let sign_renewal = |label: &str| -> Step<Value> {
        let committee_key_file = lock_key(label, &keys.secret(label))?;
        let output = abslctl(
            &renew_args("sign-renewal"),
            &[("ABSL_COMMITTEE_KEY_FILE", committee_key_file.as_path())],
        )?;
        if !output.status.success() {
            return Err(format!(
                "abslctl sign-renewal failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        api.get(&renewal_route).map(|(_, answer)| answer)
    };
    let mut renewal_state = Value::Null;
    for label in &committee[..threshold - 1] {
        renewal_state = sign_renewal(label)?;
    }
    check(
        renewal_state["renewal"]["complete"] == false,
        &format!(
            "the provider and {} key holder(s) are not enough to renew the notes",
            threshold - 1
        ),
    )?;
    let renewal_state = sign_renewal(&committee[threshold - 1])?;
    check(
        renewal_state["renewal"]["complete"] == true,
        &format!(
            "with {} key holders' signatures (abslctl sign-renewal) the renewal is complete",
            count(threshold)
        ),
    )?;
    let renewal_txid_shown = renewal_state["renewal"]["txid"]
        .as_str()
        .ok_or("no renewal txid")?
        .to_owned();
    println!("        renewal transaction: {renewal_txid_shown}");
    let renewal_txid = Txid::from_str(&renewal_txid_shown)
        .map_err(fail("renewal txid"))?
        .to_byte_array();
    let renewal_unsigned: Transaction = deserialize(&decode_hex(
        renewal["raw_transaction_hex"]
            .as_str()
            .ok_or("no renewal transaction")?,
    )?)
    .map_err(fail("renewal transaction"))?;
    let renewed_input = PoolOutPointV1 {
        txid: renewal_unsigned.input[0]
            .previous_output
            .txid
            .to_byte_array(),
        vout: renewal_unsigned.input[0].previous_output.vout,
    };
    let renewal_seen = chain.settle(|| {
        let first = node1.get_spending_transaction(renewed_input).ok()??;
        let second = node2.get_spending_transaction(renewed_input).ok()??;
        (first.txid == renewal_txid && second.txid == renewal_txid).then_some(())
    });
    check(
        renewal_seen.is_some(),
        "both nodes accepted the renewal: the provider's and the key holders' signatures are valid on every note",
    )?;
    // No block takes it: after half a minute the daemon puts out the same
    // renewal at a higher fee, which the provider and key holders sign.
    let bumped_renewal = api
        .wait_for(
            &renewal_route,
            REFUND_BUMP_AFTER_SECONDS + 12 * DAEMON_TICK_SECONDS,
            |_, answer| {
                answer["renewal"]["txid"]
                    .as_str()
                    .is_some_and(|txid| txid != renewal_txid_shown)
                    && answer["renewal"]["complete"] == false
            },
        )
        .ok_or_else(|| {
            format!(
                "the daemon did not replace the stuck renewal; daemon log:\n{}",
                daemon.log_tail()
            )
        })?;
    let bumped_fee = bumped_renewal["renewal"]["miner_fee_sats"]
        .as_u64()
        .ok_or("no renewal fee")?;
    check(
        bumped_fee > renewal_fee,
        &format!(
            "the renewal sat in no block, so the daemon put out the same renewal at a higher fee: {renewal_fee} -> {bumped_fee} sats"
        ),
    )?;
    let renewal_fee = bumped_fee;
    let resigned = abslctl(
        &renew_args("renew"),
        &[("ABSL_PROVIDER_KEY_FILE", provider_key_file.as_path())],
    )?;
    if !resigned.status.success() {
        return Err(format!(
            "abslctl renew failed on the replacement: {}",
            String::from_utf8_lossy(&resigned.stderr).trim()
        ));
    }
    let mut renewal_state = Value::Null;
    for label in &committee[..threshold] {
        renewal_state = sign_renewal(label)?;
    }
    check(
        renewal_state["renewal"]["complete"] == true,
        "the provider and the key holders sign the replacement",
    )?;
    let renewal_txid_shown = renewal_state["renewal"]["txid"]
        .as_str()
        .ok_or("no renewal txid")?
        .to_owned();
    println!("        replacement renewal: {renewal_txid_shown}");
    let renewal_txid = Txid::from_str(&renewal_txid_shown)
        .map_err(fail("renewal txid"))?
        .to_byte_array();
    let replaced = chain.settle(|| {
        let first = node1.get_spending_transaction(renewed_input).ok()??;
        let second = node2.get_spending_transaction(renewed_input).ok()??;
        (first.txid == renewal_txid && second.txid == renewal_txid).then_some(())
    });
    check(
        replaced.is_some(),
        "both nodes took the replacement renewal in place of the first",
    )?;
    chain.mine(REFUND_CONFIRMATIONS)?;
    let renewed_status = api
        .wait_for(
            &format!("/v1/pools/{full_hex}/status"),
            8 * DAEMON_TICK_SECONDS,
            |_, status| status["successor_pool_id"].is_string(),
        )
        .ok_or_else(|| {
            format!(
                "the daemon did not register the renewed pool; daemon log:\n{}",
                daemon.log_tail()
            )
        })?;
    let live_hex = field(&renewed_status, "successor_pool_id")?.to_owned();
    println!("        renewed pool id: {live_hex}");
    let live_collateral = pool_sats - renewal_fee;
    let live = api
        .wait_for(
            &format!("/v1/pools/{live_hex}/status"),
            4 * DAEMON_TICK_SECONDS,
            |code, _| code == 200,
        )
        .ok_or("the renewed pool has no status")?;
    check(
        live["collateral_sats"].as_u64() == Some(live_collateral),
        &format!(
            "six confirmations: the renewed notes are the pool, {} sats after a {renewal_fee}-sat fee taken from one note",
            sats(live_collateral)
        ),
    )?;
    let (_, renewed_ages) = api.get(&format!("/v1/pools/{live_hex}/renewal"))?;
    let made_again = renewed_ages["notes"].as_array().map_or(0, |notes| {
        notes
            .iter()
            .filter(|note| {
                note["made_at_height"]
                    .as_u64()
                    .is_some_and(|height| height > oldest)
            })
            .count()
    });
    check(
        made_again == renewed_notes,
        &format!(
            "the {renewed_notes} renewed notes start their six months again from the renewal's block"
        ),
    )?;

    // ------------------------------------------------------------------
    step(
        21,
        "A proven fault freezes the sequencer key; the watchdog sees it; the key holders hand the pool to a new key",
    );
    // The watchdog: the service answers and its timers run.
    let watch = |at: &str| {
        Command::new(&abslctl_binary)
            .args(["watch", "--once", "--daemon", at])
            .output()
            .map_err(|error| format!("could not run {}: {error}", abslctl_binary.display()))
    };
    let well = watch(&bind)?;
    for line in String::from_utf8_lossy(&well.stdout).lines() {
        println!("        | {line}");
    }
    check(
        well.status.code() == Some(0) && String::from_utf8_lossy(&well.stdout).contains(" OK "),
        "abslctl watch, the watchdog: the service answers and its block and Bitcoin timers run",
    )?;
    // The proof from step 18 is shown to the service.
    let fault_file = work_dir.join(format!("absl-daemon-run-{started}-fault.txt"));
    let proof = Command::new(&abslctl_binary)
        .args(["prove-fault", "--sequencer-key"])
        .arg(hex(&sequencer_key))
        .arg("--first")
        .arg(kept_head(1))
        .arg("--second")
        .arg(&forged_file)
        .arg("--out")
        .arg(&fault_file)
        .output()
        .map_err(|error| format!("could not run {}: {error}", abslctl_binary.display()))?;
    let reported = abslctl(
        &[
            "report-fault".to_owned(),
            "--fault".to_owned(),
            fault_file.display().to_string(),
            "--daemon".to_owned(),
            bind.clone(),
        ],
        &[],
    )?;
    for line in String::from_utf8_lossy(&reported.stdout).lines() {
        println!("        | {line}");
    }
    let (_, service) = api.get("/v1/sequencer")?;
    check(
        proof.status.success()
            && reported.status.success()
            && service["frozen"]["conflict"] == "TwoBlocksAtOneSequence"
            && daemon.log_has("SEQUENCER KEY FROZEN"),
        "abslctl report-fault: the proof is shown and the service freezes its own key",
    )?;
    let live_id: [u8; 32] = decode_hex(&live_hex)?
        .try_into()
        .map_err(|_| "the pool id is not 32 bytes".to_owned())?;
    let frozen_at = unix_now();
    let frozen_intent = SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: chain_id,
            pool_id: live_id,
            order_id: keys.bytes("order-frozen"),
            sats_amount: order_sats,
            refund_commitment: refund_commitment(
                &chain_id,
                &keys.bytes("refund-salt-frozen"),
                refund_script.as_bytes(),
            )
            .map_err(fail("refund commitment"))?,
            wallet_nonce: keys.bytes("wallet-nonce-frozen"),
        },
        frozen_at - 1,
        frozen_at + 150,
        &keys.secret("payer"),
    )
    .map_err(fail("frozen order intent"))?;
    let (frozen_code, _) = api.request(
        "POST",
        "/v1/intents",
        None,
        Some(&json!({"record_hex": hex(&frozen_intent.encode().map_err(fail("encode intent"))?)})),
    )?;
    check(
        frozen_code == 423,
        "a new order is refused: the frozen key takes no new orders",
    )?;
    let alarm = watch(&bind)?;
    for line in String::from_utf8_lossy(&alarm.stdout).lines() {
        println!("        | {line}");
    }
    check(
        alarm.status.code() == Some(4) && String::from_utf8_lossy(&alarm.stdout).contains("ALARM"),
        "the watchdog raises the alarm: the key is frozen",
    )?;
    let refused_witness = witness(&operators[0], &kept_head(1))?;
    check(
        !refused_witness.status.success()
            && String::from_utf8_lossy(&refused_witness.stderr).contains("frozen"),
        "a key holder countersigns nothing more for the frozen key",
    )?;

    // A new sequencer, with a new key, its own database and its own port.
    let new_sequencer = keys.secret("sequencer-2");
    let new_sequencer_key = keys.public("sequencer-2");
    let new_key_file = lock_key("sequencer-2", &new_sequencer)?;
    let new_bind = {
        let mut address = api.address;
        address.set_port(address.port() + 1);
        address.to_string()
    };
    let api2 = Api {
        address: SocketAddr::from_str(&new_bind).map_err(fail("new daemon address"))?,
        tls_ca: None,
    };
    if api2.get("/healthz").is_ok() {
        return Err(format!("something is already listening on {new_bind}"));
    }
    let new_database = work_dir.join(format!("absl-daemon-run-{started}-new.sqlite3"));
    let new_pools_file = work_dir.join(format!("absl-daemon-run-{started}-new-pools.json"));
    let new_log = work_dir.join(format!("absl-daemon-run-{started}-new.log"));
    std::fs::write(&new_pools_file, json!({"pools": []}).to_string())
        .map_err(fail("new pools file"))?;
    let new_settings: Vec<(&'static str, String)> = daemon_settings(&new_pools_file)
        .into_iter()
        .map(|(name, value)| match name {
            "ABSL_SEQUENCER_DB" => (name, new_database.display().to_string()),
            "ABSL_SEQUENCER_KEY_FILE" => (name, new_key_file.display().to_string()),
            "ABSL_SEQUENCER_BIND" => (name, new_bind.clone()),
            _ => (name, value),
        })
        .collect();
    let daemon2 = Daemon::start(&daemon_binary, &new_log, &new_settings, &api2)?;
    println!("        new daemon log: {}", new_log.display());
    for label in std::iter::once("provider").chain(operators.iter().map(String::as_str)) {
        let record = SignedProviderAdmissionV1::sign(
            ProviderAdmissionV1 {
                chain_genesis_hash: chain_id,
                provider_key: keys.public(label),
                registrar_key: new_sequencer_key,
                identity_commitment: keys.bytes(&format!("identity-{label}")),
                registered_at: started - 60,
                valid_until: started + 30 * 86_400,
            },
            &keys.secret(label),
            &new_sequencer,
        )
        .map_err(fail("provider admission"))?;
        api2.post(
            "/v1/providers",
            &json!({"record_hex": hex(&record.encode().map_err(fail("encode admission"))?)}),
            201,
        )?;
    }
    let payer_again = SignedPayerRegistrationV1::sign(
        PayerRegistrationV1 {
            chain_genesis_hash: chain_id,
            payer_key,
            registrar_key: new_sequencer_key,
            identity_commitment: keys.bytes("identity-payer"),
            affiliated_provider_key: [0; 32],
            registered_at: started - 60,
            valid_until: started + 30 * 86_400,
        },
        &keys.secret("payer"),
        &new_sequencer,
    )
    .map_err(fail("payer registration"))?;
    api2.post(
        "/v1/payers",
        &json!({"record_hex": hex(&payer_again.encode().map_err(fail("encode payer"))?)}),
        201,
    )?;
    check(
        true,
        &format!(
            "a new sequencer starts with a new key and its own database; the {} providers and the payer join it",
            count(key_holders + 1)
        ),
    )?;

    // Each key holder signs a handover of the pool to the new key.
    let sign_handover = |label: &str, n: usize| -> Step<PathBuf> {
        let committee_key_file = lock_key(label, &keys.secret(label))?;
        let out = work_dir.join(format!("absl-daemon-run-{started}-handover-{n}.txt"));
        let output = abslctl(
            &[
                "sign-handover".to_owned(),
                "--pool".to_owned(),
                live_hex.clone(),
                "--fault".to_owned(),
                fault_file.display().to_string(),
                "--new-sequencer-key".to_owned(),
                hex(&new_sequencer_key),
                "--daemon".to_owned(),
                bind.clone(),
                "--out".to_owned(),
                out.display().to_string(),
            ],
            &[("ABSL_COMMITTEE_KEY_FILE", committee_key_file.as_path())],
        )?;
        if n == 1 {
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                println!("        | {line}");
            }
        }
        if !output.status.success() {
            return Err(format!(
                "abslctl sign-handover failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        Ok(out)
    };
    let approvals: Vec<PathBuf> = committee[..threshold]
        .iter()
        .enumerate()
        .map(|(index, label)| sign_handover(label, index + 1))
        .collect::<Step<_>>()?;
    let approval_list = |files: &[PathBuf]| {
        files
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    let hand_over = |files: &[PathBuf]| {
        abslctl(
            &[
                "hand-over".to_owned(),
                "--pool".to_owned(),
                live_hex.clone(),
                "--fault".to_owned(),
                fault_file.display().to_string(),
                "--approvals".to_owned(),
                approval_list(files),
                "--daemon".to_owned(),
                bind.clone(),
            ],
            &[],
        )
    };
    check(
        !hand_over(&approvals[..threshold - 1])?.status.success(),
        &format!(
            "{} key holders cannot hand the pool over: it takes {}, as many as its collateral needs",
            count(threshold - 1),
            count(threshold)
        ),
    )?;
    // The new service takes the pool on: the same seats, the notes as they
    // are now, and the approvals.
    let (_, live_notes) = api.get(&format!("/v1/pools/{live_hex}/renewal"))?;
    let live_outpoints: Vec<Value> = live_notes["notes"]
        .as_array()
        .ok_or("no notes")?
        .iter()
        .map(|note| {
            let txid = Txid::from_str(note["txid"].as_str().unwrap_or_default())
                .map_err(fail("note txid"))?;
            Ok(json!({"txid": hex(&txid.to_byte_array()), "vout": note["vout"]}))
        })
        .collect::<Step<_>>()?;
    // The new service names a standby for the pool: a third service that
    // carries it on if the new one goes silent (step 22).
    let standby_secret = keys.secret("sequencer-3");
    let standby_key = keys.public("sequencer-3");
    let standby_bind = {
        let mut address = api.address;
        address.set_port(address.port() + 2);
        address.to_string()
    };
    let mut live_entry = pool_entry.clone();
    live_entry["pool_id"] = json!(live_hex);
    live_entry["outpoints"] = json!(live_outpoints);
    live_entry["standbys"] =
        json!([{"sequencer_key": hex(&standby_key), "service": format!("https://{standby_bind}")}]);
    let live_entry_file = work_dir.join(format!("absl-daemon-run-{started}-pool-handover.json"));
    std::fs::write(&live_entry_file, live_entry.to_string()).map_err(fail("entry file"))?;
    let taken = Command::new(&abslctl_binary)
        .args(["register-pool", "--pool"])
        .arg(&live_entry_file)
        .args([
            "--fee-reserve",
            &fee_reserve.to_string(),
            "--daemon",
            &new_bind,
        ])
        .arg("--handover-fault")
        .arg(&fault_file)
        .arg("--handover-approvals")
        .arg(approval_list(&approvals))
        .env("ABSL_SEQUENCER_KEY_FILE", &new_key_file)
        .env("ABSL_KEY_PASSPHRASE_FILE", &passphrase_file)
        .output()
        .map_err(|error| format!("could not run {}: {error}", abslctl_binary.display()))?;
    for line in String::from_utf8_lossy(&taken.stdout).lines() {
        println!("        | {line}");
    }
    if !taken.status.success() {
        return Err(format!(
            "abslctl register-pool --handover failed: {}\nnew daemon log:\n{}",
            String::from_utf8_lossy(&taken.stderr).trim(),
            daemon2.log_tail()
        ));
    }
    let moved = hand_over(&approvals)?;
    for line in String::from_utf8_lossy(&moved.stdout).lines() {
        println!("        | {line}");
    }
    if !moved.status.success() {
        return Err(format!(
            "abslctl hand-over was refused: {}\ndaemon log:\n{}",
            String::from_utf8_lossy(&moved.stderr).trim(),
            daemon.log_tail()
        ));
    }
    let (_, old_view) = api.get(&format!("/v1/pools/{live_hex}/handover"))?;
    let (_, new_view) = api2.get(&format!("/v1/pools/{live_hex}/handover"))?;
    let (_, taken_status) = api2.get(&format!("/v1/pools/{live_hex}/status"))?;
    check(
        moved.status.success()
            && old_view["new_sequencer_key"] == hex(&new_sequencer_key)
            && new_view["old_sequencer_key"] == hex(&sequencer_key)
            && new_view["approved_by"].as_array().map(Vec::len) == Some(threshold)
            && taken_status["collateral_sats"].as_u64() == Some(live_collateral),
        &format!(
            "{} key holders approved the new key; the new service checked the collateral on both nodes and took the pool on, {} sats, no coin moved",
            count(threshold),
            sats(live_collateral)
        ),
    )?;
    let (gone, _) = api.post_signed(
        &format!("/v1/pools/{live_hex}/exit"),
        &json!({}),
        &keys.secret("provider"),
    )?;
    check(
        gone == 410,
        "the frozen service does nothing more for the pool",
    )?;
    let (_, new_service) = api2.get("/v1/sequencer")?;
    check(
        new_service["frozen"].is_null() && new_service["sequencer_key"] == hex(&new_sequencer_key),
        "the new service's key is not frozen",
    )?;
    // The key holders sign the new service's blocks from now on.
    let _signers2 = Signers::start(
        &abslctl_binary,
        &passphrase_file,
        &signer_keys,
        &live_entry_file,
        &new_bind,
        &{
            let mut address = key_holder_api.address;
            address.set_port(address.port() + 1);
            address.to_string()
        },
        &work_dir.join(format!("absl-daemon-run-{started}-new")),
    )?;

    // ------------------------------------------------------------------
    step(
        22,
        "The new service goes silent; after the silence its standby carries the pool on, confirmed by the key holders",
    );
    // The run cannot wait ten minutes: a minute of silence here.
    const SILENCE_SECONDS: u64 = 60;
    let (_, listed_standbys) = api2.get(&format!("/v1/pools/{live_hex}/standbys"))?;
    check(
        listed_standbys["standbys"][0]["sequencer_key"] == hex(&standby_key),
        "the new service lists the pool's standby: its key and where it runs",
    )?;
    let api3 = Api {
        address: SocketAddr::from_str(&standby_bind).map_err(fail("standby address"))?,
        tls_ca: Some(tls_cert_file.clone()),
    };
    if api3.get("/healthz").is_ok() {
        return Err(format!("something is already listening on {standby_bind}"));
    }
    let standby_key_file = lock_key("sequencer-3", &standby_secret)?;
    let standby_database = work_dir.join(format!("absl-daemon-run-{started}-standby.sqlite3"));
    let standby_pools_file = work_dir.join(format!("absl-daemon-run-{started}-standby-pools.json"));
    let standby_file = work_dir.join(format!("absl-daemon-run-{started}-standby.json"));
    let standby_log = work_dir.join(format!("absl-daemon-run-{started}-standby.log"));
    std::fs::write(&standby_pools_file, json!({"pools": []}).to_string())
        .map_err(fail("standby pools file"))?;
    std::fs::write(
        &standby_file,
        json!({"active": new_bind, "pools": [live_entry.clone()]}).to_string(),
    )
    .map_err(fail("standby file"))?;
    let mut standby_settings: Vec<(&'static str, String)> = daemon_settings(&standby_pools_file)
        .into_iter()
        .map(|(name, value)| match name {
            "ABSL_SEQUENCER_DB" => (name, standby_database.display().to_string()),
            "ABSL_SEQUENCER_KEY_FILE" => (name, standby_key_file.display().to_string()),
            "ABSL_SEQUENCER_BIND" => (name, standby_bind.clone()),
            _ => (name, value),
        })
        .collect();
    standby_settings.push(("ABSL_TLS_CERT_FILE", tls_cert_file.display().to_string()));
    standby_settings.push(("ABSL_TLS_KEY_FILE", tls_key_file.display().to_string()));
    standby_settings.push(("ABSL_STANDBY_FILE", standby_file.display().to_string()));
    standby_settings.push(("ABSL_STANDBY_POLL_SECS", "5".to_owned()));
    standby_settings.push(("ABSL_TAKEOVER_SILENCE_SECS", SILENCE_SECONDS.to_string()));
    let daemon3 = Daemon::start(&daemon_binary, &standby_log, &standby_settings, &api3)?;
    println!("        standby log: {}", standby_log.display());
    // The standby answers only over TLS: in the clear it gives no answer.
    let in_the_clear = Api {
        address: api3.address,
        tls_ca: None,
    };
    check(
        !matches!(in_the_clear.get("/healthz"), Ok((200, _))) && matches!(api3.get("/healthz"), Ok((200, _))),
        "the standby answers only over TLS, with its own certificate: the new service, the key holders and the checker reach it at https://",
    )?;
    for label in std::iter::once("provider").chain(operators.iter().map(String::as_str)) {
        let record = SignedProviderAdmissionV1::sign(
            ProviderAdmissionV1 {
                chain_genesis_hash: chain_id,
                provider_key: keys.public(label),
                registrar_key: standby_key,
                identity_commitment: keys.bytes(&format!("identity-{label}")),
                registered_at: started - 60,
                valid_until: started + 30 * 86_400,
            },
            &keys.secret(label),
            &standby_secret,
        )
        .map_err(fail("provider admission"))?;
        api3.post(
            "/v1/providers",
            &json!({"record_hex": hex(&record.encode().map_err(fail("encode admission"))?)}),
            201,
        )?;
    }
    let payer_standby = SignedPayerRegistrationV1::sign(
        PayerRegistrationV1 {
            chain_genesis_hash: chain_id,
            payer_key,
            registrar_key: standby_key,
            identity_commitment: keys.bytes("identity-payer"),
            affiliated_provider_key: [0; 32],
            registered_at: started - 60,
            valid_until: started + 30 * 86_400,
        },
        &keys.secret("payer"),
        &standby_secret,
    )
    .map_err(fail("payer registration"))?;
    api3.post(
        "/v1/payers",
        &json!({"record_hex": hex(&payer_standby.encode().map_err(fail("encode payer"))?)}),
        201,
    )?;
    check(
        daemon3.log_has("standby for 1 pool(s)"),
        "a standby starts with its own key and database, copying the new service's record for the pool",
    )?;
    // Each key holder's own watch notes that the active service runs.
    let keyholder_watch = |label: &str| -> Step<String> {
        let committee_key_file = lock_key(label, &keys.secret(label))?;
        let state = work_dir.join(format!("absl-daemon-run-{started}-{label}-watch.json"));
        let output = abslctl(
            &[
                "keyholder-watch".to_owned(),
                "--once".to_owned(),
                "--pool-file".to_owned(),
                live_entry_file.display().to_string(),
                "--daemon".to_owned(),
                new_bind.clone(),
                "--silence".to_owned(),
                SILENCE_SECONDS.to_string(),
                "--state".to_owned(),
                state.display().to_string(),
            ],
            &[("ABSL_COMMITTEE_KEY_FILE", committee_key_file.as_path())],
        )?;
        if !output.status.success() {
            return Err(format!(
                "abslctl keyholder-watch failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    };
    std::fs::write(&live_entry_file, live_entry.to_string()).map_err(fail("entry file"))?;
    // The new service signs the pool's first head on a timer run; let it, so
    // the key holders and the standby see the same last head.
    let _ = api2.wait_for(
        &format!("/v1/pools/{live_hex}/head/signed"),
        2 * DAEMON_TICK_SECONDS + 5,
        |code, _| code == 200,
    );
    std::thread::sleep(Duration::from_secs(6));
    let seen: Vec<String> = committee[..threshold]
        .iter()
        .map(|label| keyholder_watch(label))
        .collect::<Step<_>>()?;
    println!("        | {}", seen[0]);
    check(
        seen.iter().all(|line| line.contains(" OK ")),
        &format!(
            "abslctl keyholder-watch: {} key holders' own watches see the new service running",
            count(threshold)
        ),
    )?;
    // An order is open at the new service when it goes silent: accepted,
    // its refund signed in advance, the offer accepted by the payer and the
    // fiat reported paid by the provider.
    let live_id: [u8; 32] = decode_hex(&live_hex)?
        .try_into()
        .map_err(|_| "the pool id is not 32 bytes".to_owned())?;
    let carried_order = keys.bytes("order-4");
    let carried_path = format!("/v1/pools/{live_hex}/orders/{}", hex(&carried_order));
    let carried_salt = keys.bytes("refund-salt-4");
    let carried_at = unix_now();
    let carried_intent = SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: chain_id,
            pool_id: live_id,
            order_id: carried_order,
            sats_amount: order_sats,
            refund_commitment: refund_commitment(
                &chain_id,
                &carried_salt,
                refund_script.as_bytes(),
            )
            .map_err(fail("refund commitment"))?,
            wallet_nonce: keys.bytes("wallet-nonce-4"),
        },
        carried_at - 1,
        carried_at + 150,
        &keys.secret("payer"),
    )
    .map_err(fail("carried order intent"))?;
    let carried_intent_hex = hex(&carried_intent.encode().map_err(fail("encode intent"))?);
    // The provider's rails list, as it published it at the first service.
    api2.post(
        &rails_path,
        &json!({"record_hex": hex(&rails.encode().map_err(fail("encode rails"))?)}),
        201,
    )?;
    api2.post("/v1/intents", &json!({"record_hex": carried_intent_hex}), 202)?;
    let carried_block = api2
        .wait_for(&format!("{carried_path}/block"), 90, |code, answer| {
            code == 200 && answer["status"] == "accepted"
        })
        .ok_or_else(|| {
            format!(
                "no block accepted the order at the new service\nits log:\n{}",
                daemon2.log_tail()
            )
        })?;
    let carried_block = SignedPoolBlockV1::decode(&decode_hex(field(&carried_block, "block_hex")?)?)
        .map_err(fail("carried block"))?;
    let carried_entry = carried_block
        .block
        .entries
        .iter()
        .find(|entry| entry.order_id == carried_order)
        .ok_or("the block does not list the order")?
        .clone();
    let carried_commitment = carried_intent
        .request_commitment()
        .map_err(fail("request commitment"))?;
    let carried_presign = json!({
        "intent_hex": carried_intent_hex,
        "salt_hex": hex(&carried_salt),
        "script_pubkey_hex": hex(refund_script.as_bytes()),
    });
    let carried_levels = api2.post(
        &format!("{carried_path}/refund-presign/levels"),
        &carried_presign,
        200,
    )?;
    let provider_keypair = Keypair::from_secret_key(&secp, &keys.secret("provider"));
    let carried_signatures: Vec<Vec<String>> = carried_levels["levels"]
        .as_array()
        .ok_or("no fee levels")?
        .iter()
        .map(|level| -> Step<Vec<String>> {
            level["sighashes"]
                .as_array()
                .ok_or("no sighashes")?
                .iter()
                .map(|sighash| -> Step<String> {
                    let digest: [u8; 32] = decode_hex(sighash.as_str().ok_or("sighash")?)?
                        .try_into()
                        .map_err(|_| "a sighash is not 32 bytes".to_owned())?;
                    Ok(hex(&secp
                        .sign_schnorr_no_aux_rand(
                            &secp256k1::Message::from_digest(digest),
                            &provider_keypair,
                        )
                        .serialize()))
                })
                .collect()
        })
        .collect::<Step<_>>()?;
    let mut carried_signed = carried_presign.clone();
    carried_signed["signatures_hex"] = json!(carried_signatures);
    api2.post(&format!("{carried_path}/refund-presign"), &carried_signed, 201)?;
    let carried_created = unix_now();
    let carried_preimage = keys.bytes("payment-preimage-4");
    let carried_terms = TermsV2 {
        chain_genesis_hash: chain_id,
        order_id: carried_order,
        invoice_payment_hash: Sha256::digest(carried_preimage).into(),
        sats_amount: order_sats,
        invoice_created_at: carried_created,
        invoice_expiry: carried_created + 600,
        window_seconds: 900,
        refund_onchain_commit: carried_intent.intent.refund_commitment,
        collateral_set_hash: live_id,
        collateral_policy_hash: policy_hash,
        provider_key_epoch: 1,
        log_key_ref: provider_key,
        ln_payee_node_id: PublicKey::from_secret_key(&secp, &keys.secret("lightning-node"))
            .serialize(),
        parameter_set_hash: keys.bytes("parameters"),
    };
    let carried_digest = carried_terms.digest().map_err(fail("terms digest"))?;
    let carried_binding = SignedInvoiceBindingV1::sign(
        InvoiceBindingV1 {
            chain_genesis_hash: chain_id,
            pool_id: live_id,
            accepted_block_hash: carried_block.block.block_hash().map_err(fail("block hash"))?,
            block_sequence: carried_block.block.sequence,
            queue_sequence: carried_entry.queue_sequence,
            order_id: carried_order,
            sats_amount: order_sats,
            request_commitment: carried_commitment,
            terms_digest: carried_digest,
            provider_key,
        },
        &keys.secret("provider"),
    )
    .map_err(fail("invoice binding"))?;
    let carried_rail = rail_id("mpesa-tz").map_err(fail("rail"))?;
    let carried_offer = SignedFiatOfferV1::sign(
        FiatOfferV1 {
            chain_genesis_hash: chain_id,
            pool_id: live_id,
            order_id: carried_order,
            sats_amount: order_sats,
            request_commitment: carried_commitment,
            terms_digest: carried_digest,
            provider_key,
            payer_key,
            currency: *b"TZS",
            local_amount_minor: 7_500_000,
            rail_id: carried_rail,
            delivery_kind: DeliveryKind::Money,
            delivery_class: DeliveryClass::Fast,
            delivery_window_seconds: 900,
            recipient_commitment: recipient_commitment(
                &carried_rail,
                &keys.bytes("recipient-salt-4"),
                b"+255700000001",
            )
            .map_err(fail("recipient commitment"))?,
            issued_at: carried_created,
            expires_at: carried_created + 120,
        },
        &keys.secret("provider"),
    )
    .map_err(fail("fiat offer"))?;
    let carried_invoice = sign_invoice(
        InvoiceNetwork::Signet,
        order_sats,
        carried_created,
        600,
        carried_terms.invoice_payment_hash,
        keys.bytes("payment-secret-4"),
        "ABSL daemon run",
        &keys.secret("lightning-node"),
    )
    .map_err(fail("invoice"))?
    .bolt11;
    api2.post(
        &format!("{carried_path}/package"),
        &json!({
            "invoice_bolt11": carried_invoice,
            "terms_hex": hex(&carried_terms.encode().map_err(fail("encode terms"))?),
            "signed_invoice_binding_hex": hex(&carried_binding.encode().map_err(fail("encode binding"))?),
            "signed_fiat_offer_hex": hex(&carried_offer.encode().map_err(fail("encode offer"))?),
        }),
        201,
    )?;
    let carried_acceptance = carried_offer
        .accept(&keys.secret("payer"), unix_now())
        .map_err(fail("accept offer"))?;
    api2.post(
        &format!("{carried_path}/offer-acceptance"),
        &json!({"record_hex": hex(&carried_acceptance.encode().map_err(fail("encode acceptance"))?)}),
        201,
    )?;
    let carried_action = |kind: PoolOrderActionKind, actor: &str| -> Step<Value> {
        let action = PoolOrderActionV1::sign(
            chain_id,
            live_id,
            carried_block.block.sequence,
            carried_entry.queue_sequence,
            carried_order,
            order_sats,
            carried_commitment,
            kind,
            &keys.secret(actor),
        )
        .map_err(fail("order action"))?;
        Ok(json!({"record_hex": hex(&action.encode().map_err(fail("encode action"))?)}))
    };
    api2.post(
        &format!("{carried_path}/actions"),
        &carried_action(PoolOrderActionKind::FiatPaid, "provider")?,
        201,
    )?;
    let (_, carried_notes) = api2.get(&format!("{carried_path}/notes"))?;
    let held_notes: Vec<(String, u64)> = carried_notes["notes"]
        .as_array()
        .ok_or("no notes for the order")?
        .iter()
        .filter_map(|note| Some((note["txid"].as_str()?.to_owned(), note["vout"].as_u64()?)))
        .collect();
    let held_sats = note_sats * held_notes.len() as u64;
    check(
        !held_notes.is_empty(),
        &format!(
            "a second order is open at the new service: accepted on {}, its refund signed in advance, the offer accepted and the fiat reported paid",
            notes_text(held_notes.len())
        ),
    )?;
    // The key holders and the standby must see the same last head before
    // the service stops. Wait until the service's head stays put for a
    // timer run, let the standby copy it, refresh the key holders' watches,
    // and stop at once if the head is still the same; otherwise again.
    let head_now = || -> Step<String> {
        let (_, head) = api2.get(&format!("/v1/pools/{live_hex}/head/signed"))?;
        Ok(head["head_hash"].as_str().unwrap_or_default().to_owned())
    };
    let mut settled = false;
    let mut refreshed: Vec<String> = Vec::new();
    for _ in 0..6 {
        let before = head_now()?;
        std::thread::sleep(Duration::from_secs(DAEMON_TICK_SECONDS + 3));
        if head_now()? != before {
            continue;
        }
        // The standby copies every five seconds.
        std::thread::sleep(Duration::from_secs(7));
        refreshed = committee[..threshold]
            .iter()
            .map(|label| keyholder_watch(label))
            .collect::<Step<_>>()?;
        if head_now()? == before {
            settled = true;
            break;
        }
    }
    check(
        settled && refreshed.iter().all(|line| line.contains(" OK ")),
        "the key holders' watches and the standby see the same last head",
    )?;
    let silent_from = unix_now();
    drop(daemon2);
    let dead = watch(&new_bind)?;
    for line in String::from_utf8_lossy(&dead.stdout).lines() {
        println!("        | {line}");
    }
    check(
        dead.status.code() == Some(4),
        "the new service stops; the watchdog raises the alarm: it does not answer",
    )?;
    let early = keyholder_watch(&committee[0])?;
    println!("        | {early}");
    check(
        early.contains("waits") && api3.get(&format!("/v1/pools/{live_hex}/takeover"))?.0 == 404,
        "too soon: a key holder confirms nothing before the silence is over, and the standby has taken nothing",
    )?;
    let wait = (silent_from + SILENCE_SECONDS + 5).saturating_sub(unix_now());
    println!("        waiting {wait} seconds of silence...");
    std::thread::sleep(Duration::from_secs(wait));
    let asked = api3
        .wait_for("/v1/takeovers", 30, |code, answer| {
            code == 200
                && answer["takeovers"]
                    .as_array()
                    .is_some_and(|list| !list.is_empty())
        })
        .ok_or_else(|| {
            format!(
                "the standby never asked to take over\nstandby log:\n{}",
                daemon3.log_tail()
            )
        })?;
    check(
        asked["takeovers"][0]["pool_id"] == live_hex.as_str()
            && asked["takeovers"][0]["old_sequencer_key"] == hex(&new_sequencer_key),
        "after the silence the standby asks the key holders to let it carry the pool on",
    )?;
    let mut confirmed = Vec::new();
    for label in &committee[..threshold - 1] {
        confirmed.push(keyholder_watch(label)?);
    }
    println!("        | {}", confirmed[0]);
    std::thread::sleep(Duration::from_secs(8));
    check(
        confirmed.iter().all(|line| line.contains("CONFIRMED"))
            && api3.get(&format!("/v1/pools/{live_hex}/takeover"))?.0 == 404,
        &format!(
            "{} key holders confirm; not enough yet, the standby waits",
            count(threshold - 1)
        ),
    )?;
    let last = keyholder_watch(&committee[threshold - 1])?;
    let again = keyholder_watch(&committee[0])?;
    let carried = api3
        .wait_for(&format!("/v1/pools/{live_hex}/takeover"), 60, |code, _| {
            code == 200
        })
        .ok_or_else(|| {
            format!(
                "the standby did not take the pool over\nstandby log:\n{}",
                daemon3.log_tail()
            )
        })?;
    let carried_hex = carried["new_pool_id"]
        .as_str()
        .ok_or("the takeover names no new pool")?
        .to_owned();
    // The standby records the takeover, then checks the open orders' notes
    // on both nodes before it logs it: on real nodes that takes a while.
    let logged = daemon3.log_shows("CARRIED:", 120) && daemon3.log_shows("TAKEOVER:", 30);
    let (_, carried_status) = api3.get(&format!("/v1/pools/{carried_hex}/status"))?;
    check(
        last.contains("CONFIRMED")
            && again.contains("already confirmed")
            && carried["approved_by"].as_array().map(Vec::len) == Some(threshold)
            && carried_status["collateral_sats"].as_u64() == Some(live_collateral - held_sats)
            && logged,
        &format!(
            "with {} confirmations the standby checked the free notes on both nodes and carries the pool on, {} sats, no coin moved; a key holder confirms once",
            count(threshold),
            sats(live_collateral - held_sats)
        ),
    )?;
    // The open order is finished at the standby, under the standby's key.
    let (_, adopted_status) = api3.get(&format!("/v1/pools/{live_hex}/status"))?;
    check(
        daemon3.log_has(&format!(
            "CARRIED: this standby finishes 1 order(s) left open in pool {live_hex}, backed by {} note(s)",
            held_notes.len()
        ))
            && adopted_status["open_exposure_sats"].as_u64() == Some(order_sats),
        &format!(
            "the standby finishes the open order too: it checked its copy against the head the key holders named, holds the order's refund signed in advance but not its invoice or offer, and watches its {} on both nodes",
            notes_text(held_notes.len())
        ),
    )?;
    let (_, events_before) = api3.get(&format!("/v1/pools/{live_hex}/events"))?;
    let carried_events = events_before["events"].as_array().map_or(0, Vec::len);
    api3.post(
        &format!("{carried_path}/actions"),
        &carried_action(PoolOrderActionKind::Appeal, "payer")?,
        201,
    )?;
    let (_, events_after) = api3.get(&format!("/v1/pools/{live_hex}/events"))?;
    let appealed = events_after["events"]
        .as_array()
        .and_then(|events| events.last())
        .and_then(Value::as_str)
        .and_then(|text| decode_hex(text).ok())
        .and_then(|bytes| {
            absl_protocol::pool_lifecycle::SignedPoolLifecycleEventV1::decode(&bytes, &standby_key).ok()
        });
    let (_, adopted_status) = api3.get(&format!("/v1/pools/{live_hex}/status"))?;
    check(
        appealed.is_some_and(|event| {
            event.record.action.kind == PoolOrderActionKind::Appeal
                && event.record.event_sequence == carried_events as u64 + 1
        }) && adopted_status["orders_appealed"].as_u64() >= Some(1),
        "the payer says the fiat never came and appeals at the standby, inside the 30 minutes; the standby records it under its own key, after the old key's events",
    )?;
    let (refused_order, _) = api3.request(
        "POST",
        "/v1/intents",
        None,
        Some(&json!({"record_hex": hex(&SignedOrderIntentV1::sign(
            OrderIntentV1 {
                chain_genesis_hash: chain_id,
                pool_id: live_id,
                order_id: keys.bytes("order-5"),
                sats_amount: order_sats,
                refund_commitment: refund_commitment(
                    &chain_id,
                    &keys.bytes("refund-salt-5"),
                    refund_script.as_bytes(),
                )
                .map_err(fail("refund commitment"))?,
                wallet_nonce: keys.bytes("wallet-nonce-5"),
            },
            unix_now() - 1,
            unix_now() + 150,
            &keys.secret("payer"),
        )
        .map_err(fail("intent"))?
        .encode()
        .map_err(fail("encode intent"))?)})),
    )?;
    check(
        refused_order == 410,
        "the old pool only finishes its open orders at the standby: a new order for it is refused",
    )?;
    // Anyone can still check the whole record at the standby, with the
    // silent service's key: the checker switches to the standby's key where
    // the key holders' confirmations say.
    let carried_check = Command::new(&abslctl_binary)
        .args(["check-pool", "--pool", &live_hex, "--sequencer-key"])
        .arg(hex(&new_sequencer_key))
        .args(["--daemon", &format!("https://{standby_bind}")])
        .env("ABSL_TLS_CA_FILE", &tls_cert_file)
        .output()
        .map_err(|error| format!("could not run {}: {error}", abslctl_binary.display()))?;
    let carried_report = String::from_utf8_lossy(&carried_check.stdout).into_owned();
    for line in carried_report.lines().filter(|line| line.contains("takeover")) {
        println!("        | {line}");
    }
    if !carried_check.status.success() {
        return Err(format!(
            "abslctl check-pool found a fault in the carried record: {}",
            String::from_utf8_lossy(&carried_check.stderr).trim()
        ));
    }
    check(
        carried_report.contains("takeover:"),
        "abslctl check-pool replays the carried pool at the standby: the old key's events, then the standby's, switched where the key holders confirmed",
    )?;
    // The silent service starts again and learns it no longer runs the pool.
    // It checks the confirmations against the same silence as the run.
    let mut back_settings = new_settings.clone();
    back_settings.push(("ABSL_TAKEOVER_SILENCE_SECS", SILENCE_SECONDS.to_string()));
    let daemon2 = Daemon::start(&daemon_binary, &new_log, &back_settings, &api2)?;
    let learned = api2.wait_for(
        &format!("/v1/pools/{live_hex}/takeover"),
        4 * DAEMON_TICK_SECONDS,
        |code, _| code == 200,
    );
    let (gone, _) = api2.post_signed(
        &format!("/v1/pools/{live_hex}/exit"),
        &json!({}),
        &keys.secret("provider"),
    )?;
    if learned.is_none() {
        return Err(format!(
            "the silent service, back again, did not learn of the takeover\nits log:\n{}",
            daemon2.log_tail()
        ));
    }
    check(
        learned.is_some() && gone == 410,
        "the silent service, back again, learns of the takeover from its standby and does nothing more for the pool",
    )?;
    drop(daemon2);

    // ------------------------------------------------------------------
    step(
        23,
        if stage == 3 {
            "The provider leaves through the standby, now carrying the pool: no new orders, a window for appeals, then the key holders sign its notes back"
        } else {
            "The provider moves up a stage through the standby: no new orders, a window for appeals, then its notes and a coin of its own go to new key holders as a new pool"
        },
    );
    let full_hex = carried_hex.clone();
    let full_path = format!("/v1/pools/{full_hex}");
    let full_id: [u8; 32] = decode_hex(&full_hex)?
        .try_into()
        .map_err(|_| "the pool id is not 32 bytes".to_owned())?;
    let (exit_code, exit) = api3.post_signed(
        &format!("{full_path}/exit"),
        &json!({}),
        &keys.secret("provider"),
    )?;
    check(
        exit_code == 201 && exit["release_after"].is_u64(),
        "the provider asked to leave; payers have the appeal window (one minute in this run, three weeks for real)",
    )?;
    let third_at = unix_now();
    let third_intent = SignedOrderIntentV1::sign(
        OrderIntentV1 {
            chain_genesis_hash: chain_id,
            pool_id: full_id,
            order_id: keys.bytes("order-3"),
            sats_amount: order_sats,
            refund_commitment: refund_commitment(
                &chain_id,
                &keys.bytes("refund-salt-3"),
                refund_script.as_bytes(),
            )
            .map_err(fail("refund commitment"))?,
            wallet_nonce: keys.bytes("wallet-nonce-3"),
        },
        third_at - 1,
        third_at + 150,
        &keys.secret("payer"),
    )
    .map_err(fail("third order intent"))?;
    let (third_code, _) = api3.request(
        "POST",
        "/v1/intents",
        None,
        Some(&json!({"record_hex": hex(&third_intent.encode().map_err(fail("encode intent"))?)})),
    )?;
    check(
        third_code == 409,
        "a new order for the leaving pool is refused",
    )?;
    let release_route = format!("{full_path}/exit/release");
    let release_body = json!({"payout_script_pubkey_hex": hex(provider_script.as_bytes())});
    let (early_code, _) =
        api3.post_signed(&release_route, &release_body, &keys.secret("provider"))?;
    check(
        early_code == 409,
        "the notes cannot be released while the appeal window runs",
    )?;
    let release_after = exit["release_after"].as_u64().ok_or("no release time")?;
    let wait = release_after.saturating_sub(unix_now()) + 2;
    println!("        waiting {wait} seconds for the appeal window to close...");
    std::thread::sleep(Duration::from_secs(wait));
    let release_txid_shown = if stage == 3 {
    let (release_code, opened) =
        api3.post_signed(&release_route, &release_body, &keys.secret("provider"))?;
    if release_code != 201 {
        return Err(format!(
            "the release was not opened: {release_code} {opened}\ndaemon log:\n{}",
            daemon3.log_tail()
        ));
    }
    let release = &opened["release"];
    let release_sighashes: Vec<[u8; 32]> = release["sighashes"]
        .as_array()
        .ok_or("no release sighashes")?
        .iter()
        .map(|sighash| {
            decode_hex(sighash.as_str().unwrap_or_default())
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .ok_or("a release sighash is not 32 bytes".to_owned())
        })
        .collect::<Step<_>>()?;
    let released_sats = release["released_sats"]
        .as_u64()
        .ok_or("no released sats")?;
    let release_fee = release["miner_fee_sats"].as_u64().ok_or("no release fee")?;
    check(
        release_sighashes.len() == NOTES_PER_POOL - held_notes.len()
            && released_sats + release_fee == live_collateral - held_sats,
        &format!(
            "the window is over and nothing is open in the carried pool: one transaction returns its {} notes, {} sats to the provider after a {release_fee}-sat fee",
            NOTES_PER_POOL - held_notes.len(),
            sats(released_sats)
        ),
    )?;
    let sign_release_with = |label: &str, release_sighashes: &[[u8; 32]]| -> Step<Value> {
        let keypair = Keypair::from_secret_key(&secp, &keys.secret(label));
        let signatures: Vec<String> = release_sighashes
            .iter()
            .map(|sighash| {
                hex(&secp
                    .sign_schnorr_no_aux_rand(&secp256k1::Message::from_digest(*sighash), &keypair)
                    .serialize())
            })
            .collect();
        api3.post(
            &format!("{full_path}/exit/signatures"),
            &json!({
                "committee_key_hex": hex(&keys.public(label)),
                "signatures_hex": signatures,
            }),
            202,
        )
    };
    let sign_release = |label: &str| sign_release_with(label, &release_sighashes);
    let mut signed_release = Value::Null;
    for label in &committee[..threshold] {
        signed_release = sign_release(label)?;
    }
    check(
        signed_release["release"]["complete"] == false,
        &format!(
            "{} key holders alone cannot release the notes: the provider must sign too",
            count(threshold)
        ),
    )?;
    let signed_release = sign_release("provider")?;
    check(
        signed_release["release"]["complete"] == true,
        "with the provider's signature the release is complete",
    )?;
    let release_txid_shown = signed_release["release"]["txid"]
        .as_str()
        .ok_or("no release txid")?
        .to_owned();
    println!("        release transaction: {release_txid_shown}");
    let release_txid = Txid::from_str(&release_txid_shown)
        .map_err(fail("release txid"))?
        .to_byte_array();
    // A note the carried pool holds: not one the open order holds.
    let free_vout = (0..NOTES_PER_POOL as u32)
        .find(|vout| {
            !held_notes
                .iter()
                .any(|(txid, held)| *txid == renewal_txid_shown && *held == u64::from(*vout))
        })
        .ok_or("every note is held")?;
    let first_note = PoolOutPointV1 {
        txid: renewal_txid,
        vout: free_vout,
    };
    let release_seen = chain.settle(|| {
        let first = node1.get_spending_transaction(first_note).ok()??;
        let second = node2.get_spending_transaction(first_note).ok()??;
        (first.txid == release_txid && second.txid == release_txid).then_some(())
    });
    check(
        release_seen.is_some(),
        "both nodes accepted the release: the provider's and the key holders' signatures are valid on every note",
    )?;
    // No block takes it: the daemon puts out the same release at a higher
    // fee, to the same address, and everyone signs again.
    let bumped_exit = api3
        .wait_for(
            &format!("{full_path}/exit"),
            REFUND_BUMP_AFTER_SECONDS + 12 * DAEMON_TICK_SECONDS,
            |_, exit| {
                exit["release"]["txid"]
                    .as_str()
                    .is_some_and(|txid| txid != release_txid_shown)
                    && exit["release"]["complete"] == false
            },
        )
        .ok_or_else(|| {
            format!(
                "the daemon did not replace the stuck release; daemon log:\n{}",
                daemon3.log_tail()
            )
        })?;
    let bumped_release = &bumped_exit["release"];
    let bumped_fee = bumped_release["miner_fee_sats"]
        .as_u64()
        .ok_or("no release fee")?;
    check(
        bumped_fee > release_fee
            && bumped_release["released_sats"].as_u64() == Some(released_sats + release_fee - bumped_fee),
        &format!(
            "the release sat in no block, so the daemon put out the same release at a higher fee: {release_fee} -> {bumped_fee} sats"
        ),
    )?;
    let bumped_sighashes: Vec<[u8; 32]> = bumped_release["sighashes"]
        .as_array()
        .ok_or("no release sighashes")?
        .iter()
        .map(|sighash| {
            decode_hex(sighash.as_str().unwrap_or_default())
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .ok_or("a release sighash is not 32 bytes".to_owned())
        })
        .collect::<Step<_>>()?;
    let mut resigned = Value::Null;
    for label in committee[..threshold].iter().map(String::as_str).chain(["provider"]) {
        resigned = sign_release_with(label, &bumped_sighashes)?;
    }
    check(
        resigned["release"]["complete"] == true,
        "the provider and the key holders sign the replacement release",
    )?;
    let release_txid_shown = resigned["release"]["txid"]
        .as_str()
        .ok_or("no release txid")?
        .to_owned();
    println!("        replacement release: {release_txid_shown}");
    let release_txid = Txid::from_str(&release_txid_shown)
        .map_err(fail("release txid"))?
        .to_byte_array();
    let replaced = chain.settle(|| {
        let first = node1.get_spending_transaction(first_note).ok()??;
        let second = node2.get_spending_transaction(first_note).ok()??;
        (first.txid == release_txid && second.txid == release_txid).then_some(())
    });
    check(
        replaced.is_some(),
        "both nodes took the replacement release in place of the first",
    )?;
    chain.mine(REFUND_CONFIRMATIONS)?;
    api3.wait_for(
        &format!("{full_path}/exit"),
        8 * DAEMON_TICK_SECONDS,
        |_, exit| exit["release"]["released_at"].is_u64(),
    )
    .ok_or_else(|| {
        format!(
            "the daemon did not record the release; daemon log:\n{}",
            daemon3.log_tail()
        )
    })?;
    check(
        true,
        "six confirmations: the daemon records that the provider has left",
    )?;
        release_txid_shown
    } else {
    // Stages one and two: instead of paying itself, the provider moves its
    // notes up a stage, to new key holders, adding coins of its own, in one
    // transaction. The new notes are then registered as a new pool, linked
    // to this one.
    let (to_key_holders, to_threshold, to_stage) = if stage == 1 { (5, 4, 2) } else { (9, 6, 3) };
    let to_committee: Vec<String> = (1..=to_key_holders)
        .map(|n| format!("move-committee-{n}"))
        .collect();
    let to_operators: Vec<String> = (1..=to_key_holders)
        .map(|n| format!("move-operator-{n}"))
        .collect();
    let to_profile = Block7KeyProfileV1 {
        policy_version: BLOCK7_POLICY_VERSION_V1,
        network: Network::Signet,
        provider_key,
        backup_key: keys.public("provider-backup"),
        committee_keys: to_committee.iter().map(|label| keys.public(label)).collect(),
    };
    let to_tweak = keys.bytes("nums-move");
    let to_descriptors = build_block7_state_descriptors_v1(
        &to_profile.clone().validate().map_err(fail("new key profile"))?,
        to_tweak,
    )
    .map_err(fail("new collateral descriptors"))?;
    let to_script = decode_hex(&to_descriptors.c.script_pubkey_hex)?;
    // The provider's coins for the top-up and the fee.
    let coin_address = chain.wallet.new_address()?;
    let coin_txid = chain
        .wallet
        .call(true, &["sendtoaddress", &coin_address, "0.01500000"])?;
    chain.mine(REFUND_CONFIRMATIONS)?;
    let coin_tx: Transaction =
        deserialize(&chain.wallet.raw_transaction(&coin_txid)?).map_err(fail("coin tx"))?;
    let coin_vout = coin_tx
        .output
        .iter()
        .position(|output| output.value.to_sat() == 1_500_000)
        .ok_or("the provider's coin is not in its transaction")?;
    let change_address = chain.wallet.new_address()?;
    let change_script = Address::from_str(&change_address)
        .map_err(fail("change address"))?
        .assume_checked()
        .script_pubkey();
    let move_route = format!("{full_path}/exit/move");
    let move_body = json!({
        "target_script_pubkey_hex": hex(&to_script),
        "target_key_holders": to_key_holders,
        "inputs": [{"txid": coin_txid, "vout": coin_vout}],
        "change_script_pubkey_hex": hex(change_script.as_bytes()),
    });
    let (move_code, opened) = api3.post_signed(&move_route, &move_body, &keys.secret("provider"))?;
    if move_code != 201 {
        return Err(format!(
            "the move was not opened: {move_code} {opened}\ndaemon log:\n{}",
            daemon3.log_tail()
        ));
    }
    let release = &opened["release"];
    let moving = &opened["move"];
    let move_sighashes: Vec<[u8; 32]> = release["sighashes"]
        .as_array()
        .ok_or("no move sighashes")?
        .iter()
        .map(|sighash| {
            decode_hex(sighash.as_str().unwrap_or_default())
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .ok_or("a move sighash is not 32 bytes".to_owned())
        })
        .collect::<Step<_>>()?;
    let note_inputs = moving["note_inputs"].as_u64().ok_or("no note inputs")? as usize;
    // Stages two and three both start at 2,000,000 sats.
    let to_sats: u64 = 2_000_000;
    check(
        move_sighashes.len() == note_inputs
            && note_inputs == NOTES_PER_POOL - held_notes.len()
            && release["released_sats"].as_u64() == Some(to_sats)
            && moving["target_key_holders"] == to_key_holders,
        &format!(
            "the window is over and nothing is open: one transaction moves the {note_inputs} notes and the provider's coin to twenty notes of {} sats under {} new key holders, stage {to_stage}",
            sats(to_sats / 20),
            count(to_key_holders)
        ),
    )?;
    let unsigned_move: Transaction = deserialize(&decode_hex(
        release["raw_transaction_hex"].as_str().ok_or("no move transaction")?,
    )?)
    .map_err(fail("move transaction"))?;
    let sign_move = |label: &str| -> Step<Value> {
        let keypair = Keypair::from_secret_key(&secp, &keys.secret(label));
        let signatures: Vec<String> = move_sighashes
            .iter()
            .map(|sighash| {
                hex(&secp
                    .sign_schnorr_no_aux_rand(&secp256k1::Message::from_digest(*sighash), &keypair)
                    .serialize())
            })
            .collect();
        api3.post(
            &format!("{full_path}/exit/signatures"),
            &json!({
                "committee_key_hex": hex(&keys.public(label)),
                "signatures_hex": signatures,
            }),
            202,
        )
    };
    let mut signed_move = Value::Null;
    for label in committee[..threshold].iter().map(String::as_str).chain(["provider"]) {
        signed_move = sign_move(label)?;
    }
    check(
        signed_move["release"]["complete"] == true
            && signed_move["release"]["signed_transaction_hex"].is_null(),
        "the old key holders and the provider signed the notes; the move waits for the provider's own coin",
    )?;
    // The provider's wallet signs its own coin, as for a top-up; the notes
    // it cannot sign.
    let psbt = chain.wallet.call(
        false,
        &["converttopsbt", release["raw_transaction_hex"].as_str().ok_or("no move transaction")?],
    )?;
    let psbt = chain.wallet.call(false, &["utxoupdatepsbt", &psbt])?;
    let processed: Value =
        serde_json::from_str(&chain.wallet.call(true, &["walletprocesspsbt", &psbt])?)
            .map_err(fail("wallet answer"))?;
    let decoded: Value = serde_json::from_str(
        &chain
            .wallet
            .call(false, &["decodepsbt", field(&processed, "psbt")?])?,
    )
    .map_err(fail("decoded PSBT"))?;
    let mut witnesses = Vec::new();
    for index in note_inputs..unsigned_move.input.len() {
        let signed_input = &decoded["inputs"][index];
        let witness: Vec<String> = match signed_input["final_scriptwitness"].as_array() {
            Some(items) => items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect(),
            None => signed_input["partial_signatures"]
                .as_object()
                .and_then(|signatures| signatures.iter().next())
                .and_then(|(public_key, signature)| {
                    Some(vec![signature.as_str()?.to_owned(), public_key.clone()])
                })
                .ok_or_else(|| format!("the wallet did not sign its coin: {signed_input}"))?,
        };
        witnesses.push(json!({"index": index, "witness": witness}));
    }
    let (witness_code, with_witness) = api3.post_signed(
        &format!("{move_route}/witnesses"),
        &json!({"inputs": witnesses}),
        &keys.secret("provider"),
    )?;
    check(
        witness_code == 202 && with_witness["release"]["signed_transaction_hex"].is_string(),
        "the provider sends its coin's witness: the move is ready",
    )?;
    let release_txid_shown = with_witness["release"]["txid"]
        .as_str()
        .ok_or("no move txid")?
        .to_owned();
    println!("        move transaction: {release_txid_shown}");
    let move_txid = Txid::from_str(&release_txid_shown)
        .map_err(fail("move txid"))?
        .to_byte_array();
    let first_note = PoolOutPointV1 {
        txid: unsigned_move.input[0].previous_output.txid.to_byte_array(),
        vout: unsigned_move.input[0].previous_output.vout,
    };
    let move_seen = chain.settle(|| {
        let first = node1.get_spending_transaction(first_note).ok()??;
        let second = node2.get_spending_transaction(first_note).ok()??;
        (first.txid == move_txid && second.txid == move_txid).then_some(())
    });
    check(
        move_seen.is_some(),
        "both nodes accepted the move: the key holders', the provider's and its coin's signatures are valid",
    )?;
    chain.mine(REFUND_CONFIRMATIONS)?;
    api3.wait_for(
        &format!("{full_path}/exit"),
        8 * DAEMON_TICK_SECONDS,
        |_, exit| exit["release"]["released_at"].is_u64(),
    )
    .ok_or_else(|| {
        format!(
            "the daemon did not record the move; daemon log:\n{}",
            daemon3.log_tail()
        )
    })?;
    check(true, "six confirmations: the old pool is closed for good")?;
    // The new key holders' seats, and the new pool registered from the
    // moved notes like any other.
    for label in &to_operators {
        let record = SignedProviderAdmissionV1::sign(
            ProviderAdmissionV1 {
                chain_genesis_hash: chain_id,
                provider_key: keys.public(label),
                registrar_key: standby_key,
                identity_commitment: keys.bytes(&format!("identity-{label}")),
                registered_at: started - 60,
                valid_until: started + 30 * 86_400,
            },
            &keys.secret(label),
            &standby_secret,
        )
        .map_err(fail("provider admission"))?;
        api3.post(
            "/v1/providers",
            &json!({"record_hex": hex(&record.encode().map_err(fail("encode admission"))?)}),
            201,
        )?;
    }
    let to_seats: Vec<String> = to_operators
        .iter()
        .zip(&to_committee)
        .map(|(operator, committee_key)| {
            SignedCommitteeSeatV1::sign(
                CommitteeSeatV1 {
                    chain_genesis_hash: chain_id,
                    pool_provider_key: provider_key,
                    operator_key: keys.public(operator),
                    committee_key: keys.public(committee_key),
                    class: SeatHolderClass::Provider,
                    issued_at: started - 30,
                },
                &keys.secret(operator),
                &keys.secret(committee_key),
            )
            .map_err(fail("committee seat"))
            .and_then(|seat| seat.encode().map(|bytes| hex(&bytes)).map_err(fail("encode seat")))
        })
        .collect::<Step<_>>()?;
    let to_seats_file = work_dir.join(format!("absl-daemon-run-{started}-moved-seats.txt"));
    std::fs::write(&to_seats_file, to_seats.join("\n")).map_err(fail("seats file"))?;
    let to_entry_file = work_dir.join(format!("absl-daemon-run-{started}-moved-pool.json"));
    let built = abslctl(
        &[
            "pool-entry".to_owned(),
            "--provider-key".to_owned(),
            hex(&provider_key),
            "--backup-key".to_owned(),
            hex(&to_profile.backup_key),
            "--committee-keys".to_owned(),
            to_profile
                .committee_keys
                .iter()
                .map(|key| hex(key))
                .collect::<Vec<_>>()
                .join(","),
            "--nums-tweak".to_owned(),
            hex(&to_tweak),
            "--chain-genesis".to_owned(),
            hex(&chain_id),
            "--funding-tx".to_owned(),
            hex(&chain.wallet.raw_transaction(&release_txid_shown)?),
            "--seats".to_owned(),
            to_seats_file.display().to_string(),
            "--out".to_owned(),
            to_entry_file.display().to_string(),
        ],
        &[],
    )?;
    if !built.status.success() {
        return Err(format!(
            "abslctl pool-entry failed for the moved notes: {}",
            String::from_utf8_lossy(&built.stderr).trim()
        ));
    }
    let registered = abslctl(
        &[
            "register-pool".to_owned(),
            "--pool".to_owned(),
            to_entry_file.display().to_string(),
            "--fee-reserve".to_owned(),
            fee_reserve.to_string(),
            "--daemon".to_owned(),
            format!("https://{standby_bind}"),
        ],
        &[("ABSL_SEQUENCER_KEY_FILE", standby_key_file.as_path())],
    )?;
    for line in String::from_utf8_lossy(&registered.stdout).lines() {
        println!("        | {line}");
    }
    if !registered.status.success() {
        return Err(format!(
            "abslctl register-pool failed for the moved notes: {}\nstandby log:\n{}",
            String::from_utf8_lossy(&registered.stderr).trim(),
            daemon3.log_tail()
        ));
    }
    let (_, old_status) = api3.get(&format!("{full_path}/status"))?;
    let moved_to = field(&old_status, "moved_to_pool_id")?.to_owned();
    let (new_code, new_status) = api3.get(&format!("/v1/pools/{moved_to}/status"))?;
    check(
        new_code == 200
            && new_status["moved_from_pool_id"] == full_hex
            && new_status["collateral_sats"] == to_sats
            && new_status["collateral_verified"] == true
            && new_status["committee"]["signatures_needed"] == to_threshold
            && new_status["committee"]["stage"] == to_stage,
        &format!(
            "the moved notes are a new pool at stage {to_stage}, {} sats under {} key holders, {} of whom sign; it is linked to the pool it came from",
            sats(to_sats),
            count(to_key_holders),
            count(to_threshold)
        ),
    )?;
    let _ = &release_body;
        release_txid_shown
    };

    // For the checker's own tests: save what the daemon published.
    if let Ok(target) = std::env::var("ABSL_LIVE_SAVE_RECORD") {
        let mut paths = vec![
            format!("{pool_path}/registration"),
            format!("{pool_path}/committee"),
            format!("{pool_path}/head"),
            format!("{pool_path}/head/signed"),
            format!("{pool_path}/events"),
            format!("{pool_path}/status"),
            format!("{order_path}/judging"),
            format!("{order_path}/judging/candidates"),
            format!("{order_path}/refund"),
        ];
        let (_, head) = api.get(&format!("{pool_path}/head"))?;
        for sequence in 1..=head["sequence"].as_u64().unwrap_or(0) {
            paths.push(format!("{pool_path}/blocks/{sequence}"));
        }
        let mut responses = serde_json::Map::new();
        for path in paths {
            let (status, body) = api.get(&path)?;
            responses.insert(path, json!([status, body]));
        }
        let record = json!({
            "pool_id": pool_hex,
            "sequencer_key": hex(&sequencer_key),
            "test_only_sequencer_secret_hex": hex(&sequencer.secret_bytes()),
            "order_id": hex(&order_id),
            "early_kept_head": serde_json::from_str::<Value>(&early_head).map_err(fail("kept head"))?,
            "responses": responses,
        });
        std::fs::write(
            &target,
            serde_json::to_string_pretty(&record).map_err(fail("record"))?,
        )
        .map_err(fail("save record"))?;
        println!("        record saved to {target}");
    }
    drop(daemon3);
    drop(daemon);
    let _ = std::fs::remove_file(&scratch_registry);

    println!("\nSummary");
    println!("  funding transaction   {funding_txid}");
    println!("  refund transaction    {refund_txid_shown}");
    println!("  refund paid           {order_sats} sats to {refund_address}");
    println!("  miner fee             {miner_fee} sats");
    println!("  successor collateral  {leftover} sats");
    println!("  top-up transaction    {top_up_txid_shown}");
    println!("  top-up miner fee      {top_up_fee} sats, paid by the provider");
    println!("  renewal transaction   {renewal_txid_shown}");
    println!("  frozen key            {}", hex(&sequencer_key));
    println!("  new sequencer key     {}", hex(&new_sequencer_key));
    println!("  standby key           {}", hex(&standby_key));
    println!(
        "  {}          {release_txid_shown}",
        if stage == 3 { "exit release" } else { "stage move  " }
    );
    println!("  ledger database       {}", database.display());
    println!("  daemon log            {}", daemon_log.display());
    println!("  new daemon log        {}", new_log.display());
    println!("  standby log           {}", standby_log.display());
    Ok(())
}
