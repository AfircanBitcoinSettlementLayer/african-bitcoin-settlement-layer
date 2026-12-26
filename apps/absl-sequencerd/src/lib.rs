//! Shared ABSL pool sequencer service: public ledger routes plus the private
//! order relay between payer and provider. Prototype only: no TLS, no rate
//! limits, single host. It refuses non-loopback binds unless overridden.

use std::{
    env,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use absl_adapters::{
    bitcoin::{
        BitcoinCollateralVerifier, BitcoinVerificationError, CollateralState,
        PoolCollateralRequest, SqliteOutpointRegistry,
    },
    bitcoin_core::{
        BitcoinCoreClient, BitcoinCoreQuorumVerifier, REFUND_CONFIRMATIONS, RefundChainState,
    },
    bitcoin_script::Block7KeyProfileV1,
    sequencer::{
        EXIT_APPEAL_WINDOW_SECONDS, EvidenceFiling, EvidenceStatus, ExitStatus, FeeGaugeState,
        JudgeStep, NoteAges, NoteRenewal, PayerStanding, PaymentProof, ProviderOrderPackage,
        QueueReceipt, RefundSigning, RelayParty, ReplacedSpend, SequencerStoreError,
        SqliteSequencerStore, SuccessionReason, WitnessedHead, replacement_feerate,
    },
};
use absl_protocol::{
    committee_seat::{SeatHolderClass, SignedCommitteeSeatV1, SignedProviderAdmissionV1},
    evidence::{EvidenceParty, SignedEvidenceV1, seal_recipients},
    fiat_offer::{AcceptedFiatOfferV1, SignedFiatOfferV1},
    invoice_binding::SignedInvoiceBindingV1,
    judge_vote::{JudgeOutcome, SignedJudgeVoteV1},
    operator_request::{OPERATOR_SIGNATURE_HEADER, OPERATOR_TIME_HEADER, verify_operator_request},
    order_intent::SignedOrderIntentV1,
    payer_block::SignedPayerBlockV1,
    payer_registration::SignedPayerRegistrationV1,
    pool_lifecycle::{PoolOrderActionV1, SignedPoolLifecycleEventV1},
    pool_registration::{PoolOutPointV1, PoolRegistrationV1, SignedPoolRegistrationV1},
    provider_rails::SignedProviderRailsV1,
    relay_access::SignedRelayAccessV1,
    sequencer_handover::{SequencerFaultV1, SignedSequencerHandoverV1},
    terms::TermsV2,
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use miniscript::bitcoin::Network;
use secp256k1::SecretKey;
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Header carrying a hex `SignedRelayAccessV1` on private relay reads.
pub const RELAY_ACCESS_HEADER: &str = "x-absl-relay-access";

/// Route of the operator command that verifies and registers a pool.
pub const OPERATOR_REGISTER_POOL_ROUTE: &str = "/v1/operator/pools";

mod cosign;
mod standby;
mod tls;

/// What the operator routes need beyond the ledger: the two-node verifier,
/// the list of pools the collateral monitor picks up on its next run, and
/// the pools file a new pool is saved to so it is still watched after a
/// restart.
pub struct OperatorContext {
    verifier: Arc<BitcoinCoreQuorumVerifier>,
    newly_registered: Arc<Mutex<Vec<PoolCollateralRequest>>>,
    /// Every pool the collateral monitor watches, successors included, as of
    /// its last run.
    watched: Arc<Mutex<Vec<PoolCollateralRequest>>>,
    pools_file: PathBuf,
}

#[derive(Clone)]
pub struct AppState {
    store: Arc<SqliteSequencerStore>,
    signing_key: Arc<SecretKey>,
    operator: Option<Arc<OperatorContext>>,
}

impl AppState {
    /// A service without operator routes: no Bitcoin nodes are attached.
    #[must_use]
    pub fn new(store: Arc<SqliteSequencerStore>, signing_key: Arc<SecretKey>) -> Self {
        Self {
            store,
            signing_key,
            operator: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OrderPackageBody {
    invoice_bolt11: String,
    terms_hex: String,
    signed_invoice_binding_hex: String,
    signed_fiat_offer_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CollateralMonitorFile {
    pools: Vec<CollateralPoolFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CollateralPoolFile {
    chain_genesis_hash: String,
    pool_id: String,
    provider_key: String,
    collateral_policy_hash: String,
    /// The pool's public NUMS tweak. Older files list three (for the removed
    /// exit states); then the first is the pool's.
    #[serde(default)]
    nums_tweak: Option<String>,
    #[serde(default)]
    nums_tweaks: Option<Vec<String>>,
    state: String,
    minimum_confirmations: u32,
    key_profile: KeyProfileFile,
    outpoints: Vec<OutpointFile>,
    /// Hex `SignedCommitteeSeatV1` records, one per committee key.
    #[serde(default)]
    committee_seats: Vec<String>,
    /// The standby sequencers that may carry the pool on if this service
    /// goes silent, in order.
    #[serde(default)]
    standbys: Vec<standby::StandbyFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyProfileFile {
    policy_version: u16,
    backup_key: String,
    committee_keys: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OutpointFile {
    txid: String,
    vout: u32,
}

/// Body of the operator's register-pool request. `pool` has the same shape
/// as one entry of the pools file.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterPoolBody {
    pool: serde_json::Value,
    fee_reserve_sats: u64,
    /// Left out, the limit is the most the rules allow: half the net base.
    #[serde(default)]
    aggregate_cap_sats: Option<u64>,
    /// Set when the pool's key holders hand it over from a frozen key.
    #[serde(default)]
    handover: Option<HandoverBody>,
}

/// A proof against a frozen key and the key holders' approvals of a new one.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HandoverBody {
    fault_hex: String,
    approvals_hex: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FaultBody {
    fault_hex: String,
}

/// When the daemon's one-minute block timer and its Bitcoin timer last
/// finished a run, in Unix seconds; zero before the first. The watchdog
/// reads them.
static LAST_BLOCK_RUN: AtomicU64 = AtomicU64::new(0);
static LAST_MONITOR_RUN: AtomicU64 = AtomicU64::new(0);
/// When this service started; a timer that has not run yet is counted from
/// here.
static STARTED_AT: AtomicU64 = AtomicU64::new(0);

impl HandoverBody {
    fn parse(&self) -> Option<(SequencerFaultV1, Vec<SignedSequencerHandoverV1>)> {
        let fault = SequencerFaultV1::decode(&decode_hex(&self.fault_hex).ok()?).ok()?;
        let approvals = self
            .approvals_hex
            .iter()
            .map(|text| SignedSequencerHandoverV1::decode(&decode_hex(text).ok()?).ok())
            .collect::<Option<Vec<_>>>()?;
        (!approvals.is_empty()).then_some((fault, approvals))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HexBody {
    record_hex: String,
}

#[derive(Serialize)]
struct QueueResponse {
    status: &'static str,
    pool_id: String,
    order_id: String,
    queue_sequence: u64,
    insured: bool,
}

#[derive(Debug)]
struct ApiError {
    code: StatusCode,
    message: &'static str,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.code, Json(json!({"error": self.message}))).into_response()
    }
}

/// Start the sequencer from its environment configuration.
///
/// # Errors
/// Returns an error when configuration is missing or invalid, the database
/// cannot be opened, or the listener cannot bind.
pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
    STARTED_AT.store(unix_time(), Ordering::Relaxed);
    let database = PathBuf::from(required_env("ABSL_SEQUENCER_DB")?);
    // The sequencer key comes from a key file locked with a passphrase
    // (ABSL_SEQUENCER_KEY_FILE). A key in the clear is refused unless
    // ABSL_ALLOW_PLAIN_KEYS=1 is set for a test.
    let secret = absl_protocol::keyfile::load_from_env("ABSL_SEQUENCER_KEY")?;
    let public_key = secp256k1::XOnlyPublicKey::from_keypair(&secp256k1::Keypair::from_secret_key(
        &secp256k1::Secp256k1::new(),
        &secret,
    ))
    .0
    .serialize();
    let store = Arc::new(SqliteSequencerStore::open(&database, public_key)?);
    // The verifier and sequencer must share this database: verified-collateral
    // rows and persistent halts are the sequencer's admission gate.
    let registry = Arc::new(SqliteOutpointRegistry::open(&database).map_err(|error| {
        std::io::Error::other(format!(
            "could not initialize shared collateral registry: {error:?}"
        ))
    })?);
    let (verifier, monitor_requests, monitor_seats, recheck_interval, pools_file) =
        bitcoin_monitor_config(registry.clone())?;
    if monitor_requests.is_empty() {
        eprintln!(
            "warning: collateral monitor has no configured pools; no Bitcoin collateral will be revalidated"
        );
    } else {
        eprintln!(
            "Bitcoin collateral monitor configured for {} pool(s), interval {} seconds",
            monitor_requests.len(),
            recheck_interval.as_secs()
        );
    }
    // Seat records come from the operator's pool file. A pool with a staged
    // committee cannot be registered until its seats pass this check, which
    // needs the pool's provider and seat holders to be admitted first; the
    // operator restarts the daemon after importing admissions.
    for (request, seats) in monitor_requests.iter().zip(&monitor_seats) {
        if request.state != CollateralState::C {
            continue;
        }
        match store.record_committee_seats(request, seats, unix_time()) {
            Ok(()) => eprintln!(
                "committee seats recorded for pool {}",
                encode_hex(&request.pool_id)
            ),
            Err(error) => eprintln!(
                "committee seats refused for pool {}: {error}; the pool cannot be registered",
                encode_hex(&request.pool_id)
            ),
        }
    }
    for request in &monitor_requests {
        match monitor_or_revalidate(&verifier, &registry, request) {
            Ok(()) => eprintln!(
                "initial Signet collateral verification passed for pool {}",
                encode_hex(&request.pool_id)
            ),
            Err(error) => eprintln!(
                "initial Signet collateral verification failed for pool {}: {}; admission remains fail-closed",
                encode_hex(&request.pool_id),
                error.reason_code()
            ),
        }
    }
    let newly_registered = Arc::new(Mutex::new(Vec::new()));
    let watched = Arc::new(Mutex::new(with_recorded_successors(
        &store,
        monitor_requests.clone(),
    )));
    let state = AppState {
        store: store.clone(),
        signing_key: Arc::new(secret),
        operator: Some(Arc::new(OperatorContext {
            verifier: verifier.clone(),
            newly_registered: newly_registered.clone(),
            watched: watched.clone(),
            pools_file,
        })),
    };
    let worker_key = state.signing_key.clone();
    let monitor_key = state.signing_key.clone();
    // A standby copies an active service and carries its pools on if it
    // goes silent and the pools' key holders confirm.
    if let Some(config) = standby::StandbyConfig::from_env()? {
        eprintln!(
            "standby for {} pool(s) of the service at {}; a takeover needs {} seconds of silence and the key holders' confirmation",
            config.entries.len(),
            config.active,
            config.silence_seconds
        );
        let standby_store = store.clone();
        let operator = state
            .operator
            .clone()
            .ok_or("a standby needs Bitcoin nodes")?;
        let standby_key = state.signing_key.clone();
        tokio::spawn(async move {
            standby::standby_worker(standby_store, operator, standby_key, config).await;
        });
    }

    let bind: SocketAddr = env::var("ABSL_SEQUENCER_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8090".into())
        .parse()?;
    let acceptor = tls::acceptor_from_env()?;
    if !bind.ip().is_loopback() {
        if env::var("ABSL_SEQUENCER_ALLOW_REMOTE").as_deref() != Ok("1") {
            return Err("remote bind requires ABSL_SEQUENCER_ALLOW_REMOTE=1".into());
        }
        if acceptor.is_none() {
            return Err("a service that listens beyond this machine must use TLS: set ABSL_TLS_CERT_FILE and ABSL_TLS_KEY_FILE".into());
        }
    }
    let limit = tls::RateLimit::from_env()?;
    let app = router(state)
        .layer(axum::middleware::from_fn_with_state(limit, tls::limit))
        .layer(axum::extract::DefaultBodyLimit::max(tls::MAX_BODY_BYTES));

    let listener = tokio::net::TcpListener::bind(bind).await?;
    eprintln!(
        "absl-sequencerd listening on {}{bind}; prototype only, not for real funds",
        if acceptor.is_some() { "https://" } else { "" }
    );
    let worker_store = store.clone();
    tokio::spawn(async move {
        batch_worker(worker_store, worker_key).await;
    });
    let monitor_store = store;
    let monitor_verifier = verifier.clone();
    tokio::spawn(async move {
        revalidation_worker(
            monitor_verifier,
            registry,
            monitor_store,
            monitor_requests,
            newly_registered,
            watched,
            recheck_interval,
            monitor_key,
        )
        .await;
    });
    match acceptor {
        Some(acceptor) => tls::serve_tls(listener, acceptor, app).await?,
        None => {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await?;
        }
    }
    Ok(())
}

fn bitcoin_monitor_config(
    registry: Arc<SqliteOutpointRegistry>,
) -> Result<
    (
        Arc<BitcoinCoreQuorumVerifier>,
        Vec<PoolCollateralRequest>,
        Vec<Vec<SignedCommitteeSeatV1>>,
        Duration,
        PathBuf,
    ),
    Box<dyn std::error::Error>,
> {
    let primary = Arc::new(
        BitcoinCoreClient::from_cookie_file(
            required_env("ABSL_BITCOIN_PRIMARY_RPC_ADDR")?.parse()?,
            env::var("ABSL_BITCOIN_PRIMARY_RPC_PATH").unwrap_or_else(|_| "/".into()),
            required_env("ABSL_BITCOIN_PRIMARY_COOKIE")?,
        )
        .map_err(|error| {
            format!(
                "primary Bitcoin Core configuration: {}",
                error.reason_code()
            )
        })?,
    );
    let secondary = Arc::new(
        BitcoinCoreClient::from_cookie_file(
            required_env("ABSL_BITCOIN_SECONDARY_RPC_ADDR")?.parse()?,
            env::var("ABSL_BITCOIN_SECONDARY_RPC_PATH").unwrap_or_else(|_| "/".into()),
            required_env("ABSL_BITCOIN_SECONDARY_COOKIE")?,
        )
        .map_err(|error| {
            format!(
                "secondary Bitcoin Core configuration: {}",
                error.reason_code()
            )
        })?,
    );
    let primary_id =
        decode_config_fixed::<32>(&required_env("ABSL_BITCOIN_PRIMARY_OPERATOR_ID_HEX")?)?;
    let secondary_id =
        decode_config_fixed::<32>(&required_env("ABSL_BITCOIN_SECONDARY_OPERATOR_ID_HEX")?)?;
    let verifier = Arc::new(
        BitcoinCoreQuorumVerifier::new(
            primary,
            primary_id,
            secondary,
            secondary_id,
            registry.clone(),
        )
        .map_err(|error| format!("Bitcoin verifier configuration: {}", error.reason_code()))?,
    );
    let monitor_path = PathBuf::from(required_env("ABSL_COLLATERAL_POOLS_FILE")?);
    let raw = std::fs::read_to_string(&monitor_path)?;
    let file: CollateralMonitorFile = serde_json::from_str(&raw)?;
    let parsed = file
        .pools
        .into_iter()
        .map(parse_pool_entry)
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    let (requests, seats): (Vec<_>, Vec<_>) = parsed.into_iter().unzip();
    let mut pool_ids = std::collections::BTreeSet::new();
    if requests
        .iter()
        .any(|request| !pool_ids.insert(request.pool_id))
    {
        return Err("collateral monitor file contains duplicate pool IDs".into());
    }
    let seconds = env::var("ABSL_COLLATERAL_RECHECK_SECS")
        .unwrap_or_else(|_| "60".into())
        .parse::<u64>()?;
    if !(5..=60).contains(&seconds) {
        return Err("ABSL_COLLATERAL_RECHECK_SECS must be between 5 and 60".into());
    }
    Ok((
        verifier,
        requests,
        seats,
        Duration::from_secs(seconds),
        monitor_path,
    ))
}

/// One pools-file entry: the collateral request and its seat records.
fn parse_pool_entry(
    mut pool: CollateralPoolFile,
) -> Result<(PoolCollateralRequest, Vec<SignedCommitteeSeatV1>), Box<dyn std::error::Error>> {
    let seats = std::mem::take(&mut pool.committee_seats)
        .iter()
        .map(|hex| {
            SignedCommitteeSeatV1::decode(
                &decode_hex(hex).map_err(|()| "committee seat is not valid hex")?,
            )
            .map_err(|_| "committee seat record is invalid")
        })
        .collect::<Result<Vec<_>, &'static str>>()?;
    Ok((parse_pool_request(pool)?, seats))
}

/// Add one entry to the pools file, replacing the file in one step so a
/// crash cannot leave it half written.
fn append_pool_to_file(path: &std::path::Path, entry: &serde_json::Value) -> Result<(), String> {
    let raw = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
    let mut file: serde_json::Value =
        serde_json::from_str(&raw).map_err(|error| error.to_string())?;
    let pools = file
        .get_mut("pools")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or("the pools file has no pools list")?;
    if pools
        .iter()
        .any(|pool| pool.get("pool_id") == entry.get("pool_id"))
    {
        return Ok(());
    }
    pools.push(entry.clone());
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    std::fs::write(
        &temporary,
        serde_json::to_string_pretty(&file).map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())?;
    std::fs::rename(&temporary, path).map_err(|error| error.to_string())
}

fn parse_pool_request(
    file: CollateralPoolFile,
) -> Result<PoolCollateralRequest, Box<dyn std::error::Error>> {
    if file.state != "C" {
        return Err("collateral pool state must be C".into());
    }
    let provider_key = decode_config_fixed::<32>(&file.provider_key)?;
    let profile = Block7KeyProfileV1 {
        policy_version: file.key_profile.policy_version,
        network: Network::Signet,
        provider_key,
        backup_key: decode_config_fixed::<32>(&file.key_profile.backup_key)?,
        committee_keys: file
            .key_profile
            .committee_keys
            .iter()
            .map(|key| decode_config_fixed::<32>(key))
            .collect::<Result<Vec<_>, _>>()?,
    };
    let outpoints = file
        .outpoints
        .into_iter()
        .map(|outpoint| {
            Ok(PoolOutPointV1 {
                txid: decode_config_fixed::<32>(&outpoint.txid)?,
                vout: outpoint.vout,
            })
        })
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    let request = PoolCollateralRequest {
        chain_genesis_hash: decode_config_fixed::<32>(&file.chain_genesis_hash)?,
        pool_id: decode_config_fixed::<32>(&file.pool_id)?,
        provider_key,
        collateral_policy_hash: decode_config_fixed::<32>(&file.collateral_policy_hash)?,
        key_profile: profile,
        nums_tweak: decode_config_fixed::<32>(
            file.nums_tweak
                .as_deref()
                .or_else(|| {
                    file.nums_tweaks
                        .as_ref()
                        .and_then(|list| list.first())
                        .map(String::as_str)
                })
                .ok_or("the pool entry has no nums_tweak")?,
        )?,
        state: CollateralState::C,
        outpoints,
        minimum_confirmations: file.minimum_confirmations,
    };
    if request.pool_id
        != PoolRegistrationV1::derive_pool_id(
            &request.chain_genesis_hash,
            &request.provider_key,
            &request.collateral_policy_hash,
            &PoolRegistrationV1::outpoint_set_commitment(&request.outpoints)?,
        )
    {
        return Err("pool ID does not match the collateral request".into());
    }
    request
        .key_profile
        .clone()
        .validate()
        .map_err(|_| "invalid Block 7 key profile")?;
    Ok(request)
}

/// Until when, after a reorg was seen, collateral that lost confirmations
/// only pauses its pool.
static REORG_GRACE_UNTIL: AtomicU64 = AtomicU64::new(0);

/// Since when each pool's collateral has been short of confirmations.
static SHORT_SINCE: std::sync::LazyLock<Mutex<std::collections::HashMap<[u8; 32], u64>>> =
    std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

/// How long after a reorg collateral that lost confirmations only pauses its
/// pool, and recent transactions are sent to the nodes again:
/// `ABSL_REORG_GRACE_SECS`, an hour by default.
fn reorg_grace() -> u64 {
    env::var("ABSL_REORG_GRACE_SECS")
        .ok()
        .and_then(|text| text.parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .unwrap_or(60 * 60)
}

/// Blocks this service has seen at the tip, by height: the last two dozen.
type SeenBlocks = std::collections::BTreeMap<u32, [u8; 32]>;

/// Look for a reorg: a block seen at the tip earlier that is no longer in
/// the chain both nodes agree on. When there is one, collateral that lost
/// confirmations only pauses its pool for a while, and every collateral
/// transaction sent in the last two days goes to the nodes again, so the
/// next blocks take it. Returns true when a reorg was seen now.
fn watch_for_reorg(
    verifier: &BitcoinCoreQuorumVerifier,
    store: &SqliteSequencerStore,
    seen: &mut SeenBlocks,
) -> bool {
    let Ok((tip, tip_hash)) = verifier.agreed_tip() else {
        return false;
    };
    let now = unix_time();
    let shortened = seen.keys().next_back().is_some_and(|highest| *highest > tip);
    let replaced = seen
        .iter()
        .filter(|(height, _)| **height <= tip)
        .find(|(height, hash)| {
            verifier
                .agreed_block_hash(**height)
                .is_ok_and(|now_there| now_there != **hash)
        })
        .map(|(height, _)| *height);
    let reorg = shortened || replaced.is_some();
    if reorg {
        let from = replaced.unwrap_or(tip + 1);
        let grace = reorg_grace();
        REORG_GRACE_UNTIL.store(now + grace, Ordering::Relaxed);
        eprintln!(
            "REORG: the block seen at height {from} is no longer in the chain; for {grace} seconds collateral that lost confirmations only pauses its pool, and recent transactions are sent to the nodes again"
        );
        seen.clear();
    }
    if now < REORG_GRACE_UNTIL.load(Ordering::Relaxed) {
        for signed in store
            .recent_signed_spends(now.saturating_sub(2 * 24 * 60 * 60))
            .unwrap_or_default()
        {
            verifier.resend_transaction(&signed);
        }
    }
    seen.retain(|height, _| *height <= tip);
    seen.insert(tip, tip_hash);
    while seen.len() > 24 {
        seen.pop_first();
    }
    reorg
}

fn verify_or_revalidate(
    verifier: &BitcoinCoreQuorumVerifier,
    registry: &SqliteOutpointRegistry,
    request: &PoolCollateralRequest,
) -> Result<(), BitcoinVerificationError> {
    if registry
        .pool_has_registered_outpoints(request.chain_genesis_hash, request.pool_id)
        .map_err(|_| BitcoinVerificationError::Unavailable)?
    {
        // Collateral that was deep enough when the pool was registered can
        // only lose confirmations, or drop back to the mempool, in a reorg.
        // So that pauses the pool; it is halted only if the collateral is
        // still short after the grace period. The two nodes may drop a block
        // a moment apart, so this does not wait for the reorg watch to see it.
        let now = unix_time();
        match verifier.revalidate_after_reorg(request) {
            Ok(_) => {
                if let Ok(mut short) = SHORT_SINCE.lock() {
                    short.remove(&request.pool_id);
                }
            }
            Err(
                error @ (BitcoinVerificationError::InsufficientConfirmations
                | BitcoinVerificationError::MissingOrSpentOutpoint),
            ) => {
                let since = SHORT_SINCE
                    .lock()
                    .map(|mut short| *short.entry(request.pool_id).or_insert(now))
                    .unwrap_or(now);
                let grace_end = REORG_GRACE_UNTIL
                    .load(Ordering::Relaxed)
                    .max(since + reorg_grace());
                if now >= grace_end {
                    let _ = registry.halt_pool(
                        request.chain_genesis_hash,
                        request.pool_id,
                        error.reason_code(),
                    );
                } else {
                    eprintln!(
                        "pool {}: its collateral lost confirmations ({}), as after a reorg; paused, not halted, until {grace_end}",
                        encode_hex(&request.pool_id),
                        error.reason_code()
                    );
                }
                return Err(BitcoinVerificationError::ChainChangedDuringVerification);
            }
            Err(error) => return Err(error),
        }
    } else {
        verifier.verify_pool_collateral(request)?;
    }
    Ok(())
}

fn monitor_or_revalidate(
    verifier: &BitcoinCoreQuorumVerifier,
    registry: &SqliteOutpointRegistry,
    request: &PoolCollateralRequest,
) -> Result<(), BitcoinVerificationError> {
    let observations = match verifier.observe_pool_spends(request) {
        Ok(observations) => observations,
        // Not being able to look is not a finding: pause, do not halt.
        Err(error) if error.is_inconclusive() => {
            let _ = registry.pause_pool(
                request.chain_genesis_hash,
                request.pool_id,
                "spend_monitor_unavailable",
            );
            return Err(error);
        }
        Err(error) => {
            let _ = registry.halt_pool(
                request.chain_genesis_hash,
                request.pool_id,
                "spend_monitor_unavailable",
            );
            return Err(error);
        }
    };
    if !observations.is_empty() {
        registry
            .halt_pool(
                request.chain_genesis_hash,
                request.pool_id,
                "collateral_spend_detected",
            )
            .map_err(|_| BitcoinVerificationError::Unavailable)?;
        for observation in &observations {
            registry
                .record_spend_observation(
                    request.chain_genesis_hash,
                    request.pool_id,
                    observation.spent_outpoint,
                    observation.spender.txid,
                    &observation.spender.raw_transaction,
                    observation.spender.block_hash,
                    observation.spender.block_height,
                    observation.spender.confirmations,
                )
                .map_err(|_| BitcoinVerificationError::Unavailable)?;
        }
        return Err(BitcoinVerificationError::PoolHalted);
    }
    verify_or_revalidate(verifier, registry, request)
}

/// Read recent block feerates from both nodes and store the reading for each
/// monitored chain. A failed reading is not stored: the previous one ages
/// until the gauge reports it stale and new orders stop.
fn record_fee_reading(
    verifier: &BitcoinCoreQuorumVerifier,
    store: &SqliteSequencerStore,
    requests: &[PoolCollateralRequest],
) -> Result<(), &'static str> {
    let reading = verifier
        .observe_feerate()
        .map_err(|error| error.reason_code())?;
    let mut chains: Vec<[u8; 32]> = requests
        .iter()
        .map(|request| request.chain_genesis_hash)
        .collect();
    chains.sort_unstable();
    chains.dedup();
    for chain in chains {
        store
            .record_feerate(
                chain,
                reading.feerate_sat_per_vb,
                reading.tip_height,
                unix_time(),
            )
            .map_err(|_| "fee_reading_not_stored")?;
    }
    Ok(())
}

/// Draw judges for newly appealed orders from a block mined after the appeal
/// was seen, and move on every draw whose answer time has passed. Returns
/// (draws opened, steps taken, cases stalled at the key holders).
fn advance_judging(
    verifier: &BitcoinCoreQuorumVerifier,
    store: &SqliteSequencerStore,
    requests: &[PoolCollateralRequest],
) -> Result<(usize, usize, usize), &'static str> {
    let now = unix_time();
    let (stepped, stalled) = store
        .advance_all_due_judging(now)
        .map_err(|_| "judging_not_advanced")?;
    let (tip_height, tip_hash) = verifier.agreed_tip().map_err(|error| error.reason_code())?;
    // The store needs the tip to know how old each note is.
    let _ = store.record_chain_tip(tip_height);
    let mut chains: Vec<[u8; 32]> = requests
        .iter()
        .map(|request| request.chain_genesis_hash)
        .collect();
    chains.sort_unstable();
    chains.dedup();
    let mut opened = 0;
    for chain in chains {
        opened += store
            .open_due_judging(chain, tip_height, tip_hash, now)
            .map_err(|_| "judging_not_opened")?;
    }
    // Decided refunds: put them out for signing, and hold key holders who
    // have not signed one whose time has passed.
    let refunds_opened = store
        .open_due_refund_signing(requests, tip_height, now)
        .map_err(|_| "refund_signing_not_opened")?;
    let refunds_overdue = store
        .advance_all_due_refund_signing(now)
        .map_err(|_| "refund_signing_not_advanced")?;
    if refunds_opened > 0 {
        eprintln!("refunds: {refunds_opened} refund transactions put out for signing");
    }
    if refunds_overdue > 0 {
        eprintln!(
            "refunds: {refunds_overdue} decided refunds are past their signing time without enough signatures"
        );
    }
    Ok((opened, stepped, stalled))
}

/// Broadcast every fully signed refund, and close each order whose refund
/// both nodes show at least [`REFUND_CONFIRMATIONS`] deep. Returns (refunds
/// newly broadcast, orders closed as refunded).
///
/// Once a refund confirms, the pool's registered collateral output is spent.
/// The collateral monitor then halts the pool until its successor output is
/// registered; that is deliberate and is not undone here.
/// Sign a new head for every pool whose record has moved. Returns how many
/// heads were signed.
fn advance_heads(
    verifier: &BitcoinCoreQuorumVerifier,
    store: &SqliteSequencerStore,
    signing_key: &SecretKey,
) -> Result<usize, &'static str> {
    let pools = store
        .pools_with_a_record()
        .map_err(|_| "pools_not_listed")?;
    if pools.is_empty() {
        return Ok(0);
    }
    let (tip_height, _) = verifier.agreed_tip().map_err(|error| error.reason_code())?;
    let now = unix_time();
    let mut signed = 0;
    for pool in pools {
        if store
            .advance_ledger_head(pool, tip_height, now, signing_key)
            .map_err(|_| "ledger_head_not_signed")?
            .is_some()
        {
            signed += 1;
        }
    }
    Ok(signed)
}

/// How long a refund, renewal or provider's release may sit in no block
/// before it is replaced at a higher fee: `ABSL_FEE_BUMP_AFTER_SECS`, an hour
/// by default.
fn signed_txid(signed: &[u8]) -> Option<[u8; 32]> {
    use miniscript::bitcoin::hashes::Hash;
    miniscript::bitcoin::consensus::deserialize::<miniscript::bitcoin::Transaction>(signed)
        .ok()
        .map(|transaction| transaction.compute_txid().to_byte_array())
}

fn refund_bump_after() -> u64 {
    env::var("ABSL_FEE_BUMP_AFTER_SECS")
        .ok()
        .and_then(|text| text.parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .unwrap_or(60 * 60)
}

fn advance_refunds(
    verifier: &BitcoinCoreQuorumVerifier,
    store: &SqliteSequencerStore,
    requests: &[PoolCollateralRequest],
    signing_key: &SecretKey,
) -> Result<(usize, usize), &'static str> {
    let now = unix_time();
    let (mut broadcast, mut paid) = (0, 0);
    for (pool_id, order_id) in store
        .refunds_in_flight()
        .map_err(|_| "refunds_not_listed")?
    {
        // The refund is paid from wherever the order's collateral is now.
        let collateral_pool = store
            .collateral_pool(pool_id)
            .map_err(|_| "collateral_pool_not_read")?;
        let Some(request) = requests
            .iter()
            .find(|request| request.pool_id == collateral_pool)
        else {
            continue;
        };
        let Some(signing) = store
            .refund_signing(pool_id, order_id)
            .map_err(|_| "refund_not_read")?
        else {
            continue;
        };
        let Some(signed) = signing.signed_transaction.as_deref() else {
            continue;
        };
        let replaced = store
            .replaced_refund_txids(pool_id, order_id)
            .map_err(|_| "refund_not_read")?;
        let state = match verifier.broadcast_refund_replacing(request, signed, &replaced) {
            Ok(state) => state,
            Err(error) => {
                eprintln!(
                    "refund for order {} not broadcast: {}",
                    encode_hex(&order_id),
                    error.reason_code()
                );
                continue;
            }
        };
        match state {
            RefundChainState::NotSeen => {}
            RefundChainState::SpentByAnotherTransaction { txid, in_block } => {
                // A refund replaced at a higher fee may confirm after all.
                // Until a block holds it, the replacement goes out instead.
                if replaced.contains(&txid) && !in_block {
                    continue;
                }
                if store
                    .restore_replaced_refund(pool_id, order_id, txid, now)
                    .unwrap_or(false)
                {
                    eprintln!(
                        "refund for order {}: the one it replaced confirmed; that is the refund",
                        encode_hex(&order_id)
                    );
                } else {
                    eprintln!(
                        "refund for order {} cannot confirm: the collateral was spent by another transaction {}; this needs a person",
                        encode_hex(&order_id),
                        encode_hex(&txid.iter().rev().copied().collect::<Vec<_>>())
                    );
                }
            }
            RefundChainState::Seen { confirmations } => {
                // In no block long after it went out: put out the order's
                // refund signed in advance at the next fee level instead.
                if confirmations == 0
                    && signing
                        .broadcast_at
                        .is_some_and(|at| now.saturating_sub(at) >= refund_bump_after())
                {
                    match store.bump_presigned_refund(pool_id, order_id, now) {
                        Ok(Some(bumped)) => {
                            eprintln!(
                                "BUMPED: the refund for order {} was in no block; it is replaced at a higher fee, {} sats, and waits for the key holders' signatures again",
                                encode_hex(&order_id),
                                bumped.miner_fee_sats
                            );
                            continue;
                        }
                        Ok(None) => {}
                        Err(error) => eprintln!(
                            "refund for order {} not replaced: {error}",
                            encode_hex(&order_id)
                        ),
                    }
                }
                if signing.broadcast_at.is_none() {
                    store
                        .record_refund_broadcast(pool_id, order_id, now)
                        .map_err(|_| "refund_broadcast_not_recorded")?;
                    broadcast += 1;
                }
                if store
                    .record_refund_confirmed(
                        pool_id,
                        order_id,
                        signing.txid,
                        confirmations,
                        REFUND_CONFIRMATIONS,
                        now,
                        signing_key,
                    )
                    .map_err(|_| "refund_confirmation_not_recorded")?
                {
                    paid += 1;
                }
            }
        }
    }
    Ok((broadcast, paid))
}

/// The collateral description of a pool's successor: the same provider and
/// committee, holding the given output.
fn successor_request(
    predecessor: &PoolCollateralRequest,
    txid: [u8; 32],
    vout: u32,
) -> Option<PoolCollateralRequest> {
    request_with_outpoints(predecessor, vec![PoolOutPointV1 { txid, vout }])
}

/// The description of a note-held pool's successor after `spend`: every note
/// the spend left, and every output it made at the pool's script.
fn note_successor_request(
    predecessor: &PoolCollateralRequest,
    spend: &[u8],
    pool_script: &[u8],
) -> Option<PoolCollateralRequest> {
    use miniscript::bitcoin::{Transaction, consensus::deserialize, hashes::Hash};
    let spend: Transaction = deserialize(spend).ok()?;
    let txid = spend.compute_txid().to_byte_array();
    let mut outpoints: Vec<PoolOutPointV1> = predecessor
        .outpoints
        .iter()
        .filter(|point| {
            !spend.input.iter().any(|input| {
                input.previous_output.txid.to_byte_array() == point.txid
                    && input.previous_output.vout == point.vout
            })
        })
        .copied()
        .collect();
    for (vout, output) in spend.output.iter().enumerate() {
        if output.script_pubkey.as_bytes() == pool_script {
            outpoints.push(PoolOutPointV1 {
                txid,
                vout: u32::try_from(vout).ok()?,
            });
        }
    }
    request_with_outpoints(predecessor, outpoints)
}

/// The same pool description over another set of outputs.
fn request_with_outpoints(
    predecessor: &PoolCollateralRequest,
    outpoints: Vec<PoolOutPointV1>,
) -> Option<PoolCollateralRequest> {
    let commitment = PoolRegistrationV1::outpoint_set_commitment(&outpoints).ok()?;
    Some(PoolCollateralRequest {
        pool_id: PoolRegistrationV1::derive_pool_id(
            &predecessor.chain_genesis_hash,
            &predecessor.provider_key,
            &predecessor.collateral_policy_hash,
            &commitment,
        ),
        outpoints,
        ..predecessor.clone()
    })
}

/// Add the successor of every pool whose collateral has already moved, so
/// that a restarted daemon watches the output that holds the collateral now.
fn with_recorded_successors(
    store: &SqliteSequencerStore,
    mut requests: Vec<PoolCollateralRequest>,
) -> Vec<PoolCollateralRequest> {
    for succession in store.pool_successions().unwrap_or_default() {
        if requests
            .iter()
            .any(|request| request.pool_id == succession.successor_pool_id)
        {
            continue;
        }
        let successor = requests
            .iter()
            .find(|request| request.pool_id == succession.predecessor_pool_id)
            .and_then(|predecessor| {
                // A note-held pool's successor holds the notes on record.
                match store.pool_notes(succession.successor_pool_id) {
                    Ok(Some(notes)) => {
                        use miniscript::bitcoin::hashes::Hash;
                        request_with_outpoints(
                            predecessor,
                            notes
                                .notes
                                .iter()
                                .map(|note| PoolOutPointV1 {
                                    txid: note.outpoint.txid.to_byte_array(),
                                    vout: note.outpoint.vout,
                                })
                                .collect(),
                        )
                        .filter(|request| request.pool_id == succession.successor_pool_id)
                    }
                    _ => successor_request(
                        predecessor,
                        succession.spending_txid,
                        succession.successor_vout,
                    ),
                }
            });
        if let Some(successor) = successor {
            requests.push(successor);
        }
    }
    requests
}

/// Hand fully signed top-ups to the Bitcoin nodes, and close the ones that
/// are finished with. A top-up the nodes refuse goes back to the provider:
/// its witnesses are dropped so that correct ones can be sent.
fn advance_top_ups(
    verifier: &BitcoinCoreQuorumVerifier,
    store: &SqliteSequencerStore,
    requests: &[PoolCollateralRequest],
) {
    let now = unix_time();
    for (pool_id, signed) in store.top_ups_to_broadcast().unwrap_or_default() {
        let Some(request) = requests.iter().find(|request| request.pool_id == pool_id) else {
            continue;
        };
        match verifier.broadcast_top_up(request, &signed) {
            Ok(RefundChainState::Seen { .. }) => {
                if store.record_top_up_broadcast(pool_id, now).is_ok() {
                    eprintln!("top-up of pool {} broadcast", encode_hex(&pool_id));
                }
            }
            Ok(RefundChainState::NotSeen) => {}
            Ok(RefundChainState::SpentByAnotherTransaction { .. }) => eprintln!(
                "top-up of pool {} cannot be broadcast: the collateral was spent by another transaction",
                encode_hex(&pool_id)
            ),
            // With both nodes answering, an error on sending means the node
            // refused the transaction itself.
            Err(error) if verifier.agreed_tip().is_ok() => {
                let _ = store.reopen_refused_top_up(pool_id);
                eprintln!(
                    "top-up of pool {} was refused by the Bitcoin node ({}); the provider's witnesses were dropped and must be sent again",
                    encode_hex(&pool_id),
                    error.reason_code()
                );
            }
            Err(error) => eprintln!(
                "top-up of pool {} not broadcast: {}",
                encode_hex(&pool_id),
                error.reason_code()
            ),
        }
    }
    match store.close_finished_top_ups(now) {
        Ok(0) | Err(_) => {}
        Ok(closed) => eprintln!("top-ups: {closed} closed"),
    }
    // Renewed notes: hand the signed renewal to the nodes. The successor is
    // registered once it is six blocks deep, like a top-up's.
    for (pool_id, signed) in store.renewals_to_broadcast().unwrap_or_default() {
        let Some(request) = requests.iter().find(|request| request.pool_id == pool_id) else {
            continue;
        };
        let replaced = store
            .replaced_spends(ReplacedSpend::Renewal, pool_id)
            .unwrap_or_default();
        match verifier.broadcast_refund_replacing(request, &signed, &replaced) {
            Ok(RefundChainState::Seen { confirmations }) => {
                let _ = store.record_renewal_broadcast(pool_id, now);
                // In no block long after it went out: the same renewal at a
                // higher fee, signed again by the provider and key holders.
                let Ok(Some(renewal)) = store.note_renewal(pool_id) else {
                    continue;
                };
                if confirmations == 0
                    && renewal
                        .broadcast_at
                        .is_some_and(|at| now.saturating_sub(at) >= refund_bump_after())
                {
                    let observed = store
                        .payout_feerate_sat_per_vb(request.chain_genesis_hash)
                        .unwrap_or(1);
                    let feerate =
                        replacement_feerate(renewal.miner_fee_sats, &signed, observed);
                    if let Ok(Some(bumped)) = store.bump_note_renewal(pool_id, feerate, now) {
                        eprintln!(
                            "BUMPED: the renewal of pool {} was in no block; it is replaced at {feerate} sat/vB, {} sats, and waits for signatures again",
                            encode_hex(&pool_id),
                            bumped.miner_fee_sats
                        );
                    }
                }
            }
            // A renewal it replaced: a block may still take that one, and
            // the successor is registered from whichever it is.
            Ok(_) => {}
            Err(error) => eprintln!(
                "renewal of pool {} not broadcast: {}",
                encode_hex(&pool_id),
                error.reason_code()
            ),
        }
    }
    // A provider leaving: hand its signed release to the nodes and record
    // when it is deep enough.
    for (pool_id, signed) in store.exit_releases_to_broadcast().unwrap_or_default() {
        let head = store.collateral_pool(pool_id).unwrap_or(pool_id);
        let Some(request) = requests.iter().find(|request| request.pool_id == head) else {
            continue;
        };
        let replaced = store
            .replaced_spends(ReplacedSpend::ExitRelease, head)
            .unwrap_or_default();
        let is_move = store.pool_move(pool_id).ok().flatten().is_some();
        let sent = if is_move {
            verifier.broadcast_top_up(request, &signed)
        } else {
            verifier.broadcast_refund_replacing(request, &signed, &replaced)
        };
        // A refusal only when both nodes answer, agree, and the move is not
        // what spends the notes: right after a block the two nodes may be a
        // block apart, and that is no refusal.
        let refused = match &sent {
            Err(
                BitcoinVerificationError::NodeDisagreement
                | BitcoinVerificationError::ChainChangedDuringVerification,
            ) => false,
            Err(_) => {
                let move_txid = signed_txid(&signed);
                verifier.agreed_tip().is_ok()
                    && request.outpoints.iter().all(|outpoint| {
                        verifier
                            .agreed_spending_txid(*outpoint)
                            .is_ok_and(|spender| spender.is_none() || spender != move_txid)
                    })
            }
            Ok(_) => false,
        };
        if is_move && refused {
            let _ = store.reopen_refused_move(pool_id);
            eprintln!(
                "the move of pool {} was refused by the Bitcoin node; the provider's witnesses were dropped and must be sent again",
                encode_hex(&pool_id)
            );
            continue;
        }
        let state = match sent {
            // A release it replaced is in a block: that one counts.
            Ok(RefundChainState::SpentByAnotherTransaction {
                txid,
                in_block: true,
            }) if replaced.contains(&txid) => request
                .outpoints
                .first()
                .map(|outpoint| verifier.spend_chain_state(request, *outpoint, txid))
                .unwrap_or(Ok(RefundChainState::NotSeen)),
            other => other,
        };
        match state {
            Ok(RefundChainState::Seen { confirmations }) => {
                if let Ok(true) =
                    store.record_exit_release(pool_id, confirmations, REFUND_CONFIRMATIONS, now)
                {
                    eprintln!(
                        "pool {}: the provider has left; its notes are released",
                        encode_hex(&pool_id)
                    );
                    continue;
                }
                let Ok(Some(status)) = store.exit_status(pool_id) else {
                    continue;
                };
                let Some(release) = status.release else {
                    continue;
                };
                if confirmations == 0
                    && Some(release.txid) == signed_txid(&signed)
                    && release
                        .broadcast_at
                        .is_some_and(|at| now.saturating_sub(at) >= refund_bump_after())
                {
                    let observed = store
                        .payout_feerate_sat_per_vb(request.chain_genesis_hash)
                        .unwrap_or(1);
                    let feerate =
                        replacement_feerate(release.miner_fee_sats, &signed, observed);
                    if let Ok(Some(_)) = store.bump_exit_release(pool_id, feerate, now) {
                        eprintln!(
                            "BUMPED: the release of pool {} was in no block; it is replaced at {feerate} sat/vB and waits for signatures again",
                            encode_hex(&pool_id)
                        );
                    }
                }
            }
            Ok(_) => {}
            Err(error) => eprintln!(
                "exit release of pool {} not broadcast: {}",
                encode_hex(&pool_id),
                error.reason_code()
            ),
        }
    }
}

/// Register the successor of every pool whose collateral was spent by a paid
/// refund or by a top-up that both nodes show at least
/// [`REFUND_CONFIRMATIONS`] deep. Returns the new pools' collateral
/// descriptions, for the monitor to watch from now on.
fn advance_successions(
    verifier: &BitcoinCoreQuorumVerifier,
    store: &SqliteSequencerStore,
    requests: &[PoolCollateralRequest],
    signing_key: &SecretKey,
) -> Vec<PoolCollateralRequest> {
    let now = unix_time();
    let mut added = Vec::new();
    for request in requests {
        if request.state != CollateralState::C {
            continue;
        }
        // Only the pool that holds the collateral now can be succeeded.
        match store.collateral_pool(request.pool_id) {
            Ok(head) if head == request.pool_id => {}
            _ => continue,
        }
        let Ok(observations) = verifier.observe_pool_spends(request) else {
            continue;
        };
        let Some(observation) = observations.first() else {
            continue;
        };
        if observation.spender.confirmations < REFUND_CONFIRMATIONS {
            continue;
        }
        let Ok(Some(status)) = store.pool_status(request.pool_id, now) else {
            continue;
        };
        // A pool held as notes: the successor keeps the notes the spend left
        // and gains every output it made at the pool's script.
        if let Ok(Some(notes)) = store.pool_notes(request.pool_id) {
            let Some(successor) = note_successor_request(
                request,
                &observation.spender.raw_transaction,
                &notes.script_pubkey,
            ) else {
                continue;
            };
            for reason in [
                SuccessionReason::RefundPaid,
                SuccessionReason::TopUp,
                SuccessionReason::Renewal,
            ] {
                match store.register_successor_pool(
                    request.pool_id,
                    &successor,
                    &observation.spender.raw_transaction,
                    reason,
                    status.fee_reserve_sats,
                    now,
                    verifier,
                    signing_key,
                ) {
                    Ok(_) => {
                        eprintln!(
                            "pool {} succeeded by pool {} after a {}",
                            encode_hex(&request.pool_id),
                            encode_hex(&successor.pool_id),
                            match reason {
                                SuccessionReason::RefundPaid => "paid refund",
                                SuccessionReason::TopUp => "top-up",
                                SuccessionReason::Renewal => "renewal of its notes",
                            }
                        );
                        added.push(successor);
                        break;
                    }
                    Err(SequencerStoreError::InvalidSuccession) => {}
                    Err(error) => {
                        eprintln!(
                            "successor of pool {} not registered: {error}",
                            encode_hex(&request.pool_id)
                        );
                        break;
                    }
                }
            }
            continue;
        }
        // A paid refund leaves the collateral in its last output; a top-up
        // puts it in its first.
        let last_vout = observation
            .successor_candidates
            .iter()
            .map(|candidate| candidate.outpoint.vout)
            .max();
        let attempts = [
            (SuccessionReason::RefundPaid, last_vout),
            (SuccessionReason::TopUp, Some(0)),
        ];
        for (reason, vout) in attempts {
            let Some(candidate) = observation.successor_candidates.iter().find(|candidate| {
                candidate.state == CollateralState::C && Some(candidate.outpoint.vout) == vout
            }) else {
                continue;
            };
            let Some(successor) =
                successor_request(request, candidate.outpoint.txid, candidate.outpoint.vout)
            else {
                continue;
            };
            match store.register_successor_pool(
                request.pool_id,
                &successor,
                &observation.spender.raw_transaction,
                reason,
                status
                    .fee_reserve_sats
                    .min(candidate.value_sats.saturating_sub(1)),
                now,
                verifier,
                signing_key,
            ) {
                Ok(_) => {
                    eprintln!(
                        "pool {} succeeded by pool {} after a {}",
                        encode_hex(&request.pool_id),
                        encode_hex(&successor.pool_id),
                        match reason {
                            SuccessionReason::RefundPaid => "paid refund",
                            SuccessionReason::TopUp => "top-up",
                            SuccessionReason::Renewal => "renewal of its notes",
                        }
                    );
                    added.push(successor);
                    break;
                }
                Err(SequencerStoreError::InvalidSuccession) => {}
                Err(error) => {
                    eprintln!(
                        "successor of pool {} not registered: {error}",
                        encode_hex(&request.pool_id)
                    );
                    break;
                }
            }
        }
    }
    added
}

async fn revalidation_worker(
    verifier: Arc<BitcoinCoreQuorumVerifier>,
    registry: Arc<SqliteOutpointRegistry>,
    store: Arc<SqliteSequencerStore>,
    requests: Vec<PoolCollateralRequest>,
    newly_registered: Arc<Mutex<Vec<PoolCollateralRequest>>>,
    watched: Arc<Mutex<Vec<PoolCollateralRequest>>>,
    interval: Duration,
    signing_key: Arc<SecretKey>,
) {
    let mut requests = with_recorded_successors(&store, requests);
    let mut reminded: std::collections::HashMap<[u8; 32], u64> = std::collections::HashMap::new();
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let seen_blocks = Arc::new(Mutex::new(SeenBlocks::new()));
    loop {
        ticker.tick().await;
        LAST_MONITOR_RUN.store(unix_time(), Ordering::Relaxed);
        {
            let verifier = verifier.clone();
            let store = store.clone();
            let seen_blocks = seen_blocks.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(mut seen) = seen_blocks.lock() {
                    watch_for_reorg(&verifier, &store, &mut seen);
                }
            })
            .await;
        }
        // A standby may have taken a pool over while this service was
        // silent; its key holders' confirmations say so.
        {
            let store = store.clone();
            let pools: Vec<[u8; 32]> = requests.iter().map(|request| request.pool_id).collect();
            let _ =
                tokio::task::spawn_blocking(move || standby::learn_takeovers(&store, &pools)).await;
        }
        // A pool handed to another sequencer key is that sequencer's to
        // watch now.
        if let Ok(moved) = store.handed_over_pools() {
            requests.retain(|request| !moved.contains(&request.pool_id));
        }
        // Pools the operator registered since the last run are watched from
        // this run on.
        if let Ok(mut added) = newly_registered.lock() {
            for request in added.drain(..) {
                if !requests
                    .iter()
                    .any(|known| known.pool_id == request.pool_id)
                {
                    eprintln!(
                        "collateral monitor now watches pool {}",
                        encode_hex(&request.pool_id)
                    );
                    requests.push(request);
                }
            }
        }
        if !requests.is_empty() {
            let verifier_for_fees = verifier.clone();
            let store_for_fees = store.clone();
            let requests_for_fees = requests.clone();
            match tokio::task::spawn_blocking(move || {
                record_fee_reading(&verifier_for_fees, &store_for_fees, &requests_for_fees)
            })
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(reason)) => eprintln!("fee gauge reading failed: {reason}"),
                Err(_) => eprintln!("fee gauge reading task failed"),
            }
        }
        if !requests.is_empty() {
            let verifier_for_judging = verifier.clone();
            let store_for_judging = store.clone();
            let requests_for_judging = requests.clone();
            match tokio::task::spawn_blocking(move || {
                advance_judging(
                    &verifier_for_judging,
                    &store_for_judging,
                    &requests_for_judging,
                )
            })
            .await
            {
                Ok(Ok((opened, stepped, stalled))) => {
                    if opened + stepped > 0 {
                        eprintln!(
                            "judging: {opened} draws opened, {stepped} moved to the next step"
                        );
                    }
                    if stalled > 0 {
                        eprintln!(
                            "judging: {stalled} appealed orders have no answer from the pool's key holders and need escalation"
                        );
                    }
                }
                Ok(Err(reason)) => eprintln!("judging tick failed: {reason}"),
                Err(_) => eprintln!("judging tick task failed"),
            }
        }
        if !requests.is_empty() {
            let verifier_for_refunds = verifier.clone();
            let store_for_refunds = store.clone();
            let requests_for_refunds = requests.clone();
            let key_for_refunds = signing_key.clone();
            match tokio::task::spawn_blocking(move || {
                advance_refunds(
                    &verifier_for_refunds,
                    &store_for_refunds,
                    &requests_for_refunds,
                    &key_for_refunds,
                )
            })
            .await
            {
                Ok(Ok((broadcast, paid))) => {
                    if broadcast > 0 {
                        eprintln!("refunds: {broadcast} refund transactions broadcast");
                    }
                    if paid > 0 {
                        eprintln!("refunds: {paid} orders closed after their refund confirmed");
                    }
                }
                Ok(Err(reason)) => eprintln!("refund tick failed: {reason}"),
                Err(_) => eprintln!("refund tick task failed"),
            }
        }
        {
            // After the judging and refund runs, so a judge list fixed this
            // turn is in a head signed at the same height.
            let verifier_for_heads = verifier.clone();
            let store_for_heads = store.clone();
            let key_for_heads = signing_key.clone();
            match tokio::task::spawn_blocking(move || {
                advance_heads(&verifier_for_heads, &store_for_heads, &key_for_heads)
            })
            .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(reason)) => eprintln!("ledger head tick failed: {reason}"),
                Err(_) => eprintln!("ledger head tick task failed"),
            }
        }
        if !requests.is_empty() {
            let verifier_for_successions = verifier.clone();
            let store_for_successions = store.clone();
            let requests_for_successions = requests.clone();
            let key_for_successions = signing_key.clone();
            if let Ok(added) = tokio::task::spawn_blocking(move || {
                advance_successions(
                    &verifier_for_successions,
                    &store_for_successions,
                    &requests_for_successions,
                    &key_for_successions,
                )
            })
            .await
            {
                requests.extend(added);
            }
        }
        if !requests.is_empty() {
            let verifier_for_top_ups = verifier.clone();
            let store_for_top_ups = store.clone();
            let requests_for_top_ups = requests.clone();
            if tokio::task::spawn_blocking(move || {
                advance_top_ups(
                    &verifier_for_top_ups,
                    &store_for_top_ups,
                    &requests_for_top_ups,
                );
            })
            .await
            .is_err()
            {
                eprintln!("top-up tick task failed");
            }
        }
        remind_renewals(&store, &requests, &mut reminded, unix_time());
        if let Ok(mut known) = watched.lock() {
            known.clone_from(&requests);
        }
        for request in &requests {
            // A pool whose collateral has moved on is retired: its output is
            // spent for good and its successor is watched instead.
            if store
                .collateral_pool(request.pool_id)
                .is_ok_and(|head| head != request.pool_id)
            {
                continue;
            }
            let verifier = verifier.clone();
            let registry_for_task = registry.clone();
            let request_to_check = request.clone();
            let result = tokio::task::spawn_blocking(move || {
                monitor_or_revalidate(&verifier, &registry_for_task, &request_to_check)
            })
            .await;
            match result {
                Ok(Ok(())) => eprintln!(
                    "periodic Signet collateral revalidation passed for pool {}",
                    encode_hex(&request.pool_id)
                ),
                Ok(Err(error)) if error.is_inconclusive() => eprintln!(
                    "periodic Signet collateral check could not be completed for pool {}: {}; new orders are paused until the next clean check",
                    encode_hex(&request.pool_id),
                    error.reason_code()
                ),
                Ok(Err(error)) => eprintln!(
                    "periodic Signet collateral revalidation failed for pool {}: {}; pool remains fail-closed",
                    encode_hex(&request.pool_id),
                    error.reason_code()
                ),
                Err(_) => {
                    let _ = registry.halt_pool(
                        request.chain_genesis_hash,
                        request.pool_id,
                        "revalidation_task_failed",
                    );
                    eprintln!(
                        "periodic Signet collateral revalidation task failed for pool {}; pool remains fail-closed",
                        encode_hex(&request.pool_id)
                    );
                }
            }
        }
    }
}

/// All sequencer routes. Public reads (blocks, events, head) need no
/// credentials. Writes are authenticated by the signed records they carry.
/// The private relay read needs a signed [`RELAY_ACCESS_HEADER`].
pub fn router(state: AppState) -> Router {
    Router::new()
        .route(
            "/healthz",
            get(|| async {
                Json(json!({"ok": true, "service": "absl-sequencerd", "production_ready": false}))
            }),
        )
        .route("/v1/pools", post(register_pool))
        .route("/v1/sequencer", get(sequencer_status))
        .route("/v1/pools/{pool_id}/standbys", get(standby::pool_standbys))
        .route("/v1/pools/{pool_id}/takeover", get(standby::pool_takeover))
        .route("/v1/pools/{pool_id}/carry", get(standby::pool_carry))
        .route("/v1/takeovers", get(standby::open_takeovers))
        .route(
            "/v1/takeovers/{pool_id}/confirmations",
            post(standby::confirm_takeover),
        )
        .route("/v1/faults", post(report_fault))
        .route(
            "/v1/pools/{pool_id}/handover",
            get(pool_handover)
                .post(hand_over_pool)
                .layer(DefaultBodyLimit::max(32 * 1024)),
        )
        // A pool taken over from a frozen key brings its key holders'
        // approvals and the proof; nine of each fit in 32 KiB.
        .route(
            OPERATOR_REGISTER_POOL_ROUTE,
            post(operator_register_pool).layer(DefaultBodyLimit::max(32 * 1024)),
        )
        .route("/v1/payers", post(register_payer))
        .route("/v1/providers", post(admit_provider))
        .route(
            "/v1/providers/{provider_key}/rails",
            get(provider_rails).post(publish_provider_rails),
        )
        .route("/v1/pools/{pool_id}/committee", get(pool_committee))
        .route("/v1/pools/{pool_id}/registration", get(pool_registration))
        .route(
            "/v1/pools/{pool_id}/top-up",
            get(pool_top_up).post(request_top_up),
        )
        .route(
            "/v1/pools/{pool_id}/exit",
            get(pool_exit).post(request_exit),
        )
        .route("/v1/pools/{pool_id}/exit/release", post(open_exit_release))
        .route("/v1/pools/{pool_id}/exit/move", post(open_pool_move))
        .route(
            "/v1/pools/{pool_id}/exit/move/witnesses",
            post(submit_move_witnesses),
        )
        .route(
            "/v1/pools/{pool_id}/renewal",
            get(pool_renewal).post(request_renewal),
        )
        .route(
            "/v1/pools/{pool_id}/renewal/signatures",
            post(submit_renewal_signatures),
        )
        .route(
            "/v1/pools/{pool_id}/exit/signatures",
            post(submit_exit_signatures),
        )
        .route(
            "/v1/pools/{pool_id}/top-up/signatures",
            post(submit_top_up_signature),
        )
        .route(
            "/v1/pools/{pool_id}/top-up/witnesses",
            post(submit_top_up_witnesses),
        )
        .route(
            "/v1/pools/{pool_id}/orders/{order_id}/judging",
            get(order_judging),
        )
        .route(
            "/v1/pools/{pool_id}/orders/{order_id}/payment-proof",
            get(order_payment_proof).post(submit_payment_proof),
        )
        .route(
            "/v1/pools/{pool_id}/orders/{order_id}/notes",
            get(order_notes),
        )
        .route(
            "/v1/pools/{pool_id}/orders/{order_id}/refund-presign/levels",
            post(refund_presign_levels),
        )
        .route(
            "/v1/pools/{pool_id}/orders/{order_id}/refund-presign",
            post(submit_refund_presign),
        )
        .route(
            "/v1/pools/{pool_id}/orders/{order_id}/evidence",
            get(order_evidence).post(submit_evidence),
        )
        .route(
            "/v1/pools/{pool_id}/orders/{order_id}/evidence/delay",
            post(submit_statement_delay),
        )
        .route(
            "/v1/pools/{pool_id}/orders/{order_id}/judging/candidates",
            get(order_judging_candidates),
        )
        .route(
            "/v1/pools/{pool_id}/orders/{order_id}/judging/votes",
            post(submit_judge_vote),
        )
        .route(
            "/v1/pools/{pool_id}/orders/{order_id}/refund-destination",
            post(record_refund_destination),
        )
        .route(
            "/v1/pools/{pool_id}/orders/{order_id}/refund",
            get(order_refund),
        )
        .route(
            "/v1/pools/{pool_id}/orders/{order_id}/refund/signatures",
            post(submit_refund_signature),
        )
        .route("/v1/payers/{payer_key}", get(payer_status))
        .route("/v1/intents", post(submit_intent))
        .route(
            "/v1/pools/{pool_id}/orders/{order_id}/actions",
            post(submit_order_action),
        )
        .route(
            "/v1/pools/{pool_id}/orders/{order_id}/relay",
            get(relayed_order),
        )
        .route(
            "/v1/pools/{pool_id}/orders/{order_id}/package",
            post(deliver_order_package),
        )
        .route(
            "/v1/pools/{pool_id}/orders/{order_id}/offer-acceptance",
            post(accept_order_offer),
        )
        .route("/v1/pools/{pool_id}/status", get(pool_status))
        .route("/v1/pools/{pool_id}/payer-blocks", post(set_payer_block))
        .route(
            "/v1/pools/{pool_id}/payer-blocks/{payer_key}",
            get(payer_block),
        )
        .route("/v1/pools/{pool_id}/events", get(pool_events))
        .route("/v1/pools/{pool_id}/head", get(pool_head))
        .route("/v1/pools/{pool_id}/head/signed", get(pool_signed_head))
        .route(
            "/v1/pools/{pool_id}/head/countersignatures",
            post(submit_head_countersignature),
        )
        .route("/v1/pools/{pool_id}/blocks/{sequence}", get(get_block))
        .route(
            "/v1/pools/{pool_id}/blocks/{sequence}/signatures",
            get(cosign::block_signatures),
        )
        .route("/v1/pools/{pool_id}/proposal", get(cosign::pool_proposal))
        .route(
            "/v1/pools/{pool_id}/proposal/signatures",
            post(cosign::add_proposal_signature),
        )
        .route("/v1/pools/{pool_id}/waiting", get(cosign::waiting_orders))
        .route(
            "/v1/pools/{pool_id}/orders/{order_id}/block",
            get(order_block),
        )
        .layer(DefaultBodyLimit::max(8 * 1024))
        .with_state(state)
}

async fn register_pool(
    State(state): State<AppState>,
    Json(body): Json<HexBody>,
) -> Result<impl IntoResponse, ApiError> {
    let bytes = decode_hex(&body.record_hex).map_err(|_| bad_request())?;
    let registration = SignedPoolRegistrationV1::decode(&bytes).map_err(|_| bad_request())?;
    state
        .store
        .register_pool(registration)
        .map_err(map_store_error)?;
    Ok((StatusCode::CREATED, Json(json!({"registered": true}))))
}

/// Operator command: check a pool's seats, verify its collateral on both
/// nodes, sign its registration with the sequencer key, and start watching
/// it. The request must be signed with the sequencer key, so only the
/// operator can make the sequencer sign.
async fn operator_register_pool(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    let operator = state.operator.clone().ok_or_else(|| {
        ApiError {
            code: StatusCode::SERVICE_UNAVAILABLE,
            message: "this service has no Bitcoin nodes attached",
        }
        .into_response()
    })?;
    let unauthorized = || {
        ApiError {
            code: StatusCode::UNAUTHORIZED,
            message: "the request is not signed by the sequencer key, or its time is too far off",
        }
        .into_response()
    };
    let malformed = |_| bad_request().into_response();
    let issued_at = headers
        .get(OPERATOR_TIME_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(unauthorized)?;
    let signature = headers
        .get(OPERATOR_SIGNATURE_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| decode_fixed::<64>(value).ok())
        .ok_or_else(unauthorized)?;
    if !verify_operator_request(
        OPERATOR_REGISTER_POOL_ROUTE,
        issued_at,
        &body,
        &signature,
        &state.store.sequencer_key(),
        unix_time(),
    ) {
        return Err(unauthorized());
    }
    let parsed: RegisterPoolBody = serde_json::from_slice(&body).map_err(malformed)?;
    let entry: CollateralPoolFile =
        serde_json::from_value(parsed.pool.clone()).map_err(|_| bad_request().into_response())?;
    let standbys =
        standby::parse_standbys(&entry.standbys).map_err(|_| bad_request().into_response())?;
    let (request, seats) = parse_pool_entry(entry).map_err(|_| bad_request().into_response())?;
    let handover = match &parsed.handover {
        Some(body) => Some(body.parse().ok_or_else(|| bad_request().into_response())?),
        None => None,
    };
    let store = state.store.clone();
    let signing_key = state.signing_key.clone();
    let verifier = operator.verifier.clone();
    let task_request = request.clone();
    let registration = tokio::task::spawn_blocking(move || {
        // Left out, the order limit is the most the rules allow.
        let cap = match parsed.aggregate_cap_sats {
            Some(cap) => cap,
            None => {
                // Who holds the keys is settled before any Bitcoin lookup.
                store.record_committee_seats(&task_request, &seats, unix_time())?;
                let collateral = if handover.is_some() {
                    verifier.verify_successor_collateral(&task_request)
                } else {
                    verifier.verify_pool_collateral(&task_request)
                }
                .map_err(SequencerStoreError::BitcoinVerification)?
                .collateral_sats;
                collateral
                    .checked_sub(parsed.fee_reserve_sats)
                    .ok_or(SequencerStoreError::CollateralNotVerified)?
                    / 2
            }
        };
        match &handover {
            Some((fault, approvals)) => store
                .take_over_pool(
                    &task_request,
                    parsed.fee_reserve_sats,
                    cap,
                    &seats,
                    fault,
                    approvals,
                    unix_time(),
                    verifier.as_ref(),
                    &signing_key,
                )
                .map(|(registration, _)| registration),
            None => store.verify_and_register_pool(
                &task_request,
                parsed.fee_reserve_sats,
                cap,
                1,
                [0; 32],
                &seats,
                unix_time(),
                verifier.as_ref(),
                &signing_key,
            ),
        }
    })
    .await
    .map_err(|_| {
        ApiError {
            code: StatusCode::INTERNAL_SERVER_ERROR,
            message: "registration task failed",
        }
        .into_response()
    })?
    // The caller is the operator, so the refusal is given in full.
    .map_err(|error| {
        let reason = match &error {
            SequencerStoreError::BitcoinVerification(found) => {
                format!("Bitcoin collateral check: {}", found.reason_code())
            }
            other => other.to_string(),
        };
        (StatusCode::CONFLICT, Json(json!({"error": reason}))).into_response()
    })?;
    if !standbys.is_empty() {
        if let Err(error) = state.store.record_standbys(request.pool_id, &standbys) {
            eprintln!(
                "pool {} is registered, but its standbys were refused: {error}",
                encode_hex(&request.pool_id)
            );
        }
    }
    // Notes moved here from another pool of the same provider: link them.
    if let Some(first) = request.outpoints.first() {
        if let Ok(Some(old)) = state.store.link_moved_pool(request.pool_id, first.txid) {
            eprintln!(
                "pool {} holds the notes moved from pool {}",
                encode_hex(&request.pool_id),
                encode_hex(&old)
            );
        }
    }
    if let Ok(mut added) = operator.newly_registered.lock() {
        added.push(request.clone());
    }
    let saved = match append_pool_to_file(&operator.pools_file, &parsed.pool) {
        Ok(()) => true,
        Err(reason) => {
            eprintln!(
                "pool {} is registered and watched, but could not be saved to the pools file: {reason}; add it by hand or it will not be watched after a restart",
                encode_hex(&request.pool_id)
            );
            false
        }
    };
    eprintln!(
        "operator registered pool {} with {} sats of collateral",
        encode_hex(&request.pool_id),
        registration.record.collateral_sats
    );
    let encoded = registration.encode().map_err(|_| {
        ApiError {
            code: StatusCode::INTERNAL_SERVER_ERROR,
            message: "could not encode the registration",
        }
        .into_response()
    })?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "registered": true,
            "pool_id": encode_hex(&request.pool_id),
            "collateral_sats": registration.record.collateral_sats,
            "fee_reserve_sats": registration.record.fee_reserve_sats,
            "aggregate_cap_sats": registration.record.aggregate_cap_sats,
            "saved_to_pools_file": saved,
            "signed_pool_registration_hex": encode_hex(&encoded),
        })),
    )
        .into_response())
}

/// Import a payer registration. The record must already carry this
/// sequencer's admission signature, so the endpoint cannot admit anyone by
/// itself; the operator signs registrations offline after its own checks.
async fn register_payer(
    State(state): State<AppState>,
    Json(body): Json<HexBody>,
) -> Result<impl IntoResponse, ApiError> {
    let bytes = decode_hex(&body.record_hex).map_err(|_| bad_request())?;
    let registration = SignedPayerRegistrationV1::decode(&bytes).map_err(|_| bad_request())?;
    state
        .store
        .register_payer(&registration, unix_time())
        .map_err(map_store_error)?;
    Ok((StatusCode::CREATED, Json(json!({"registered": true}))))
}

/// Import a provider admission. Like a payer registration, it must already
/// carry this sequencer's registrar signature.
async fn admit_provider(
    State(state): State<AppState>,
    Json(body): Json<HexBody>,
) -> Result<impl IntoResponse, ApiError> {
    let bytes = decode_hex(&body.record_hex).map_err(|_| bad_request())?;
    let admission = SignedProviderAdmissionV1::decode(&bytes).map_err(|_| bad_request())?;
    state
        .store
        .admit_provider(&admission, unix_time())
        .map_err(map_store_error)?;
    Ok((StatusCode::CREATED, Json(json!({"admitted": true}))))
}

fn rails_json(list: &SignedProviderRailsV1) -> Result<serde_json::Value, ApiError> {
    let record = &list.record;
    let rails = record
        .rails
        .iter()
        .map(|rail| {
            Ok(json!({
                "name": rail.name,
                "rail_id": encode_hex(&rail.rail_id().map_err(|_| bad_request())?),
                "currency": String::from_utf8_lossy(&rail.currency),
                "proof": rail.proof.name(),
            }))
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    Ok(json!({
        "provider_key": encode_hex(&record.provider_key),
        "sequence": record.sequence,
        "issued_at": record.issued_at,
        "rails": rails,
        "record_hex": encode_hex(&list.encode().map_err(|_| bad_request())?),
    }))
}

/// Public: the rails a provider pays out on, each with the proof it will
/// show the judges if a payout is disputed.
async fn provider_rails(
    State(state): State<AppState>,
    Path(provider_hex): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let provider = decode_fixed::<32>(&provider_hex).map_err(|_| bad_request())?;
    let list = state
        .store
        .provider_rails(provider)
        .map_err(map_store_error)?
        .ok_or(ApiError {
            code: StatusCode::NOT_FOUND,
            message: "this provider has published no rails",
        })?;
    Ok(Json(rails_json(&list)?))
}

/// A provider publishes its rails list. The provider's signature on the
/// list is the proof; it must be for the provider named in the path.
async fn publish_provider_rails(
    State(state): State<AppState>,
    Path(provider_hex): Path<String>,
    Json(body): Json<HexBody>,
) -> Result<impl IntoResponse, ApiError> {
    let provider = decode_fixed::<32>(&provider_hex).map_err(|()| bad_request())?;
    let bytes = decode_hex(&body.record_hex).map_err(|_| bad_request())?;
    let list = SignedProviderRailsV1::decode(&bytes).map_err(|_| bad_request())?;
    if list.record.provider_key != provider {
        return Err(bad_request());
    }
    let stored = state
        .store
        .publish_provider_rails(&list, unix_time())
        .map_err(map_store_error)?;
    let code = if stored {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((code, Json(rails_json(&list)?)))
}

/// Public: who holds the keys to a pool's collateral.
async fn pool_committee(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|_| bad_request())?;
    let seats = state
        .store
        .committee_seats(pool_id)
        .map_err(map_store_error)?;
    let seats: Vec<_> = seats
        .iter()
        .map(|seat| {
            json!({
                "record_hex": seat.encode().map(|bytes| encode_hex(&bytes)).unwrap_or_default(),
                "committee_key": encode_hex(&seat.record.committee_key),
                "operator_key": encode_hex(&seat.record.operator_key),
                "class": match seat.record.class {
                    SeatHolderClass::Provider => "provider",
                    SeatHolderClass::Wallet => "wallet",
                },
            })
        })
        .collect();
    Ok(Json(json!({"pool_id": pool_hex, "seats": seats})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TopUpInputBody {
    /// Transaction id as Bitcoin Core prints it.
    txid: String,
    vout: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TopUpRequestBody {
    inputs: Vec<TopUpInputBody>,
    /// Left out, the pool is topped up to its stage's size.
    #[serde(default)]
    new_collateral_sats: Option<u64>,
    /// Where what is left of the provider's inputs goes.
    #[serde(default)]
    change_script_pubkey_hex: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TopUpWitnessBody {
    index: u32,
    witness: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TopUpWitnessesBody {
    inputs: Vec<TopUpWitnessBody>,
}

fn top_up_json(top_up: &absl_adapters::sequencer::TopUpSigning) -> serde_json::Value {
    json!({
        "pool_id": encode_hex(&top_up.pool_id),
        "txid": encode_hex(&top_up.txid.iter().rev().copied().collect::<Vec<_>>()),
        "raw_transaction_hex": encode_hex(&top_up.raw_transaction),
        "sighash": encode_hex(&top_up.sighash),
        "collateral_sats": top_up.collateral_sats,
        "new_collateral_sats": top_up.new_collateral_sats,
        "miner_fee_sats": top_up.miner_fee_sats,
        "provider_inputs": top_up.provider_inputs,
        "signatures_needed": top_up.signatures_needed,
        "signatures": top_up
            .signatures
            .iter()
            .map(|(key, signature)| {
                json!({"committee_key": encode_hex(key), "signature": encode_hex(signature)})
            })
            .collect::<Vec<_>>(),
        "provider_witnesses_held": top_up.witnesses_held,
        "prevouts": top_up
            .prevouts
            .iter()
            .map(|(value, script)| json!({"value_sats": value, "script_pubkey_hex": encode_hex(script)}))
            .collect::<Vec<_>>(),
        "opened_at": top_up.opened_at,
        "sign_by": top_up.deadline,
        "signed_transaction_hex": top_up.signed_transaction.as_deref().map(encode_hex),
        "broadcast_at": top_up.broadcast_at,
        "closed": top_up.closed,
    })
}

/// Check that a request to `route` is signed by the pool's provider key.
fn provider_signed(
    state: &AppState,
    pool_id: [u8; 32],
    route: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(), ApiError> {
    let unauthorized = ApiError {
        code: StatusCode::UNAUTHORIZED,
        message: "the request is not signed by the pool's provider key, or its time is too far off",
    };
    let registration = state
        .store
        .pool_registration(pool_id)
        .map_err(map_store_error)?
        .ok_or(ApiError {
            code: StatusCode::NOT_FOUND,
            message: "unknown pool",
        })?;
    let issued_at = headers
        .get(OPERATOR_TIME_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    let signature = headers
        .get(OPERATOR_SIGNATURE_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| decode_fixed::<64>(value).ok());
    match (issued_at, signature) {
        (Some(issued_at), Some(signature))
            if verify_operator_request(
                route,
                issued_at,
                body,
                &signature,
                &registration.record.provider_key,
                unix_time(),
            ) =>
        {
            Ok(())
        }
        _ => Err(unauthorized),
    }
}

/// The provider asks to top its pool up. It names its own coins to add; the
/// service looks them up on both nodes, sets the miner fee from the fee
/// reading, builds the transaction and puts it out for signing. The request
/// is signed with the pool's provider key.
fn exit_json(status: &ExitStatus) -> serde_json::Value {
    json!({
        "pool_id": encode_hex(&status.pool_id),
        "requested_at": status.requested_at,
        "release_after": status.release_after,
        "release": status.release.as_ref().map(|release| json!({
            "raw_transaction_hex": encode_hex(&release.raw_transaction),
            "txid": encode_hex(&release.txid.iter().rev().copied().collect::<Vec<_>>()),
            "sighashes": release.sighashes.iter().map(|sighash| encode_hex(sighash)).collect::<Vec<_>>(),
            "released_sats": release.released_sats,
            "miner_fee_sats": release.miner_fee_sats,
            "signatures_needed": release.signatures_needed,
            "provider_signed": release.provider_signed,
            "signers": release.signers.iter().map(|key| encode_hex(key)).collect::<Vec<_>>(),
            "complete": release.complete,
            "signed_transaction_hex": release.signed_transaction.as_deref().map(encode_hex),
            "broadcast_at": release.broadcast_at,
            "released_at": release.released_at,
        })),
    })
}

fn exit_with_move_json(store: &SqliteSequencerStore, status: &ExitStatus) -> serde_json::Value {
    let mut answer = exit_json(status);
    if let Ok(Some(found)) = store.pool_move(status.pool_id) {
        answer["move"] = json!({
            "txid": encode_hex(&found.txid.iter().rev().copied().collect::<Vec<_>>()),
            "target_script_pubkey_hex": encode_hex(&found.target.script_pubkey),
            "target_key_holders": found.target.key_holders,
            "target_note_sats": found.target.note_sats,
            "note_inputs": found.note_inputs,
            "provider_inputs": found.provider_inputs,
            "witnesses_held": found.witnesses_held,
            "prevouts": found.prevouts.iter().map(|(value, script)| json!({
                "value_sats": value,
                "script_pubkey_hex": encode_hex(script),
            })).collect::<Vec<_>>(),
            "new_pool_id": found.new_pool_id.map(|id| encode_hex(&id)),
        });
    }
    answer
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PoolMoveBody {
    /// The new key holders' collateral script.
    target_script_pubkey_hex: String,
    /// 3, 5 or 9.
    target_key_holders: usize,
    /// The provider's coins that pay the fee and any top-up.
    inputs: Vec<TopUpInputBody>,
    #[serde(default)]
    change_script_pubkey_hex: Option<String>,
}

/// The provider asks to move its notes to new key holders, or to a bigger
/// stage, once the exit window has passed and nothing is open. Signed with
/// the provider key. The new notes are each one twentieth of the new
/// stage's size.
async fn open_pool_move(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    use absl_adapters::sequencer::{
        CommitteeStage, MoveTarget, TopUpFunding, WORKING_REFUND_MINIMUM_OUTPUT_SATS,
    };
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request().into_response())?;
    provider_signed(
        &state,
        pool_id,
        &format!("/v1/pools/{pool_hex}/exit/move"),
        &headers,
        &body,
    )
    .map_err(IntoResponse::into_response)?;
    let operator = state.operator.clone().ok_or_else(|| {
        ApiError {
            code: StatusCode::SERVICE_UNAVAILABLE,
            message: "this service has no Bitcoin nodes attached",
        }
        .into_response()
    })?;
    let parsed: PoolMoveBody =
        serde_json::from_slice(&body).map_err(|_| bad_request().into_response())?;
    let script =
        decode_hex(&parsed.target_script_pubkey_hex).map_err(|()| bad_request().into_response())?;
    let change = parsed
        .change_script_pubkey_hex
        .as_deref()
        .map(decode_hex)
        .transpose()
        .map_err(|()| bad_request().into_response())?;
    let mut outpoints = Vec::with_capacity(parsed.inputs.len());
    for input in &parsed.inputs {
        let mut txid =
            decode_fixed::<32>(&input.txid).map_err(|()| bad_request().into_response())?;
        txid.reverse();
        outpoints.push(PoolOutPointV1 {
            txid,
            vout: input.vout,
        });
    }
    let store = state.store.clone();
    let verifier = operator.verifier.clone();
    let opened = tokio::task::spawn_blocking(move || -> Result<_, String> {
        let rules = CommitteeStage::for_key_holders(parsed.target_key_holders)
            .ok_or("the new committee must have 3, 5 or 9 key holders")?
            .rules();
        let note_sats = rules.min_collateral_sats / 20;
        let funding = outpoints
            .iter()
            .map(|outpoint| {
                verifier
                    .agreed_confirmed_output(*outpoint)
                    .map(|found| TopUpFunding {
                        outpoint: *outpoint,
                        value_sats: found.value_sats,
                        script_pubkey: found.script_pubkey,
                    })
                    .map_err(|error| {
                        format!(
                            "an input is not a confirmed unspent output on both nodes: {}",
                            error.reason_code()
                        )
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let pool = store
            .pool_notes(pool_id)
            .map_err(|error| error.to_string())?
            .ok_or("the pool is not held as notes")?;
        let registration = store
            .pool_registration(pool_id)
            .map_err(|error| error.to_string())?
            .ok_or("unknown pool")?;
        // The notes' stacks as for a release, the provider's coins at most
        // a P2WPKH or key-path spend each, twenty notes and the change out.
        let vbytes = absl_adapters::note_refund::note_refund_vbytes(
            pool.key_holders,
            pool.threshold,
            pool.notes.len(),
            34,
        ) + 68 * funding.len() as u64
            + 43 * 20;
        let feerate = store
            .payout_feerate_sat_per_vb(registration.record.chain_genesis_hash)
            .map_err(|error| error.to_string())?;
        store
            .open_pool_move(
                pool_id,
                &MoveTarget {
                    script_pubkey: script,
                    key_holders: parsed.target_key_holders,
                    note_sats,
                },
                &funding,
                change,
                vbytes.saturating_mul(feerate),
                WORKING_REFUND_MINIMUM_OUTPUT_SATS,
                unix_time(),
            )
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|_| {
        ApiError {
            code: StatusCode::INTERNAL_SERVER_ERROR,
            message: "move task failed",
        }
        .into_response()
    })?
    .map_err(|reason| (StatusCode::CONFLICT, Json(json!({"error": reason}))).into_response())?;
    eprintln!("the move of pool {pool_hex} to new key holders is out for signing");
    Ok((
        StatusCode::CREATED,
        Json(exit_with_move_json(&state.store, &opened)),
    )
        .into_response())
}

/// The provider's witnesses for its own coins in a move. Signed with the
/// provider key.
async fn submit_move_witnesses(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    provider_signed(
        &state,
        pool_id,
        &format!("/v1/pools/{pool_hex}/exit/move/witnesses"),
        &headers,
        &body,
    )?;
    let parsed: TopUpWitnessesBody = serde_json::from_slice(&body).map_err(|_| bad_request())?;
    let mut status = None;
    for input in &parsed.inputs {
        let witness = input
            .witness
            .iter()
            .map(|item| decode_hex(item))
            .collect::<Result<Vec<_>, ()>>()
            .map_err(|()| bad_request())?;
        status = Some(
            state
                .store
                .submit_move_witness(pool_id, input.index, &witness)
                .map_err(map_store_error)?,
        );
    }
    let status = status.ok_or_else(bad_request)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(exit_with_move_json(&state.store, &status)),
    ))
}

fn renewal_json(ages: Option<&NoteAges>, renewal: Option<&NoteRenewal>) -> serde_json::Value {
    json!({
        "tip_height": ages.and_then(|ages| ages.tip_height),
        "oldest_note_height": ages.and_then(NoteAges::oldest_height),
        "renew_from_height": ages.and_then(NoteAges::renew_from_height),
        "no_orders_from_height": ages.and_then(NoteAges::no_orders_from_height),
        "door_opens_height": ages.and_then(NoteAges::door_opens_height),
        "due": ages.is_some_and(NoteAges::due),
        "notes": ages.map(|ages| ages.notes.iter().map(|age| json!({
            "txid": age.note.outpoint.txid.to_string(),
            "vout": age.note.outpoint.vout,
            "value_sats": age.note.value_sats,
            "made_at_height": age.made_at_height,
            "held_by_an_order": age.held,
        })).collect::<Vec<_>>()),
        "renewal": renewal.map(|renewal| json!({
            "pool_id": encode_hex(&renewal.pool_id),
            "raw_transaction_hex": encode_hex(&renewal.raw_transaction),
            "txid": encode_hex(&renewal.txid.iter().rev().copied().collect::<Vec<_>>()),
            "sighashes": renewal.sighashes.iter().map(|sighash| encode_hex(sighash)).collect::<Vec<_>>(),
            "renewed_notes": renewal.renewed_notes,
            "renewed_sats": renewal.renewed_sats,
            "miner_fee_sats": renewal.miner_fee_sats,
            "signatures_needed": renewal.signatures_needed,
            "provider_signed": renewal.provider_signed,
            "signers": renewal.signers.iter().map(|key| encode_hex(key)).collect::<Vec<_>>(),
            "complete": renewal.complete,
            "signed_transaction_hex": renewal.signed_transaction.as_deref().map(encode_hex),
            "broadcast_at": renewal.broadcast_at,
        })),
    })
}

/// The renewal reminder for a pool held as notes: whether its notes are due,
/// past the point where they back new orders, and when the provider's door
/// would open. Null for a pool not held as notes.
fn notes_reminder_json(store: &SqliteSequencerStore, pool_id: [u8; 32]) -> serde_json::Value {
    let Ok(Some(ages)) = store.note_ages(pool_id) else {
        return serde_json::Value::Null;
    };
    let past = |height: Option<u32>| matches!((ages.tip_height, height), (Some(tip), Some(at)) if tip >= at);
    json!({
        "tip_height": ages.tip_height,
        "renewal_due": ages.due(),
        "renew_from_height": ages.renew_from_height(),
        "stop_backing_orders": past(ages.no_orders_from_height()),
        "no_orders_from_height": ages.no_orders_from_height(),
        "door_opens_height": ages.door_opens_height(),
        "renewal_open": store.note_renewal(pool_id).ok().flatten().is_some(),
    })
}

/// The daemon's renewal reminder: once a day per pool whose notes are due,
/// a line in its log saying what to do and by when.
fn remind_renewals(
    store: &SqliteSequencerStore,
    requests: &[PoolCollateralRequest],
    reminded: &mut std::collections::HashMap<[u8; 32], u64>,
    now: u64,
) {
    for request in requests {
        let Ok(head) = store.collateral_pool(request.pool_id) else {
            continue;
        };
        if head != request.pool_id {
            continue;
        }
        let Ok(Some(ages)) = store.note_ages(head) else {
            continue;
        };
        if !ages.due() || store.note_renewal(head).ok().flatten().is_some() {
            continue;
        }
        if reminded
            .get(&head)
            .is_some_and(|last| now < last + 24 * 60 * 60)
        {
            continue;
        }
        reminded.insert(head, now);
        let stops = ages
            .no_orders_from_height()
            .map_or_else(String::new, |height| height.to_string());
        let past = matches!(
            (ages.tip_height, ages.no_orders_from_height()),
            (Some(tip), Some(at)) if tip >= at
        );
        eprintln!(
            "RENEWAL DUE pool {}: its oldest notes are about four months old. {} Renew with `abslctl renew` or POST /v1/pools/{}/renewal.",
            encode_hex(&head),
            if past {
                "They are past five months and no longer back new orders.".to_owned()
            } else {
                format!("Renew before block {stops}, or those notes stop backing new orders.")
            },
            encode_hex(&head)
        );
    }
}

/// Public: how old the pool's notes are, when they are due for renewal,
/// and the renewal out for signing, if any.
async fn pool_renewal(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let ages = state.store.note_ages(pool_id).map_err(map_store_error)?;
    if ages.is_none() {
        return Err(ApiError {
            code: StatusCode::NOT_FOUND,
            message: "this pool is not held as notes",
        });
    }
    let renewal = state.store.note_renewal(pool_id).map_err(map_store_error)?;
    Ok(Json(renewal_json(ages.as_ref(), renewal.as_ref())))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenewalBody {
    #[serde(default)]
    feerate_sat_per_vb: Option<u64>,
}

/// The provider asks to renew every free note of its pool. Signed with the
/// provider key.
async fn request_renewal(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request().into_response())?;
    provider_signed(
        &state,
        pool_id,
        &format!("/v1/pools/{pool_hex}/renewal"),
        &headers,
        &body,
    )
    .map_err(IntoResponse::into_response)?;
    let parsed: RenewalBody =
        serde_json::from_slice(&body).map_err(|_| bad_request().into_response())?;
    let renewal = state
        .store
        .open_note_renewal(pool_id, parsed.feerate_sat_per_vb.unwrap_or(2), unix_time())
        .map_err(|error| map_store_error(error).into_response())?;
    let ages = state
        .store
        .note_ages(pool_id)
        .map_err(|error| map_store_error(error).into_response())?;
    Ok((
        StatusCode::CREATED,
        Json(renewal_json(ages.as_ref(), Some(&renewal))),
    )
        .into_response())
}

/// The provider or a key holder signs every input of the renewal.
async fn submit_renewal_signatures(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
    Json(body): Json<RefundSignatureBody>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let key = decode_fixed::<32>(&body.committee_key_hex).map_err(|()| bad_request())?;
    let signatures: Vec<[u8; 64]> = body
        .signatures_hex
        .as_ref()
        .ok_or_else(bad_request)?
        .iter()
        .map(|signature| decode_fixed::<64>(signature).map_err(|()| bad_request()))
        .collect::<Result<_, _>>()?;
    let renewal = state
        .store
        .submit_renewal_signatures(pool_id, key, &signatures)
        .map_err(map_store_error)?;
    let ages = state.store.note_ages(pool_id).map_err(map_store_error)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(renewal_json(ages.as_ref(), Some(&renewal))),
    ))
}

/// Public: where a provider's exit stands.
async fn pool_exit(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let status = state
        .store
        .exit_status(pool_id)
        .map_err(map_store_error)?
        .ok_or(ApiError {
            code: StatusCode::NOT_FOUND,
            message: "no exit was asked for this pool",
        })?;
    Ok(Json(exit_with_move_json(&state.store, &status)))
}

/// The provider asks to leave. The request is signed with the provider key.
/// From now on the pool takes no new orders; payers have the exit window
/// (three weeks unless the service was started with a shorter one for a
/// test run) to appeal.
async fn request_exit(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request().into_response())?;
    provider_signed(
        &state,
        pool_id,
        &format!("/v1/pools/{pool_hex}/exit"),
        &headers,
        &body,
    )
    .map_err(IntoResponse::into_response)?;
    let status = state
        .store
        .request_exit(pool_id, exit_window_seconds(), unix_time())
        .map_err(|error| map_store_error(error).into_response())?;
    Ok((StatusCode::CREATED, Json(exit_json(&status))).into_response())
}

/// The window payers have to appeal after a provider asks to leave.
fn exit_window_seconds() -> u64 {
    env::var("ABSL_EXIT_WINDOW_SECONDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(EXIT_APPEAL_WINDOW_SECONDS)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExitReleaseBody {
    payout_script_pubkey_hex: String,
    #[serde(default)]
    feerate_sat_per_vb: Option<u64>,
}

/// The provider asks for the release of its notes, once the window has
/// passed and nothing is open. Signed with the provider key.
async fn open_exit_release(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request().into_response())?;
    provider_signed(
        &state,
        pool_id,
        &format!("/v1/pools/{pool_hex}/exit/release"),
        &headers,
        &body,
    )
    .map_err(IntoResponse::into_response)?;
    let parsed: ExitReleaseBody =
        serde_json::from_slice(&body).map_err(|_| bad_request().into_response())?;
    let script =
        decode_hex(&parsed.payout_script_pubkey_hex).map_err(|()| bad_request().into_response())?;
    let status = state
        .store
        .open_exit_release(
            pool_id,
            &script,
            parsed.feerate_sat_per_vb.unwrap_or(2),
            unix_time(),
        )
        .map_err(|error| map_store_error(error).into_response())?;
    Ok((StatusCode::CREATED, Json(exit_json(&status))).into_response())
}

/// The provider or a key holder signs every input of the release.
async fn submit_exit_signatures(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
    Json(body): Json<RefundSignatureBody>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let key = decode_fixed::<32>(&body.committee_key_hex).map_err(|()| bad_request())?;
    let signatures: Vec<[u8; 64]> = body
        .signatures_hex
        .as_ref()
        .ok_or_else(bad_request)?
        .iter()
        .map(|signature| decode_fixed::<64>(signature).map_err(|()| bad_request()))
        .collect::<Result<_, _>>()?;
    let status = state
        .store
        .submit_exit_signatures(pool_id, key, &signatures)
        .map_err(map_store_error)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(exit_with_move_json(&state.store, &status)),
    ))
}

async fn request_top_up(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request().into_response())?;
    provider_signed(
        &state,
        pool_id,
        &format!("/v1/pools/{pool_hex}/top-up"),
        &headers,
        &body,
    )
    .map_err(IntoResponse::into_response)?;
    let operator = state.operator.clone().ok_or_else(|| {
        ApiError {
            code: StatusCode::SERVICE_UNAVAILABLE,
            message: "this service has no Bitcoin nodes attached",
        }
        .into_response()
    })?;
    let parsed: TopUpRequestBody =
        serde_json::from_slice(&body).map_err(|_| bad_request().into_response())?;
    let mut outpoints = Vec::with_capacity(parsed.inputs.len());
    for input in &parsed.inputs {
        let mut txid =
            decode_fixed::<32>(&input.txid).map_err(|()| bad_request().into_response())?;
        txid.reverse();
        outpoints.push(PoolOutPointV1 {
            txid,
            vout: input.vout,
        });
    }
    let change = parsed
        .change_script_pubkey_hex
        .as_deref()
        .map(decode_hex)
        .transpose()
        .map_err(|()| bad_request().into_response())?;
    let request = operator
        .watched
        .lock()
        .ok()
        .and_then(|watched| {
            watched
                .iter()
                .find(|request| request.pool_id == pool_id)
                .cloned()
        })
        .ok_or_else(|| {
            (
                StatusCode::CONFLICT,
                Json(json!({"error": "the collateral monitor is not watching this pool yet; try again after its next run"})),
            )
                .into_response()
        })?;
    let store = state.store.clone();
    let verifier = operator.verifier.clone();
    let opened = tokio::task::spawn_blocking(move || -> Result<_, String> {
        use absl_adapters::{
            bitcoin_descriptor::build_block7_state_descriptors_v1,
            bitcoin_tx::top_up_vbytes,
            sequencer::{TopUpFunding, WORKING_REFUND_MINIMUM_OUTPUT_SATS},
        };
        let key_holders = request.key_profile.committee_keys.len();
        let rules = absl_adapters::sequencer::CommitteeStage::for_key_holders(key_holders)
            .ok_or("the pool has no staged committee")?
            .rules();
        let funding = outpoints
            .iter()
            .map(|outpoint| {
                verifier
                    .agreed_confirmed_output(*outpoint)
                    .map(|found| TopUpFunding {
                        outpoint: *outpoint,
                        value_sats: found.value_sats,
                        script_pubkey: found.script_pubkey,
                    })
                    .map_err(|error| {
                        format!(
                            "an input is not a confirmed unspent output on both nodes: {}",
                            error.reason_code()
                        )
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let vbytes = request
            .key_profile
            .clone()
            .validate()
            .ok()
            .and_then(|profile| {
                build_block7_state_descriptors_v1(&profile, request.nums_tweak).ok()
            })
            .and_then(|descriptors| {
                top_up_vbytes(
                    descriptors.c.leaves.first()?,
                    key_holders,
                    rules.threshold,
                    funding.len(),
                )
            })
            .ok_or("the pool's collateral script could not be rebuilt")?;
        let feerate = store
            .payout_feerate_sat_per_vb(request.chain_genesis_hash)
            .map_err(|error| error.to_string())?;
        store
            .open_top_up(
                &request,
                &funding,
                parsed
                    .new_collateral_sats
                    .unwrap_or(rules.min_collateral_sats),
                change,
                vbytes.saturating_mul(feerate),
                WORKING_REFUND_MINIMUM_OUTPUT_SATS,
                unix_time(),
            )
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|_| {
        ApiError {
            code: StatusCode::INTERNAL_SERVER_ERROR,
            message: "top-up task failed",
        }
        .into_response()
    })?
    // The caller is the pool's provider, so the refusal is given in full.
    .map_err(|reason| (StatusCode::CONFLICT, Json(json!({"error": reason}))).into_response())?;
    eprintln!(
        "top-up of pool {pool_hex} to {} sats is out for signing",
        opened.new_collateral_sats
    );
    Ok((StatusCode::CREATED, Json(top_up_json(&opened))).into_response())
}

/// Public: the pool's latest top-up: the transaction, what each key holder
/// signs, and who has signed.
async fn pool_top_up(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let top_up = state
        .store
        .top_up(pool_id)
        .map_err(map_store_error)?
        .ok_or(ApiError {
            code: StatusCode::NOT_FOUND,
            message: "this pool has no top-up",
        })?;
    Ok(Json(top_up_json(&top_up)))
}

/// A key holder submits its committee key's signature on the top-up
/// transaction. The signature is the proof; no other authentication is used.
async fn submit_top_up_signature(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
    Json(body): Json<RefundSignatureBody>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let committee_key = decode_fixed::<32>(&body.committee_key_hex).map_err(|()| bad_request())?;
    let signature = decode_fixed::<64>(body.signature_hex.as_deref().ok_or_else(bad_request)?)
        .map_err(|()| bad_request())?;
    let top_up = state
        .store
        .submit_top_up_signature(pool_id, committee_key, signature)
        .map_err(map_store_error)?;
    Ok((StatusCode::ACCEPTED, Json(top_up_json(&top_up))))
}

/// The provider submits the witnesses for its own inputs of the top-up, as
/// its wallet produced them. The request is signed with the provider key.
async fn submit_top_up_witnesses(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    provider_signed(
        &state,
        pool_id,
        &format!("/v1/pools/{pool_hex}/top-up/witnesses"),
        &headers,
        &body,
    )?;
    let parsed: TopUpWitnessesBody = serde_json::from_slice(&body).map_err(|_| bad_request())?;
    if parsed.inputs.is_empty() {
        return Err(bad_request());
    }
    let mut top_up = None;
    for input in &parsed.inputs {
        let witness = input
            .witness
            .iter()
            .map(|item| decode_hex(item))
            .collect::<Result<Vec<_>, ()>>()
            .map_err(|()| bad_request())?;
        top_up = Some(
            state
                .store
                .submit_top_up_witness(pool_id, input.index, &witness)
                .map_err(map_store_error)?,
        );
    }
    let top_up = top_up.ok_or_else(bad_request)?;
    Ok((StatusCode::ACCEPTED, Json(top_up_json(&top_up))))
}

/// Public: the pool's signed registration, so anyone can check the record
/// against what the sequencer signed when the pool opened.
async fn pool_registration(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|_| bad_request())?;
    let registration = state
        .store
        .pool_registration(pool_id)
        .map_err(map_store_error)?
        .ok_or(ApiError {
            code: StatusCode::NOT_FOUND,
            message: "unknown pool",
        })?;
    let encoded = registration.encode().map_err(|_| bad_request())?;
    Ok(Json(
        json!({"signed_pool_registration_hex": encode_hex(&encoded)}),
    ))
}

/// Public: who was asked to judge an appealed order, and by when.
fn payment_proof_json(proof: &PaymentProof) -> serde_json::Value {
    json!({
        "paid": true,
        "payment_hash": encode_hex(&proof.payment_hash),
        "preimage": encode_hex(&proof.preimage),
        "recorded_at": proof.recorded_at,
    })
}

/// Public: the proof that an order's invoice was paid, once someone has
/// handed in the preimage. Anyone can check it: the SHA-256 of `preimage`
/// is `payment_hash`.
async fn order_payment_proof(
    State(state): State<AppState>,
    Path((pool_hex, order_hex)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|_| bad_request())?;
    let order_id = decode_fixed::<32>(&order_hex).map_err(|_| bad_request())?;
    let proof = state
        .store
        .payment_proof(pool_id, order_id)
        .map_err(map_store_error)?
        .ok_or(ApiError {
            code: StatusCode::NOT_FOUND,
            message: "no proof of payment has been handed in for this order",
        })?;
    Ok(Json(payment_proof_json(&proof)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PaymentProofBody {
    preimage_hex: String,
}

/// Hand in the preimage of an order's invoice. The preimage is the proof,
/// so no signature or login is asked for: it is accepted only if it hashes
/// to the payment hash in the order's signed Terms.
async fn submit_payment_proof(
    State(state): State<AppState>,
    Path((pool_hex, order_hex)): Path<(String, String)>,
    Json(body): Json<PaymentProofBody>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let order_id = decode_fixed::<32>(&order_hex).map_err(|()| bad_request())?;
    let preimage = decode_fixed::<32>(&body.preimage_hex).map_err(|()| bad_request())?;
    let proof = state
        .store
        .record_payment_preimage(pool_id, order_id, preimage, unix_time())
        .map_err(map_store_error)?;
    Ok((StatusCode::CREATED, Json(payment_proof_json(&proof))))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PresignBody {
    /// The payer's signed order intent, with the refund commitment.
    intent_hex: String,
    salt_hex: String,
    script_pubkey_hex: String,
    /// For the signed refunds: `signatures_hex[level][input]`, the provider's
    /// signature on each input of each of the three refunds, cheapest first.
    #[serde(default)]
    signatures_hex: Option<Vec<Vec<String>>>,
}

fn presign_inputs(
    pool_id: [u8; 32],
    order_id: [u8; 32],
    body: &PresignBody,
) -> Result<(SignedOrderIntentV1, [u8; 32], Vec<u8>), ApiError> {
    let intent =
        SignedOrderIntentV1::decode(&decode_hex(&body.intent_hex).map_err(|_| bad_request())?)
            .map_err(|_| bad_request())?;
    if intent.intent.pool_id != pool_id || intent.intent.order_id != order_id {
        return Err(bad_request());
    }
    let salt = decode_fixed::<32>(&body.salt_hex).map_err(|_| bad_request())?;
    let script = decode_hex(&body.script_pubkey_hex).map_err(|_| bad_request())?;
    Ok((intent, salt, script))
}

/// Public: the notes an order was given, and the fee levels at which its
/// refund has been signed in advance. Neither shows where a refund would go.
async fn order_notes(
    State(state): State<AppState>,
    Path((pool_hex, order_hex)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    use miniscript::bitcoin::hashes::Hash;
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|_| bad_request())?;
    let order_id = decode_fixed::<32>(&order_hex).map_err(|_| bad_request())?;
    let notes = state
        .store
        .order_notes(pool_id, order_id)
        .map_err(map_store_error)?;
    if notes.is_empty() {
        return Err(ApiError {
            code: StatusCode::NOT_FOUND,
            message: "this order was given no notes",
        });
    }
    let presigned = state
        .store
        .presigned_refunds(pool_id, order_id)
        .map_err(map_store_error)?;
    Ok(Json(json!({
        "notes": notes.iter().map(|note| json!({
            "txid": encode_hex(&note.outpoint.txid.to_byte_array().iter().rev().copied().collect::<Vec<_>>()),
            "vout": note.outpoint.vout,
            "value_sats": note.value_sats,
        })).collect::<Vec<_>>(),
        "presigned_feerates": presigned.iter().map(|level| level.feerate).collect::<Vec<_>>(),
    })))
}

/// The order's refund at the three fee levels, unsigned, for the provider
/// to check and sign. The payer's refund script must open the commitment in
/// the signed intent.
async fn refund_presign_levels(
    State(state): State<AppState>,
    Path((pool_hex, order_hex)): Path<(String, String)>,
    Json(body): Json<PresignBody>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|_| bad_request())?;
    let order_id = decode_fixed::<32>(&order_hex).map_err(|_| bad_request())?;
    let (intent, salt, script) = presign_inputs(pool_id, order_id, &body)?;
    let levels = state
        .store
        .refunds_to_presign(&intent, salt, &script)
        .map_err(map_store_error)?;
    Ok(Json(json!({
        "levels": levels.iter().map(|level| json!({
            "feerate": level.feerate,
            "fee_sats": level.fee_sats,
            "raw_transaction_hex": encode_hex(&absl_adapters::note_refund::serialize_transaction(&level.transaction)),
            "sighashes": level.sighashes.iter().map(|sighash| encode_hex(sighash)).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })))
}

/// The provider hands in the order's refund signed in advance at the three
/// fee levels. Its signatures are the proof.
async fn submit_refund_presign(
    State(state): State<AppState>,
    Path((pool_hex, order_hex)): Path<(String, String)>,
    Json(body): Json<PresignBody>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|_| bad_request())?;
    let order_id = decode_fixed::<32>(&order_hex).map_err(|_| bad_request())?;
    let (intent, salt, script) = presign_inputs(pool_id, order_id, &body)?;
    let signatures: Vec<Vec<[u8; 64]>> = body
        .signatures_hex
        .as_ref()
        .ok_or_else(bad_request)?
        .iter()
        .map(|level| {
            level
                .iter()
                .map(|signature| decode_fixed::<64>(signature).map_err(|_| bad_request()))
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<_, _>>()?;
    let stored = state
        .store
        .presign_refunds(&intent, salt, &script, &signatures)
        .map_err(map_store_error)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "presigned": stored.iter().map(|level| json!({
                "feerate": level.feerate,
                "fee_sats": level.fee_sats,
                "txid": encode_hex(&level.txid.iter().rev().copied().collect::<Vec<_>>()),
            })).collect::<Vec<_>>(),
        })),
    ))
}

fn evidence_filing_json(filing: &EvidenceFiling) -> Result<serde_json::Value, ApiError> {
    let record = &filing.record.record;
    Ok(json!({
        "round": record.round,
        "party": match record.party {
            EvidenceParty::Provider => "provider",
            EvidenceParty::Payer => "payer",
        },
        "party_key": encode_hex(&record.party_key),
        "statement_hash": encode_hex(&record.statement_hash),
        "bundle_hash": encode_hex(&record.bundle_hash),
        "filed_at": filing.filed_at,
        "sealed_to": seal_recipients(&filing.sealed)
            .map_err(|_| bad_request())?
            .iter()
            .map(|key| encode_hex(key))
            .collect::<Vec<_>>(),
        "record_hex": encode_hex(&filing.record.encode().map_err(|_| bad_request())?),
        "bundle_hex": encode_hex(&filing.sealed),
    }))
}

fn evidence_status_json(status: &EvidenceStatus) -> serde_json::Value {
    json!({
        "round": status.round,
        "closes_at": status.closes_at,
        "provider_filed": status.provider_filed,
        "payer_filed": status.payer_filed,
        "provider_filed_first_round": status.provider_filed_first_round,
        "payer_filed_first_round": status.payer_filed_first_round,
        "rail_group": status.rail_group.name(),
        "window_seconds": status.window_seconds,
        "provider_statement_delayed": status.provider_delayed,
        "payer_statement_delayed": status.payer_delayed,
    })
}

/// Public: every statement filed in an order's dispute. The statements are
/// sealed: only the judges each one names can open it. Anyone can see who
/// filed what, and when.
async fn order_evidence(
    State(state): State<AppState>,
    Path((pool_hex, order_hex)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|_| bad_request())?;
    let order_id = decode_fixed::<32>(&order_hex).map_err(|_| bad_request())?;
    let status = state
        .store
        .evidence_status(pool_id, order_id)
        .map_err(map_store_error)?
        .ok_or(ApiError {
            code: StatusCode::NOT_FOUND,
            message: "no judges have been drawn for this order",
        })?;
    let filings = state
        .store
        .evidence_filings(pool_id, order_id)
        .map_err(map_store_error)?
        .iter()
        .map(evidence_filing_json)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({
        "window": evidence_status_json(&status),
        "filings": filings,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceBody {
    /// The party's signed ABSL-EVIDENCE/1 record.
    record_hex: String,
    /// The statement sealed to the round's judges (ABSL-SEALED/1).
    bundle_hex: String,
}

/// The provider or the payer files its statement, sealed to the judges
/// drawn for the current round.
async fn submit_evidence(
    State(state): State<AppState>,
    Path((pool_hex, order_hex)): Path<(String, String)>,
    Json(body): Json<EvidenceBody>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let order_id = decode_fixed::<32>(&order_hex).map_err(|()| bad_request())?;
    let record =
        SignedEvidenceV1::decode(&decode_hex(&body.record_hex).map_err(|_| bad_request())?)
            .map_err(|_| bad_request())?;
    if record.record.pool_id != pool_id || record.record.order_id != order_id {
        return Err(bad_request());
    }
    let sealed = decode_hex(&body.bundle_hex).map_err(|_| bad_request())?;
    let now = unix_time();
    let filing = state
        .store
        .submit_evidence(&record, &sealed, now)
        .map_err(map_store_error)?;
    let code = if filing.filed_at == now {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((code, Json(evidence_filing_json(&filing)?)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatementDelayBody {
    /// The party's signed ABSL-STMT-DELAY/1 record.
    record_hex: String,
}

/// A side says it asked its operator or bank for the statement and has not
/// received it: the first round's window gets 12 hours more, once.
async fn submit_statement_delay(
    State(state): State<AppState>,
    Path((pool_hex, order_hex)): Path<(String, String)>,
    Json(body): Json<StatementDelayBody>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let order_id = decode_fixed::<32>(&order_hex).map_err(|()| bad_request())?;
    let record = absl_protocol::statement_delay::SignedStatementDelayV1::decode(
        &decode_hex(&body.record_hex).map_err(|_| bad_request())?,
    )
    .map_err(|_| bad_request())?;
    if record.record.pool_id != pool_id || record.record.order_id != order_id {
        return Err(bad_request());
    }
    let status = state
        .store
        .submit_statement_delay(&record, unix_time())
        .map_err(map_store_error)?;
    Ok((StatusCode::ACCEPTED, Json(evidence_status_json(&status))))
}

/// Who could be drawn as an outside judge, published as soon as the appeal
/// is seen and before the block that picks among them exists.
async fn order_judging_candidates(
    State(state): State<AppState>,
    Path((pool_hex, order_hex)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|_| bad_request())?;
    let order_id = decode_fixed::<32>(&order_hex).map_err(|_| bad_request())?;
    let (seen_at_height, rounds) = state
        .store
        .judging_candidates(pool_id, order_id)
        .map_err(map_store_error)?
        .ok_or(ApiError {
            code: StatusCode::NOT_FOUND,
            message: "no appeal has been seen for this order",
        })?;
    let rounds: Vec<_> = rounds
        .iter()
        .map(|(round, keys)| {
            json!({
                "round": round,
                "candidates": keys.iter().map(|key| encode_hex(key)).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(Json(json!({
        "seen_at_height": seen_at_height,
        "rounds": rounds,
    })))
}

async fn order_judging(
    State(state): State<AppState>,
    Path((pool_hex, order_hex)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|_| bad_request())?;
    let order_id = decode_fixed::<32>(&order_hex).map_err(|_| bad_request())?;
    let draw = state
        .store
        .judging(pool_id, order_id)
        .map_err(map_store_error)?
        .ok_or(ApiError {
            code: StatusCode::NOT_FOUND,
            message: "no judges have been drawn for this order",
        })?;
    let judges: Vec<_> = draw
        .judges
        .iter()
        .map(|(key, answered_at)| json!({"judge_key": encode_hex(key), "answered_at": answered_at}))
        .collect();
    // When a second vote is called, the first vote is opened to view.
    let first_vote = state
        .store
        .first_key_holder_votes(pool_id, order_id)
        .map_err(map_store_error)?
        .iter()
        .map(|vote| vote.encode().map(|bytes| encode_hex(&bytes)))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| bad_request())?;
    // Votes are published only with the decision, so that judges cannot
    // copy each other while the round is open.
    let decision = match state
        .store
        .judge_decision(pool_id, order_id)
        .map_err(map_store_error)?
    {
        Some(decision) => {
            let votes = state
                .store
                .decided_votes(pool_id, order_id)
                .map_err(map_store_error)?
                .iter()
                .map(|vote| vote.encode().map(|bytes| encode_hex(&bytes)))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| bad_request())?;
            Some(json!({
                "outcome": match decision.record.outcome {
                    JudgeOutcome::Refund => "refund",
                    JudgeOutcome::NoRefund => "no_refund",
                },
                "votes_for": decision.record.votes_for,
                "panel_size": decision.record.panel_size,
                "decided_at": decision.record.decided_at,
                "decision_hex": encode_hex(&decision.encode().map_err(|_| bad_request())?),
                "votes_hex": votes,
            }))
        }
        None => None,
    };
    let entropy = state
        .store
        .judging_draw_entropy(pool_id, order_id)
        .map_err(map_store_error)?;
    Ok(Json(json!({
        "round": draw.round,
        "draw_entropy": entropy.map(|entropy| encode_hex(&entropy)),
        "judged_by": match draw.step {
            JudgeStep::OutsideJudges { .. } => "outside_judges",
            JudgeStep::KeyHolders => "key_holders",
            JudgeStep::KeyHoldersSecondVote => "key_holders_second_vote",
        },
        "opened_at": draw.opened_at,
        "answer_by": draw.deadline,
        "judges": judges,
        "first_vote_hex": first_vote,
        "decision": decision,
        "sats_paid_proven": state
            .store
            .payment_proof(pool_id, order_id)
            .map_err(map_store_error)?
            .is_some(),
        "evidence": state
            .store
            .evidence_status(pool_id, order_id)
            .map_err(map_store_error)?
            .map(|status| evidence_status_json(&status)),
        "rail": state
            .store
            .order_rail(pool_id, order_id)
            .map_err(map_store_error)?
            .map(|rail| json!({
                "name": rail.rail_name,
                "proof_required": rail.proof.name(),
                "rails_sequence": rail.rails_sequence,
            })),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefundDestinationBody {
    /// The payer's signed order intent, which carries the refund commitment.
    intent_hex: String,
    salt_hex: String,
    script_pubkey_hex: String,
}

/// The payer reveals the refund script it committed to in its order intent.
async fn record_refund_destination(
    State(state): State<AppState>,
    Path((pool_hex, order_hex)): Path<(String, String)>,
    Json(body): Json<RefundDestinationBody>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|_| bad_request())?;
    let order_id = decode_fixed::<32>(&order_hex).map_err(|_| bad_request())?;
    let intent =
        SignedOrderIntentV1::decode(&decode_hex(&body.intent_hex).map_err(|_| bad_request())?)
            .map_err(|_| bad_request())?;
    if intent.intent.pool_id != pool_id || intent.intent.order_id != order_id {
        return Err(bad_request());
    }
    let salt = decode_fixed::<32>(&body.salt_hex).map_err(|_| bad_request())?;
    let script = decode_hex(&body.script_pubkey_hex).map_err(|_| bad_request())?;
    state
        .store
        .record_refund_destination(&intent, salt, &script)
        .map_err(map_store_error)?;
    Ok((StatusCode::CREATED, Json(json!({"recorded": true}))))
}

fn refund_signing_json(signing: &RefundSigning) -> serde_json::Value {
    let signatures: Vec<_> = signing
        .signatures
        .iter()
        .map(|(key, signature)| {
            json!({"committee_key": encode_hex(key), "signature": encode_hex(signature)})
        })
        .collect();
    json!({
        "raw_transaction_hex": encode_hex(&signing.raw_transaction),
        "sighash": encode_hex(&signing.sighash),
        "sighashes": signing.sighashes.iter().map(|sighash| encode_hex(sighash)).collect::<Vec<_>>(),
        "refund_sats": signing.refund_sats,
        "miner_fee_sats": signing.miner_fee_sats,
        "signatures_needed": signing.signatures_needed,
        "opened_at": signing.opened_at,
        "sign_by": signing.deadline,
        "signatures": signatures,
        "provider_signed": signing.provider_signed,
        "complete": signing.complete,
        "signed_transaction_hex": signing.signed_transaction.as_deref().map(encode_hex),
        "txid": encode_hex(&signing.txid.iter().rev().copied().collect::<Vec<_>>()),
        "orders": signing
            .batch_orders
            .iter()
            .map(|(pool, order)| json!({"pool_id": encode_hex(pool), "order_id": encode_hex(order)}))
            .collect::<Vec<_>>(),
        "broadcast_at": signing.broadcast_at,
        "paid_at": signing.paid_at,
    })
}

/// Public: the refund transaction out for signing for a decided order.
async fn order_refund(
    State(state): State<AppState>,
    Path((pool_hex, order_hex)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|_| bad_request())?;
    let order_id = decode_fixed::<32>(&order_hex).map_err(|_| bad_request())?;
    let signing = state
        .store
        .refund_signing(pool_id, order_id)
        .map_err(map_store_error)?
        .ok_or(ApiError {
            code: StatusCode::NOT_FOUND,
            message: "no refund transaction is out for signing for this order",
        })?;
    Ok(Json(refund_signing_json(&signing)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefundSignatureBody {
    committee_key_hex: String,
    /// The signature on a refund with one input.
    #[serde(default)]
    signature_hex: Option<String>,
    /// One signature per input, in input order, for a refund that spends
    /// several notes.
    #[serde(default)]
    signatures_hex: Option<Vec<String>>,
}

/// A key holder submits its committee key's signature on the refund
/// transaction. The signature is the proof; no other authentication is used.
async fn submit_refund_signature(
    State(state): State<AppState>,
    Path((pool_hex, order_hex)): Path<(String, String)>,
    Json(body): Json<RefundSignatureBody>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|_| bad_request())?;
    let order_id = decode_fixed::<32>(&order_hex).map_err(|_| bad_request())?;
    let committee_key = decode_fixed::<32>(&body.committee_key_hex).map_err(|_| bad_request())?;
    let signatures: Vec<[u8; 64]> = match (&body.signature_hex, &body.signatures_hex) {
        (Some(one), None) => vec![decode_fixed::<64>(one).map_err(|_| bad_request())?],
        (None, Some(many)) if !many.is_empty() => many
            .iter()
            .map(|signature| decode_fixed::<64>(signature).map_err(|_| bad_request()))
            .collect::<Result<_, _>>()?,
        _ => return Err(bad_request()),
    };
    let signing = state
        .store
        .submit_refund_signatures(pool_id, order_id, committee_key, &signatures)
        .map_err(map_store_error)?;
    Ok((StatusCode::ACCEPTED, Json(refund_signing_json(&signing))))
}

/// A drawn judge casts its signed `ABSL-JVOTE/1` vote. If the vote gives one
/// outcome a majority of the round, the response carries the signed decision.
async fn submit_judge_vote(
    State(state): State<AppState>,
    Path((pool_hex, order_hex)): Path<(String, String)>,
    Json(body): Json<HexBody>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|_| bad_request())?;
    let order_id = decode_fixed::<32>(&order_hex).map_err(|_| bad_request())?;
    let bytes = decode_hex(&body.record_hex).map_err(|_| bad_request())?;
    let vote = SignedJudgeVoteV1::decode(&bytes).map_err(|_| bad_request())?;
    if vote.record.pool_id != pool_id || vote.record.order_id != order_id {
        return Err(bad_request());
    }
    let decision = state
        .store
        .submit_judge_vote(&vote, unix_time(), &state.signing_key)
        .map_err(map_store_error)?;
    let decision_hex = decision
        .map(|decision| decision.encode().map(|bytes| encode_hex(&bytes)))
        .transpose()
        .map_err(|_| bad_request())?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"recorded": true, "decision_hex": decision_hex})),
    ))
}

async fn payer_status(
    State(state): State<AppState>,
    Path(payer_hex): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let payer_key: [u8; 32] = decode_hex(&payer_hex)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(bad_request)?;
    let status = state
        .store
        .payer_status(payer_key, unix_time())
        .map_err(map_store_error)?
        .ok_or(ApiError {
            code: StatusCode::NOT_FOUND,
            message: "payer not registered",
        })?;
    Ok(Json(json!({
        "payer_key": encode_hex(&payer_key),
        "standing": match status.standing {
            PayerStanding::Active => "active",
            PayerStanding::Suspended => "suspended",
            PayerStanding::Expired => "expired",
        },
        "valid_until": status.registration.record.valid_until,
    })))
}

async fn submit_intent(
    State(state): State<AppState>,
    Json(body): Json<HexBody>,
) -> Result<impl IntoResponse, ApiError> {
    let bytes = decode_hex(&body.record_hex).map_err(|_| bad_request())?;
    let intent = SignedOrderIntentV1::decode(&bytes).map_err(|_| bad_request())?;
    let QueueReceipt {
        pool_id,
        order_id,
        queue_sequence,
    } = state
        .store
        .submit_intent(&intent, unix_time())
        .map_err(map_store_error)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(QueueResponse {
            status: "queued",
            pool_id: encode_hex(&pool_id),
            order_id: encode_hex(&order_id),
            queue_sequence,
            insured: false,
        }),
    ))
}

async fn pool_head(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let pool = decode_fixed::<32>(&pool_hex).map_err(|_| bad_request())?;
    let head = state.store.head(pool).map_err(map_store_error)?;
    Ok(Json(head.map(
        |head| json!({"sequence": head.sequence, "block_hash": encode_hex(&head.block_hash)}),
    )))
}

fn witnessed_head_json(witnessed: &WitnessedHead) -> Result<serde_json::Value, ApiError> {
    let head = &witnessed.head;
    let record = &head.record;
    Ok(json!({
        "head_hex": encode_hex(&head.encode().map_err(|_| bad_request())?),
        "head_hash": encode_hex(&head.head_hash().map_err(|_| bad_request())?),
        "block_sequence": record.block_sequence,
        "event_count": record.event_count,
        "judge_list_count": record.judge_list_count,
        "chain_height": record.chain_height,
        "issued_at": record.issued_at,
        "countersignatures": witnessed
            .countersignatures
            .iter()
            .map(|(key, signature)| json!({
                "witness_key_hex": encode_hex(key),
                "signature_hex": encode_hex(signature),
            }))
            .collect::<Vec<_>>(),
    }))
}

/// The pool's latest sequencer-signed head with the key holders'
/// countersignatures on it, and the latest head any key holder has
/// countersigned.
async fn pool_signed_head(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let pool = decode_fixed::<32>(&pool_hex).map_err(|_| bad_request())?;
    let (latest, countersigned) = state
        .store
        .ledger_head(pool)
        .map_err(map_store_error)?
        .ok_or(ApiError {
            code: StatusCode::NOT_FOUND,
            message: "no head has been signed for this pool yet",
        })?;
    let mut answer = witnessed_head_json(&latest)?;
    answer["last_countersigned"] = match &countersigned {
        Some(head) => witnessed_head_json(head)?,
        None => serde_json::Value::Null,
    };
    Ok(Json(answer))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeadCountersignatureBody {
    head_hash_hex: String,
    witness_key_hex: String,
    signature_hex: String,
}

/// A key holder sends its countersignature on one of the pool's signed
/// heads. The signature is the proof; no other authentication is used.
async fn submit_head_countersignature(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
    Json(body): Json<HeadCountersignatureBody>,
) -> Result<impl IntoResponse, ApiError> {
    let pool = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let head_hash = decode_fixed::<32>(&body.head_hash_hex).map_err(|()| bad_request())?;
    let witness_key = decode_fixed::<32>(&body.witness_key_hex).map_err(|()| bad_request())?;
    let signature = decode_fixed::<64>(&body.signature_hex).map_err(|()| bad_request())?;
    let witnessed = state
        .store
        .submit_head_countersignature(pool, head_hash, witness_key, signature, unix_time())
        .map_err(map_store_error)?;
    Ok((StatusCode::ACCEPTED, Json(witnessed_head_json(&witnessed)?)))
}

async fn get_block(
    State(state): State<AppState>,
    Path((pool_hex, sequence)): Path<(String, u64)>,
) -> Result<impl IntoResponse, ApiError> {
    let pool = decode_fixed::<32>(&pool_hex).map_err(|_| bad_request())?;
    let block = state.store.block(pool, sequence).map_err(map_store_error)?;
    match block {
        Some(block) => Ok(Json(
            json!({"block_hex": encode_hex(&block.encode().map_err(|_| bad_request())?)}),
        )
        .into_response()),
        None => Ok((
            StatusCode::NOT_FOUND,
            Json(json!({"error": "block not found"})),
        )
            .into_response()),
    }
}

async fn order_block(
    State(state): State<AppState>,
    Path((pool_hex, order_hex)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let pool = decode_fixed::<32>(&pool_hex).map_err(|_| bad_request())?;
    let order = decode_fixed::<32>(&order_hex).map_err(|_| bad_request())?;
    let block = state
        .store
        .order_block(pool, order)
        .map_err(map_store_error)?;
    match block {
        Some(block) => {
            let accepted = block.block.entries.iter().any(|entry| {
                entry.order_id == order
                    && entry.decision == absl_protocol::pool_block::PoolBlockDecision::Accepted
            });
            Ok(Json(json!({
                "status": if accepted { "accepted" } else { "rejected" },
                "insured": accepted,
                "block_hex": encode_hex(&block.encode().map_err(|_| bad_request())?)
            }))
            .into_response())
        }
        None => match state
            .store
            .pending_order_sequence(pool, order)
            .map_err(map_store_error)?
        {
            Some(queue_sequence) => Ok(Json(
                json!({"status": "queued", "queue_sequence": queue_sequence, "insured": false}),
            )
            .into_response()),
            None => Ok(Json(json!({"status": "unknown", "insured": false})).into_response()),
        },
    }
}

async fn submit_order_action(
    State(state): State<AppState>,
    Path((pool_hex, order_hex)): Path<(String, String)>,
    Json(body): Json<HexBody>,
) -> Result<impl IntoResponse, ApiError> {
    let pool = decode_fixed::<32>(&pool_hex).map_err(|_| bad_request())?;
    let order = decode_fixed::<32>(&order_hex).map_err(|_| bad_request())?;
    let bytes = decode_hex(&body.record_hex).map_err(|_| bad_request())?;
    let action = PoolOrderActionV1::decode(&bytes).map_err(|_| bad_request())?;
    if action.pool_id != pool || action.order_id != order {
        return Err(bad_request());
    }
    let event = state
        .store
        .append_order_action(&action, unix_time(), &state.signing_key)
        .map_err(map_store_error)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"event_hex": encode_hex(&event.encode().map_err(|_| bad_request())?)})),
    ))
}

/// Private read of an order's relay record for its payer or its provider.
/// The provider uses it to fetch the signed intent and later the payer's
/// acceptance; the payer uses it to fetch the invoice, Terms, binding and
/// fiat offer. Failures are not distinguished, so the route does not reveal
/// which orders exist.
async fn relayed_order(
    State(state): State<AppState>,
    Path((pool_hex, order_hex)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let denied = || ApiError {
        code: StatusCode::FORBIDDEN,
        message: "relay access denied",
    };
    let pool = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let order = decode_fixed::<32>(&order_hex).map_err(|()| bad_request())?;
    let access = headers
        .get(RELAY_ACCESS_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| decode_hex(text).ok())
        .and_then(|bytes| SignedRelayAccessV1::decode(&bytes).ok())
        .ok_or_else(denied)?;
    if access.access.pool_id != pool || access.access.order_id != order {
        return Err(denied());
    }
    let (party, relayed) = state
        .store
        .relayed_order(&access, unix_time())
        .map_err(|error| match error {
            SequencerStoreError::RelayAccessDenied | SequencerStoreError::OrderNotAccepted => {
                denied()
            }
            other => map_store_error(other),
        })?;
    let internal = |_| ApiError {
        code: StatusCode::INTERNAL_SERVER_ERROR,
        message: "sequencer could not process request",
    };
    let package = match &relayed.package {
        Some(package) => json!({
            "invoice_bolt11": package.bolt11,
            "terms_hex": encode_hex(&package.terms.encode().map_err(internal)?),
            "signed_invoice_binding_hex": encode_hex(&package.binding.encode().map_err(internal)?),
            "signed_fiat_offer_hex": encode_hex(&package.offer.encode().map_err(internal)?),
        }),
        None => serde_json::Value::Null,
    };
    let accepted = match &relayed.accepted_offer {
        Some(accepted) => json!(encode_hex(&accepted.encode().map_err(internal)?)),
        None => serde_json::Value::Null,
    };
    Ok(Json(json!({
        "party": match party {
            RelayParty::Payer => "payer",
            RelayParty::Provider => "provider",
        },
        "intent_hex": encode_hex(&relayed.intent.encode().map_err(internal)?),
        "signed_pool_registration_hex": encode_hex(&relayed.registration.encode().map_err(internal)?),
        "signed_pool_block_hex": encode_hex(&relayed.block.encode().map_err(internal)?),
        "package": package,
        "accepted_fiat_offer_hex": accepted,
        "accepted_at": relayed.accepted_at,
    })))
}

/// Provider delivers the private package for an accepted order. The signed
/// binding and signed offer inside it authenticate the provider.
async fn deliver_order_package(
    State(state): State<AppState>,
    Path((pool_hex, order_hex)): Path<(String, String)>,
    Json(body): Json<OrderPackageBody>,
) -> Result<impl IntoResponse, ApiError> {
    let pool = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let order = decode_fixed::<32>(&order_hex).map_err(|()| bad_request())?;
    let package = ProviderOrderPackage {
        bolt11: body.invoice_bolt11,
        terms: decode_hex(&body.terms_hex)
            .ok()
            .and_then(|bytes| TermsV2::decode(&bytes).ok())
            .ok_or_else(bad_request)?,
        binding: decode_hex(&body.signed_invoice_binding_hex)
            .ok()
            .and_then(|bytes| SignedInvoiceBindingV1::decode(&bytes).ok())
            .ok_or_else(bad_request)?,
        offer: decode_hex(&body.signed_fiat_offer_hex)
            .ok()
            .and_then(|bytes| SignedFiatOfferV1::decode(&bytes).ok())
            .ok_or_else(bad_request)?,
    };
    state
        .store
        .deliver_order_package(pool, order, &package, unix_time())
        .map_err(map_store_error)?;
    Ok((StatusCode::CREATED, Json(json!({"delivered": true}))))
}

/// Payer returns the fiat offer with its countersignature.
async fn accept_order_offer(
    State(state): State<AppState>,
    Path((pool_hex, order_hex)): Path<(String, String)>,
    Json(body): Json<HexBody>,
) -> Result<impl IntoResponse, ApiError> {
    let pool = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let order = decode_fixed::<32>(&order_hex).map_err(|()| bad_request())?;
    let accepted = decode_hex(&body.record_hex)
        .ok()
        .and_then(|bytes| AcceptedFiatOfferV1::decode(&bytes).ok())
        .ok_or_else(bad_request)?;
    state
        .store
        .accept_order_offer(pool, order, &accepted, unix_time())
        .map_err(map_store_error)?;
    Ok((StatusCode::CREATED, Json(json!({"accepted": true}))))
}

/// Public solvency and track-record view of a pool. `covered` is true only
/// when collateral is currently verified, the pool is not halted, and all
/// queued and open orders fit inside the net base.
async fn pool_status(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let pool = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let status = state
        .store
        .pool_status(pool, unix_time())
        .map_err(map_store_error)?
        .ok_or(ApiError {
            code: StatusCode::NOT_FOUND,
            message: "unknown pool",
        })?;
    Ok(Json(json!({
        "pool_id": encode_hex(&pool),
        "covered": status.covered,
        "collateral_verified": status.collateral_verified,
        "halted": status.halted,
        "paused": status.paused,
        "collateral_sats": status.collateral_sats,
        "fee_reserve_sats": status.fee_reserve_sats,
        "net_base_sats": status.net_base_sats,
        "aggregate_cap_sats": status.aggregate_cap_sats,
        "payer_cap_sats": status.payer_cap_sats,
        "queued_sats": status.queued_sats,
        "open_exposure_sats": status.open_exposure_sats,
        "orders_accepted": status.orders_accepted,
        "orders_open": status.orders_open,
        "orders_closed_without_appeal": status.orders_closed_without_appeal,
        "orders_appealed": status.orders_appealed,
        "orders_refunded": status.orders_refunded,
        "no_appeal_rate_bps": status.no_appeal_rate_bps,
        "held_for_judging": status.held_for_judging,
        "below_stage_size": status.below_stage_size,
        "below_floor": status.below_floor,
        "successor_pool_id": status.successor_pool_id.as_ref().map(|id| encode_hex(id)),
        "moved_to_pool_id": state.store.move_links(pool).ok().and_then(|(to, _)| to).map(|id| encode_hex(&id)),
        "moved_from_pool_id": state.store.move_links(pool).ok().and_then(|(_, from)| from).map(|id| encode_hex(&id)),
        "notes": notes_reminder_json(&state.store, pool),
        "committee": status.committee_stage.map(|stage| {
            let rules = stage.rules();
            json!({
                "stage": stage.number(),
                "key_holders": rules.key_holders,
                "signatures_needed": rules.threshold,
                "min_collateral_sats": rules.min_collateral_sats,
                "floor_collateral_sats": rules.running_floor_sats(),
                "max_collateral_sats": rules.max_collateral_sats,
            })
        }),
        "fee_gauge": {
            "state": match status.fee_gauge.state {
                FeeGaugeState::NotObserved => "not_observed",
                FeeGaugeState::Sufficient => "sufficient",
                FeeGaugeState::Short => "short",
                FeeGaugeState::Stale => "stale",
            },
            "feerate_sat_per_vb": status.fee_gauge.feerate_sat_per_vb,
            "observed_at": status.fee_gauge.observed_at,
            "required_reserve_sats": status.fee_gauge.required_reserve_sats,
            "ceiling_sat_per_vb": absl_adapters::sequencer::FEE_CEILING_SAT_PER_VB,
        },
        "production_ready": false,
    })))
}

/// A provider refuses, or accepts again, new orders from one payer in its own
/// pool. The provider's signature on the record authenticates the call.
async fn set_payer_block(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
    Json(body): Json<HexBody>,
) -> Result<impl IntoResponse, ApiError> {
    let pool = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let signed = decode_hex(&body.record_hex)
        .ok()
        .and_then(|bytes| SignedPayerBlockV1::decode(&bytes).ok())
        .filter(|signed| signed.record.pool_id == pool)
        .ok_or_else(bad_request)?;
    state
        .store
        .set_payer_block(&signed, unix_time())
        .map_err(map_store_error)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"blocked": signed.record.blocked})),
    ))
}

async fn payer_block(
    State(state): State<AppState>,
    Path((pool_hex, payer_hex)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let pool = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let payer = decode_fixed::<32>(&payer_hex).map_err(|()| bad_request())?;
    let stored = state
        .store
        .payer_block(pool, payer)
        .map_err(map_store_error)?;
    Ok(Json(match stored {
        Some(signed) => json!({
            "blocked": signed.record.blocked,
            "issued_at": signed.record.issued_at,
            "record_hex": encode_hex(&signed.encode().map_err(|_| ApiError {
                code: StatusCode::INTERNAL_SERVER_ERROR,
                message: "sequencer could not process request",
            })?),
        }),
        None => json!({"blocked": false, "issued_at": null, "record_hex": null}),
    }))
}

async fn pool_events(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let pool = decode_fixed::<32>(&pool_hex).map_err(|_| bad_request())?;
    let events: Vec<SignedPoolLifecycleEventV1> =
        state.store.order_events(pool, 0).map_err(map_store_error)?;
    let encoded = events
        .into_iter()
        .map(|event| {
            event
                .encode()
                .map(|bytes| encode_hex(&bytes))
                .map_err(|_| bad_request())
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({"events": encoded})))
}

async fn batch_worker(store: Arc<SqliteSequencerStore>, key: Arc<SecretKey>) {
    loop {
        let now = unix_time();
        let window_start = (now / 60 + 1) * 60;
        tokio::time::sleep(Duration::from_secs(window_start.saturating_sub(now))).await;
        let committed_at = unix_time();
        match store.pool_ids() {
            Ok(pools) => {
                for pool in pools {
                    if let Err(error) = store.release_due_orders(pool, committed_at, &key) {
                        eprintln!(
                            "due-order release processing failed; pool remains fail-closed: {error}"
                        );
                        continue;
                    }
                    // A pool with key holders gets a proposal they sign;
                    // the block is stored when enough have signed it.
                    let result = match store.blocks_need_key_holders(pool) {
                        Ok(true) => store
                            .propose_block(pool, window_start, committed_at, &key)
                            .map(|_| ()),
                        Ok(false) => store
                            .commit_next_block(pool, window_start, committed_at, &key)
                            .map(|_| ()),
                        Err(error) => Err(error),
                    };
                    if let Err(error) = result {
                        eprintln!("pool block commit failed; pool remains fail-closed: {error}");
                    }
                }
            }
            Err(error) => eprintln!("could not enumerate pools; no blocks committed: {error}"),
        }
        LAST_BLOCK_RUN.store(unix_time(), Ordering::Relaxed);
    }
}

fn map_store_error(error: SequencerStoreError) -> ApiError {
    match error {
        SequencerStoreError::UnknownPool => ApiError {
            code: StatusCode::NOT_FOUND,
            message: "unknown pool",
        },
        SequencerStoreError::DuplicateOrder => ApiError {
            code: StatusCode::CONFLICT,
            message: "order ID already submitted",
        },
        SequencerStoreError::PoolAlreadyRegistered => ApiError {
            code: StatusCode::CONFLICT,
            message: "pool already registered",
        },
        SequencerStoreError::CollateralSetAlreadyRegistered => ApiError {
            code: StatusCode::CONFLICT,
            message: "collateral set already assigned",
        },
        SequencerStoreError::PoolHalted => ApiError {
            code: StatusCode::SERVICE_UNAVAILABLE,
            message: "pool halted",
        },
        SequencerStoreError::PoolPaused => ApiError {
            code: StatusCode::SERVICE_UNAVAILABLE,
            message: "pool is paused until its collateral is checked again; try again shortly",
        },
        SequencerStoreError::CollateralNotVerified => ApiError {
            code: StatusCode::SERVICE_UNAVAILABLE,
            message: "pool collateral is not verified",
        },
        SequencerStoreError::WrongSequencer => ApiError {
            code: StatusCode::BAD_REQUEST,
            message: "wrong sequencer identity",
        },
        SequencerStoreError::InvalidIntent => bad_request(),
        SequencerStoreError::InvalidPayerRegistration => ApiError {
            code: StatusCode::BAD_REQUEST,
            message: "invalid payer registration",
        },
        SequencerStoreError::PayerNotRegistered => ApiError {
            code: StatusCode::FORBIDDEN,
            message: "payer not registered",
        },
        SequencerStoreError::PayerSuspended => ApiError {
            code: StatusCode::FORBIDDEN,
            message: "payer suspended",
        },
        SequencerStoreError::FeeReserveInsufficient => ApiError {
            code: StatusCode::SERVICE_UNAVAILABLE,
            message: "fee reserve cannot refund every open order at the current feerate",
        },
        SequencerStoreError::FeeObservationStale => ApiError {
            code: StatusCode::SERVICE_UNAVAILABLE,
            message: "the last Bitcoin fee reading is too old to admit new orders",
        },
        SequencerStoreError::PayerExposureLimit => ApiError {
            code: StatusCode::CONFLICT,
            message: "payer's queued and open orders would exceed its limit in this pool",
        },
        SequencerStoreError::PayerBlockedByProvider => ApiError {
            code: StatusCode::FORBIDDEN,
            message: "this pool's provider does not accept new orders from this payer",
        },
        SequencerStoreError::InvalidPayerBlock => ApiError {
            code: StatusCode::BAD_REQUEST,
            message: "payer block is invalid or not from this pool's provider",
        },
        SequencerStoreError::StalePayerBlock => ApiError {
            code: StatusCode::CONFLICT,
            message: "a newer payer block instruction is already recorded",
        },
        SequencerStoreError::OrderNotAccepted => ApiError {
            code: StatusCode::NOT_FOUND,
            message: "order has no accepted pool-block entry",
        },
        SequencerStoreError::InvalidOrderPackage => ApiError {
            code: StatusCode::BAD_REQUEST,
            message: "order package does not match the accepted order",
        },
        SequencerStoreError::OrderPackageAlreadyDelivered => ApiError {
            code: StatusCode::CONFLICT,
            message: "a different order package was already delivered",
        },
        SequencerStoreError::OrderPackageNotDelivered => ApiError {
            code: StatusCode::CONFLICT,
            message: "order package not delivered yet",
        },
        SequencerStoreError::FiatOfferExpired => ApiError {
            code: StatusCode::GONE,
            message: "fiat offer is outside its validity window",
        },
        SequencerStoreError::FiatOfferAlreadyAccepted => ApiError {
            code: StatusCode::CONFLICT,
            message: "a different acceptance is already recorded",
        },
        SequencerStoreError::FiatOfferNotAccepted => ApiError {
            code: StatusCode::CONFLICT,
            message: "no payer-accepted fiat offer is recorded for this order",
        },
        SequencerStoreError::InvalidLifecycleAction => ApiError {
            code: StatusCode::CONFLICT,
            message: "lifecycle action is not valid for this order now",
        },
        SequencerStoreError::ReplayedIntent => ApiError {
            code: StatusCode::CONFLICT,
            message: "wallet nonce already used",
        },
        SequencerStoreError::InvalidProviderAdmission => ApiError {
            code: StatusCode::FORBIDDEN,
            message: "provider admission is invalid, expired, or not from this sequencer's registrar",
        },
        SequencerStoreError::ProviderJudgingHold => ApiError {
            code: StatusCode::FORBIDDEN,
            message: "the pool's provider has not voted on a case or signed a refund as a key holder; new orders are held until it does",
        },
        SequencerStoreError::InvalidRefundDestination => ApiError {
            code: StatusCode::BAD_REQUEST,
            message: "refund destination does not open the commitment in the order's signed intent",
        },
        SequencerStoreError::RefundSigningNotOpen => ApiError {
            code: StatusCode::NOT_FOUND,
            message: "no refund transaction is out for signing for this order",
        },
        SequencerStoreError::InvalidRefundSignature => ApiError {
            code: StatusCode::FORBIDDEN,
            message: "signature is not by a committee key of this pool over this refund transaction",
        },
        SequencerStoreError::JudgingNotOpen => ApiError {
            code: StatusCode::NOT_FOUND,
            message: "no judges have been drawn for this order",
        },
        SequencerStoreError::NotADrawnJudge => ApiError {
            code: StatusCode::FORBIDDEN,
            message: "key is not a judge in the open draw, or the draw's time has passed",
        },
        SequencerStoreError::InvalidJudgeVote => ApiError {
            code: StatusCode::BAD_REQUEST,
            message: "judge vote does not match the open draw for this order",
        },
        SequencerStoreError::JudgeVoteAlreadyCast => ApiError {
            code: StatusCode::CONFLICT,
            message: "this judge already cast a different vote in this round",
        },
        SequencerStoreError::CaseAlreadyDecided => ApiError {
            code: StatusCode::CONFLICT,
            message: "the case is already decided",
        },
        SequencerStoreError::PoolBelowFloor => ApiError {
            code: StatusCode::CONFLICT,
            message: "pool collateral is below half its stage's size after refunds; new orders wait for the provider's top-up",
        },
        SequencerStoreError::TopUpAlreadyOpen => ApiError {
            code: StatusCode::CONFLICT,
            message: "the pool already has a top-up out for signing",
        },
        SequencerStoreError::TopUpWaitsForRefund => ApiError {
            code: StatusCode::CONFLICT,
            message: "a refund is to be paid from this collateral first; ask for the top-up once it is paid",
        },
        SequencerStoreError::InvalidProviderRails => ApiError {
            code: StatusCode::BAD_REQUEST,
            message: "the rails list is malformed, dated in the future, or not signed by its provider",
        },
        SequencerStoreError::StaleProviderRails => ApiError {
            code: StatusCode::CONFLICT,
            message: "a newer rails list is already held for this provider",
        },
        SequencerStoreError::PoolExiting => ApiError {
            code: StatusCode::CONFLICT,
            message: "the provider is leaving: this pool takes no new orders",
        },
        SequencerStoreError::ExitNotRequested => ApiError {
            code: StatusCode::NOT_FOUND,
            message: "no exit was asked for this pool",
        },
        SequencerStoreError::ExitWindowOpen => ApiError {
            code: StatusCode::CONFLICT,
            message: "the window for appeals after the exit request has not passed",
        },
        SequencerStoreError::ExitBlockedByOpenItems => ApiError {
            code: StatusCode::CONFLICT,
            message: "an order, refund or top-up of this pool is still open",
        },
        SequencerStoreError::InvalidExitRelease => ApiError {
            code: StatusCode::UNPROCESSABLE_ENTITY,
            message: "the release does not fit, or a signature is not the provider's or a key holder's over every input",
        },
        SequencerStoreError::RenewalBlocked => ApiError {
            code: StatusCode::CONFLICT,
            message: "a refund, top-up or exit of this pool is under way; its notes are renewed after it",
        },
        SequencerStoreError::RenewalOpen => ApiError {
            code: StatusCode::CONFLICT,
            message: "the pool's notes are being renewed",
        },
        SequencerStoreError::RenewalNotOpen => ApiError {
            code: StatusCode::NOT_FOUND,
            message: "the pool has no renewal out for signing",
        },
        SequencerStoreError::InvalidRenewal => ApiError {
            code: StatusCode::UNPROCESSABLE_ENTITY,
            message: "the renewal does not fit, or a signature is not the provider's or a key holder's over every input",
        },
        SequencerStoreError::CollateralNotInNotes => ApiError {
            code: StatusCode::UNPROCESSABLE_ENTITY,
            message: "the pool must open as twenty equal notes, one twentieth of its collateral each",
        },
        SequencerStoreError::OrderHasNoNotes | SequencerStoreError::PoolNotHeldAsNotes => {
            ApiError {
                code: StatusCode::CONFLICT,
                message: "this order holds no notes of a pool held as notes",
            }
        }
        SequencerStoreError::InvalidPresignedRefund => ApiError {
            code: StatusCode::UNPROCESSABLE_ENTITY,
            message: "the refunds signed in advance need every fee level and every input, each signed by the provider",
        },
        SequencerStoreError::RefundNotPresigned => ApiError {
            code: StatusCode::CONFLICT,
            message: "the provider has not signed this order's refund in advance",
        },
        SequencerStoreError::InvalidStatementDelay => ApiError {
            code: StatusCode::UNPROCESSABLE_ENTITY,
            message: "the note is not signed by the order's side, or is not for the first round",
        },
        SequencerStoreError::SequencerKeyFrozen => ApiError {
            code: StatusCode::LOCKED,
            message: "this sequencer key is frozen: a proof that it signed two records was shown; it takes no new orders or pools",
        },
        SequencerStoreError::SequencerNotFrozen => ApiError {
            code: StatusCode::CONFLICT,
            message: "no proof against this sequencer key has been shown",
        },
        SequencerStoreError::InvalidHandover => ApiError {
            code: StatusCode::UNPROCESSABLE_ENTITY,
            message: "the handover is not approved by enough of the pool's key holders for one new key, or does not name the pool's latest head",
        },
        SequencerStoreError::HandoverBlockedByOpenItems => ApiError {
            code: StatusCode::CONFLICT,
            message: "the pool still has something open; it is handed over once nothing is",
        },
        SequencerStoreError::PoolHandedOver => ApiError {
            code: StatusCode::GONE,
            message: "the pool moved to another sequencer key",
        },
        SequencerStoreError::StatementAlreadyDelayed => ApiError {
            code: StatusCode::CONFLICT,
            message: "this side already filed a note that its statement was delayed",
        },
        SequencerStoreError::InvalidEvidence => ApiError {
            code: StatusCode::UNPROCESSABLE_ENTITY,
            message: "the evidence does not fit this order, round or its judges, or is not signed by that side",
        },
        SequencerStoreError::EvidenceAlreadyFiled => ApiError {
            code: StatusCode::CONFLICT,
            message: "this side has already filed other evidence for this round",
        },
        SequencerStoreError::EvidenceWindowClosed => ApiError {
            code: StatusCode::CONFLICT,
            message: "the evidence window is closed for this side",
        },
        SequencerStoreError::EvidenceWindowOpen => ApiError {
            code: StatusCode::CONFLICT,
            message: "votes open when both sides have filed or 12 hours after the draw",
        },
        SequencerStoreError::VoteForSilentParty => ApiError {
            code: StatusCode::CONFLICT,
            message: "a side that filed no evidence while the other side did cannot win",
        },
        SequencerStoreError::RailNotListed => ApiError {
            code: StatusCode::CONFLICT,
            message: "the offer's rail is not on the provider's rails list in that currency",
        },
        SequencerStoreError::ProviderNotAdmitted => ApiError {
            code: StatusCode::FORBIDDEN,
            message: "provider is not admitted",
        },
        SequencerStoreError::InvalidPaymentPreimage => ApiError {
            code: StatusCode::UNPROCESSABLE_ENTITY,
            message: "the preimage does not hash to the payment hash in the order's Terms",
        },
        SequencerStoreError::UnknownLedgerHead => ApiError {
            code: StatusCode::NOT_FOUND,
            message: "the pool has no signed head with this hash",
        },
        SequencerStoreError::InvalidHeadCountersignature => ApiError {
            code: StatusCode::FORBIDDEN,
            message: "the countersignature is not one of this pool's key holders' over this head",
        },
        SequencerStoreError::TopUpNotOpen => ApiError {
            code: StatusCode::CONFLICT,
            message: "the pool has no top-up in progress",
        },
        SequencerStoreError::InvalidTopUpSignature => ApiError {
            code: StatusCode::FORBIDDEN,
            message: "the signature is not one of the pool's committee keys' over the top-up transaction",
        },
        SequencerStoreError::InvalidTopUpWitness => ApiError {
            code: StatusCode::CONFLICT,
            message: "the witness is not for one of the provider's inputs, or the top-up was already broadcast",
        },
        SequencerStoreError::PoolRetired => ApiError {
            code: StatusCode::CONFLICT,
            message: "pool collateral has moved to a successor pool; new orders go there",
        },
        SequencerStoreError::CommitteeSeatsMissing => ApiError {
            code: StatusCode::CONFLICT,
            message: "pool has a committee on Bitcoin but no checked seat record for every key",
        },
        SequencerStoreError::JudgingDutyHold => ApiError {
            code: StatusCode::FORBIDDEN,
            message: "payer skipped too many judging draws; new orders are held until it serves on a case",
        },
        SequencerStoreError::RateLimited => ApiError {
            code: StatusCode::TOO_MANY_REQUESTS,
            message: "request limit reached",
        },
        _ => ApiError {
            code: StatusCode::INTERNAL_SERVER_ERROR,
            message: "sequencer could not process request",
        },
    }
}

fn bad_request() -> ApiError {
    ApiError {
        code: StatusCode::BAD_REQUEST,
        message: "invalid request",
    }
}
fn required_env(name: &str) -> Result<String, Box<dyn std::error::Error>> {
    env::var(name).map_err(|_| format!("missing required environment variable {name}").into())
}
fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn decode_fixed<const N: usize>(value: &str) -> Result<[u8; N], ()> {
    decode_hex(value)?.try_into().map_err(|_| ())
}
fn decode_config_fixed<const N: usize>(value: &str) -> Result<[u8; N], Box<dyn std::error::Error>> {
    decode_fixed(value).map_err(|()| "expected fixed-length hexadecimal value".into())
}
fn decode_hex(value: &str) -> Result<Vec<u8>, ()> {
    if value.len() % 2 != 0 {
        return Err(());
    }
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).map_err(|_| ()))
        .collect()
}
fn encode_hex(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn frozen_json(frozen: &absl_adapters::sequencer::FrozenKey) -> serde_json::Value {
    json!({
        "sequencer_key": encode_hex(&frozen.sequencer_key),
        "conflict": frozen.conflict,
        "filed_at": frozen.filed_at,
        "fault_hex": encode_hex(&frozen.fault),
    })
}

fn handover_json(record: &absl_adapters::sequencer::HandoverRecord) -> serde_json::Value {
    let approved = &record.approved;
    json!({
        "pool_id": encode_hex(&approved.pool_id),
        "old_sequencer_key": encode_hex(&approved.old_sequencer_key),
        "new_sequencer_key": encode_hex(&approved.new_sequencer_key),
        "fault_hash": encode_hex(&approved.fault_hash),
        "last_head_hash": encode_hex(&approved.last_head_hash),
        "approved_by": approved.approved_by.iter().map(|key| encode_hex(key)).collect::<Vec<_>>(),
        "approvals_hex": record
            .approvals
            .iter()
            .filter_map(|approval| approval.encode().ok())
            .map(|bytes| encode_hex(&bytes))
            .collect::<Vec<_>>(),
        "recorded_at": record.recorded_at,
    })
}

/// Public: this service's key, whether it is frozen, and when its timers
/// last ran. A watchdog reads this to raise an alarm when the service stops.
async fn sequencer_status(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let key = state.store.sequencer_key();
    let frozen = state.store.frozen_key(key).map_err(map_store_error)?;
    let pools = state.store.pool_ids().map_err(map_store_error)?;
    let moved = state.store.handed_over_pools().map_err(map_store_error)?;
    let block_run = LAST_BLOCK_RUN.load(Ordering::Relaxed);
    let monitor_run = LAST_MONITOR_RUN.load(Ordering::Relaxed);
    Ok(Json(json!({
        "sequencer_key": encode_hex(&key),
        "frozen": frozen.as_ref().map(frozen_json),
        "now": unix_time(),
        "started_at": STARTED_AT.load(Ordering::Relaxed),
        "last_block_run_at": (block_run > 0).then_some(block_run),
        "last_monitor_run_at": (monitor_run > 0).then_some(monitor_run),
        "pools": pools.len(),
        "pools_handed_over": moved.len(),
    })))
}

/// Anyone shows two heads one sequencer key signed that cannot both be true.
/// Against this service's own key, the key is frozen from now on: no new
/// orders, no new pools. Refunds, judging, renewals and exits go on.
async fn report_fault(
    State(state): State<AppState>,
    Json(body): Json<FaultBody>,
) -> Result<impl IntoResponse, ApiError> {
    let fault = SequencerFaultV1::decode(&decode_hex(&body.fault_hex).map_err(|_| bad_request())?)
        .map_err(|_| ApiError {
            code: StatusCode::UNPROCESSABLE_ENTITY,
            message: "the two heads are not a proof that one sequencer key signed two records",
        })?;
    let frozen = state
        .store
        .report_fault(&fault, unix_time())
        .map_err(map_store_error)?;
    let ours = frozen.sequencer_key == state.store.sequencer_key();
    if ours {
        eprintln!(
            "SEQUENCER KEY FROZEN: a proof ({}) that this key signed two records was shown; no new orders or pools from now on",
            frozen.conflict
        );
    }
    let mut answer = frozen_json(&frozen);
    answer["this_service"] = json!(ours);
    Ok((StatusCode::CREATED, Json(answer)))
}

/// Public: where a pool's move to another sequencer key stands.
async fn pool_handover(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let record = state
        .store
        .handover(pool_id)
        .map_err(map_store_error)?
        .ok_or(ApiError {
            code: StatusCode::NOT_FOUND,
            message: "this pool has not moved between sequencer keys",
        })?;
    Ok(Json(handover_json(&record)))
}

/// The frozen service hands a pool to the key its key holders approved, once
/// nothing is open in it. It then does nothing more for the pool.
async fn hand_over_pool(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
    Json(body): Json<HandoverBody>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let (fault, approvals) = body.parse().ok_or_else(bad_request)?;
    if approvals
        .iter()
        .any(|approval| approval.record.pool_id != pool_id)
    {
        return Err(bad_request());
    }
    let record = state
        .store
        .hand_over_pool(&fault, &approvals, unix_time())
        .map_err(map_store_error)?;
    eprintln!(
        "pool {} handed over to sequencer key {}",
        encode_hex(&pool_id),
        encode_hex(&record.approved.new_sequencer_key)
    );
    Ok(Json(handover_json(&record)))
}
