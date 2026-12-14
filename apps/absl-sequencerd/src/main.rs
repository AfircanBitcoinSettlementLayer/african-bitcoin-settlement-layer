use std::{
    env,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use absl_adapters::{
    bitcoin::{
        BitcoinCollateralVerifier, BitcoinVerificationError, CollateralState,
        PoolCollateralRequest, SqliteOutpointRegistry,
    },
    bitcoin_core::{BitcoinCoreClient, BitcoinCoreQuorumVerifier},
    bitcoin_script::Block7KeyProfileV1,
    sequencer::{PayerStanding, QueueReceipt, SequencerStoreError, SqliteSequencerStore},
};
use absl_protocol::{
    order_intent::SignedOrderIntentV1,
    payer_registration::SignedPayerRegistrationV1,
    pool_lifecycle::{PoolOrderActionV1, SignedPoolLifecycleEventV1},
    pool_registration::{PoolOutPointV1, PoolRegistrationV1, SignedPoolRegistrationV1},
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use miniscript::bitcoin::Network;
use secp256k1::SecretKey;
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Clone)]
struct AppState {
    store: Arc<SqliteSequencerStore>,
    signing_key: Arc<SecretKey>,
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
    nums_tweaks: [String; 3],
    state: String,
    minimum_confirmations: u32,
    key_profile: KeyProfileFile,
    outpoints: Vec<OutpointFile>,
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

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("absl-sequencerd: {error}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let database = PathBuf::from(required_env("ABSL_SEQUENCER_DB")?);
    let key_bytes = decode_hex(&required_env("ABSL_SEQUENCER_KEY_HEX")?)
        .map_err(|_| "ABSL_SEQUENCER_KEY_HEX must be valid even-length hex")?;
    let secret = SecretKey::from_slice(&key_bytes)?;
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
    let (verifier, monitor_requests, recheck_interval) = bitcoin_monitor_config(registry.clone())?;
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
    let state = AppState {
        store: store.clone(),
        signing_key: Arc::new(secret),
    };
    let worker_key = state.signing_key.clone();

    let bind: SocketAddr = env::var("ABSL_SEQUENCER_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8090".into())
        .parse()?;
    if !bind.ip().is_loopback() && env::var("ABSL_SEQUENCER_ALLOW_REMOTE").as_deref() != Ok("1") {
        return Err("remote bind requires ABSL_SEQUENCER_ALLOW_REMOTE=1; configure authentication and TLS before exposing this prototype".into());
    }
    let app = Router::new()
        .route(
            "/healthz",
            get(|| async {
                Json(json!({"ok": true, "service": "absl-sequencerd", "production_ready": false}))
            }),
        )
        .route("/v1/pools", post(register_pool))
        .route("/v1/payers", post(register_payer))
        .route("/v1/payers/{payer_key}", get(payer_status))
        .route("/v1/intents", post(submit_intent))
        .route(
            "/v1/pools/{pool_id}/orders/{order_id}/actions",
            post(submit_order_action),
        )
        .route("/v1/pools/{pool_id}/events", get(pool_events))
        .route("/v1/pools/{pool_id}/head", get(pool_head))
        .route("/v1/pools/{pool_id}/blocks/{sequence}", get(get_block))
        .route(
            "/v1/pools/{pool_id}/orders/{order_id}/block",
            get(order_block),
        )
        .layer(DefaultBodyLimit::max(4 * 1024))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(bind).await?;
    eprintln!("absl-sequencerd listening on {bind}; prototype only, not for real funds");
    let worker_store = store;
    tokio::spawn(async move {
        batch_worker(worker_store, worker_key).await;
    });
    let monitor_verifier = verifier.clone();
    tokio::spawn(async move {
        revalidation_worker(
            monitor_verifier,
            registry,
            monitor_requests,
            recheck_interval,
        )
        .await;
    });
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

fn bitcoin_monitor_config(
    registry: Arc<SqliteOutpointRegistry>,
) -> Result<
    (
        Arc<BitcoinCoreQuorumVerifier>,
        Vec<PoolCollateralRequest>,
        Duration,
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
    let monitor_path = required_env("ABSL_COLLATERAL_POOLS_FILE")?;
    let raw = std::fs::read_to_string(monitor_path)?;
    let file: CollateralMonitorFile = serde_json::from_str(&raw)?;
    let requests = file
        .pools
        .into_iter()
        .map(parse_pool_request)
        .collect::<Result<Vec<_>, _>>()?;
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
    Ok((verifier, requests, Duration::from_secs(seconds)))
}

fn parse_pool_request(
    file: CollateralPoolFile,
) -> Result<PoolCollateralRequest, Box<dyn std::error::Error>> {
    if file.state != "C" && file.state != "E" && file.state != "F" {
        return Err("collateral pool state must be C, E, or F".into());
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
        nums_tweaks: file
            .nums_tweaks
            .iter()
            .map(|value| decode_config_fixed::<32>(value))
            .collect::<Result<Vec<_>, _>>()?
            .try_into()
            .map_err(|_| "expected three NUMS tweaks")?,
        state: match file.state.as_str() {
            "C" => CollateralState::C,
            "E" => CollateralState::E,
            _ => CollateralState::F,
        },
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

fn verify_or_revalidate(
    verifier: &BitcoinCoreQuorumVerifier,
    registry: &SqliteOutpointRegistry,
    request: &PoolCollateralRequest,
) -> Result<(), BitcoinVerificationError> {
    if registry
        .pool_has_registered_outpoints(request.chain_genesis_hash, request.pool_id)
        .map_err(|_| BitcoinVerificationError::Unavailable)?
    {
        verifier.revalidate_active_pool(request)?;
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

async fn revalidation_worker(
    verifier: Arc<BitcoinCoreQuorumVerifier>,
    registry: Arc<SqliteOutpointRegistry>,
    requests: Vec<PoolCollateralRequest>,
    interval: Duration,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        for request in &requests {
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
                    if let Err(error) =
                        store.commit_next_block(pool, window_start, committed_at, &key)
                    {
                        eprintln!("pool block commit failed; pool remains fail-closed: {error}");
                    }
                }
            }
            Err(error) => eprintln!("could not enumerate pools; no blocks committed: {error}"),
        }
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
        SequencerStoreError::ReplayedIntent => ApiError {
            code: StatusCode::CONFLICT,
            message: "wallet nonce already used",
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
