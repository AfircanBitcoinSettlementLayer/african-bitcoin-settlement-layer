//! Standby sequencers (Way 2): a standby copies the active service's public
//! record for the pools it backs, and when the active service is silent for
//! the pool's silence, it asks the pools' key holders to confirm. With as
//! many confirmations as a pool's collateral needs, it registers the pool's
//! free notes under its own key and carries the pool on.
//!
//! Configured with `ABSL_STANDBY_FILE`, a JSON file
//! `{"active": "host:port", "pools": [pool entry, ...]}`, and
//! `ABSL_TAKEOVER_SILENCE_SECS` (default 600). The active service is silent
//! when it does not answer, or its one-minute block timer has not run for
//! three minutes.
//!
//! Orders open at the active service when it went silent are carried over
//! too. While the active service runs, the standby copies what it needs to
//! finish them safely, from `GET /v1/pools/{pool}/carry`, a route only the
//! pool's standbys may read. At the takeover it adopts the old pool to
//! finish those orders under its own key; the old pool takes no new orders.

use std::{
    collections::HashMap,
    io::{Read, Write},
    net::{TcpStream, ToSocketAddrs},
    sync::{Arc, Mutex},
    time::Duration,
};

use absl_adapters::{
    bitcoin::BitcoinCollateralVerifier,
    sequencer::{CarrySnapshot, SqliteSequencerStore, TakeoverRecord},
};
use absl_protocol::{
    pool_registration::{PoolOutPointV1, PoolRegistrationV1},
    sequencer_takeover::{
        DEFAULT_TAKEOVER_SILENCE_SECONDS, SignedSequencerTakeoverV1, sign_carry_read,
        verify_carry_read,
    },
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use miniscript::bitcoin::hashes::Hash;
use secp256k1::SecretKey;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    ApiError, AppState, CollateralPoolFile, HexBody, OperatorContext, append_pool_to_file,
    bad_request, decode_fixed, decode_hex, encode_hex, map_store_error, parse_pool_entry,
    unix_time,
};

/// The active service counts as silent when its block timer is older.
const BLOCK_TIMER_STALE_SECONDS: u64 = 180;

/// A standby as a pool entry names it.
#[derive(Clone, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StandbyFile {
    pub sequencer_key: String,
    /// The standby's address, `host:port`.
    pub service: String,
}

pub(crate) fn parse_standbys(files: &[StandbyFile]) -> Result<Vec<([u8; 32], String)>, ()> {
    files
        .iter()
        .map(|file| {
            Ok((
                decode_fixed::<32>(&file.sequencer_key)?,
                file.service.clone(),
            ))
        })
        .collect()
}

/// The silence a takeover must wait, here and in the confirmations.
pub(crate) fn min_silence() -> u64 {
    std::env::var("ABSL_TAKEOVER_SILENCE_SECS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_TAKEOVER_SILENCE_SECONDS)
}

pub(crate) struct StandbyConfig {
    pub active: String,
    pub entries: Vec<Value>,
    pub silence_seconds: u64,
    pub poll: Duration,
}

impl StandbyConfig {
    pub(crate) fn from_env() -> Result<Option<Self>, Box<dyn std::error::Error>> {
        let Ok(path) = std::env::var("ABSL_STANDBY_FILE") else {
            return Ok(None);
        };
        let file: Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
        let active = file["active"]
            .as_str()
            .ok_or("the standby file has no active service")?
            .to_owned();
        let entries = file["pools"]
            .as_array()
            .ok_or("the standby file has no pools")?
            .clone();
        let poll = std::env::var("ABSL_STANDBY_POLL_SECS")
            .ok()
            .and_then(|value| value.parse().ok())
            .filter(|value| *value > 0)
            .unwrap_or(15);
        Ok(Some(Self {
            active,
            entries,
            silence_seconds: min_silence(),
            poll: Duration::from_secs(poll),
        }))
    }
}

/// One HTTP request to another service; the status and the JSON answer.
pub(crate) fn http(
    method: &str,
    service: &str,
    path: &str,
    body: &str,
) -> Result<(u16, Value), String> {
    http_with(method, service, path, body, "")
}

/// [`http`] with extra header lines, each ending in `\r\n`.
fn http_with(
    method: &str,
    service: &str,
    path: &str,
    body: &str,
    headers: &str,
) -> Result<(u16, Value), String> {
    let address = service
        .to_socket_addrs()
        .ok()
        .and_then(|mut addresses| addresses.next())
        .ok_or_else(|| format!("`{service}` is not a host:port address"))?;
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(5))
        .map_err(|error| error.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .map_err(|error| error.to_string())?;
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {service}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{headers}Connection: close\r\n\r\n{body}",
        body.len()
    )
    .map_err(|error| error.to_string())?;
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .map_err(|error| error.to_string())?;
    let text = String::from_utf8_lossy(&response);
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or("no HTTP status")?;
    let payload = text
        .split_once("\r\n\r\n")
        .map_or("", |(_, payload)| payload);
    Ok((status, serde_json::from_str(payload).unwrap_or(Value::Null)))
}

/// Takeover requests this standby has open, for the key holders to read.
static OPEN_TAKEOVERS: Mutex<Vec<Value>> = Mutex::new(Vec::new());

/// What the standby last copied of one pool from the active service.
#[derive(Default)]
struct Copy {
    latest_pool: Option<String>,
    active_key: Option<[u8; 32]>,
    last_alive_at: Option<u64>,
    last_head_hash: [u8; 32],
    fee_reserve_sats: u64,
    /// Free notes as (txid in wire order, vout).
    free_notes: Vec<([u8; 32], u32)>,
    done: bool,
}

fn txid_wire(display: &str) -> Option<[u8; 32]> {
    let mut bytes: [u8; 32] = decode_fixed::<32>(display).ok()?;
    bytes.reverse();
    Some(bytes)
}

/// Whether the active service answers and its block timer runs.
fn active_alive(active: &str) -> Option<[u8; 32]> {
    let (status, answer) = http("GET", active, "/v1/sequencer", "").ok()?;
    if status != 200 {
        return None;
    }
    let now = answer["now"].as_u64()?;
    // A service that has just started has not run its block timer yet.
    let block_run = answer["last_block_run_at"]
        .as_u64()
        .or_else(|| answer["started_at"].as_u64())?;
    if now.saturating_sub(block_run) > BLOCK_TIMER_STALE_SECONDS {
        return None;
    }
    decode_fixed::<32>(answer["sequencer_key"].as_str()?).ok()
}

/// Copy the pool's latest state while the active service runs.
fn copy_pool(active: &str, entry_pool: &str, copy: &mut Copy) -> Result<(), String> {
    let mut pool = copy
        .latest_pool
        .clone()
        .unwrap_or_else(|| entry_pool.to_owned());
    let mut status = Value::Null;
    for _ in 0..1_000 {
        let (code, answer) = http("GET", active, &format!("/v1/pools/{pool}/status"), "")?;
        if code != 200 {
            return Err(format!("pool status answered {code}"));
        }
        match answer["successor_pool_id"].as_str() {
            Some(next) if next != pool => pool = next.to_owned(),
            _ => {
                status = answer;
                break;
            }
        }
    }
    let (code, notes) = http("GET", active, &format!("/v1/pools/{pool}/renewal"), "")?;
    if code != 200 {
        return Err(format!("the notes answered {code}"));
    }
    let free = notes["notes"]
        .as_array()
        .ok_or("no notes")?
        .iter()
        .filter(|note| note["held_by_an_order"] != true)
        .map(|note| {
            Some((
                txid_wire(note["txid"].as_str()?)?,
                u32::try_from(note["vout"].as_u64()?).ok()?,
            ))
        })
        .collect::<Option<Vec<_>>>()
        .ok_or("a note is unreadable")?;
    let (code, head) = http("GET", active, &format!("/v1/pools/{pool}/head/signed"), "")?;
    copy.last_head_hash = match code {
        200 => head["head_hash"]
            .as_str()
            .and_then(|hash| decode_fixed::<32>(hash).ok())
            .ok_or("no head hash")?,
        _ => [0; 32],
    };
    copy.fee_reserve_sats = status["fee_reserve_sats"]
        .as_u64()
        .unwrap_or(copy.fee_reserve_sats);
    copy.free_notes = free;
    copy.latest_pool = Some(pool);
    Ok(())
}

/// Copy what this standby needs to finish the pool's open orders.
fn fetch_carry(
    active: &str,
    pool: &str,
    signing_key: &SecretKey,
    standby_key: &[u8; 32],
) -> Result<CarrySnapshot, String> {
    let pool_id = decode_fixed::<32>(pool).map_err(|()| "bad pool id")?;
    let at = unix_time();
    let signature =
        sign_carry_read(&pool_id, at, signing_key).map_err(|error| error.to_string())?;
    let header = format!(
        "X-ABSL-Standby: {} {at} {}\r\n",
        encode_hex(standby_key),
        encode_hex(&signature)
    );
    let (code, answer) = http_with("GET", active, &format!("/v1/pools/{pool}/carry"), "", &header)?;
    if code != 200 {
        return Err(format!("the open orders answered {code}"));
    }
    CarrySnapshot::from_json(&answer).map_err(|error| error.to_string())
}

/// After a takeover, watch the notes the adopted pool's open orders hold on
/// this service's own nodes, as a pool of its own.
fn watch_adopted(
    store: &SqliteSequencerStore,
    operator: &OperatorContext,
    entry: &Value,
    old_pool: [u8; 32],
) -> Result<usize, String> {
    let Some(notes) = store
        .pool_notes(old_pool)
        .map_err(|error| error.to_string())?
    else {
        return Ok(0);
    };
    if notes.notes.is_empty() {
        return Ok(0);
    }
    // The pool's id names all the notes it opened with; it keeps that id
    // while it holds fewer.
    let file: CollateralPoolFile =
        serde_json::from_value(entry.clone()).map_err(|error| error.to_string())?;
    let (mut request, _) = parse_pool_entry(file).map_err(|error| error.to_string())?;
    request.pool_id = old_pool;
    request.outpoints = notes
        .notes
        .iter()
        .map(|note| PoolOutPointV1 {
            txid: note.outpoint.txid.to_byte_array(),
            vout: note.outpoint.vout,
        })
        .collect();
    operator
        .verifier
        .verify_successor_collateral(&request)
        .map_err(|error| error.reason_code().to_owned())?;
    if let Ok(mut added) = operator.newly_registered.lock() {
        added.push(request);
    }
    // Not saved to the pools file: its id names more notes than it holds.
    // The standby watches it again from its database when it starts.
    Ok(notes.notes.len())
}

/// Register the pool's free notes under this service's key.
fn carry_on(
    store: &SqliteSequencerStore,
    operator: &OperatorContext,
    signing_key: &SecretKey,
    entry: &Value,
    copy: &Copy,
    confirmations: &[SignedSequencerTakeoverV1],
    silence: u64,
) -> Result<(String, u64), String> {
    let old_pool: [u8; 32] = decode_fixed::<32>(copy.latest_pool.as_deref().unwrap_or_default())
        .map_err(|()| "no pool")?;
    let mut new_entry = entry.clone();
    let outpoints: Vec<PoolOutPointV1> = copy
        .free_notes
        .iter()
        .map(|(txid, vout)| PoolOutPointV1 {
            txid: *txid,
            vout: *vout,
        })
        .collect();
    let chain = decode_fixed::<32>(entry["chain_genesis_hash"].as_str().unwrap_or_default())
        .map_err(|()| "no chain")?;
    let provider = decode_fixed::<32>(entry["provider_key"].as_str().unwrap_or_default())
        .map_err(|()| "no provider key")?;
    let policy = decode_fixed::<32>(entry["collateral_policy_hash"].as_str().unwrap_or_default())
        .map_err(|()| "no policy hash")?;
    let new_pool = PoolRegistrationV1::derive_pool_id(
        &chain,
        &provider,
        &policy,
        &PoolRegistrationV1::outpoint_set_commitment(&outpoints)
            .map_err(|error| error.to_string())?,
    );
    new_entry["pool_id"] = json!(encode_hex(&new_pool));
    new_entry["outpoints"] = json!(
        outpoints
            .iter()
            .map(|outpoint| json!({"txid": encode_hex(&outpoint.txid), "vout": outpoint.vout}))
            .collect::<Vec<_>>()
    );
    let file: CollateralPoolFile =
        serde_json::from_value(new_entry.clone()).map_err(|error| error.to_string())?;
    let standbys = parse_standbys(&file.standbys).map_err(|()| "bad standbys")?;
    let standby_keys: Vec<[u8; 32]> = standbys.iter().map(|(key, _)| *key).collect();
    let (request, seats) = parse_pool_entry(file).map_err(|error| error.to_string())?;
    store
        .record_committee_seats(&request, &seats, unix_time())
        .map_err(|error| error.to_string())?;
    let collateral = operator
        .verifier
        .verify_successor_collateral(&request)
        .map_err(|error| error.reason_code().to_owned())?
        .collateral_sats;
    let cap = collateral
        .checked_sub(copy.fee_reserve_sats)
        .ok_or("the collateral is below the fee reserve")?
        / 2;
    let (registration, _) = store
        .take_over_silent_pool(
            old_pool,
            &request,
            copy.fee_reserve_sats,
            cap,
            &seats,
            &standby_keys,
            silence,
            confirmations,
            unix_time(),
            operator.verifier.as_ref(),
            signing_key,
        )
        .map_err(|error| error.to_string())?;
    // The other standbys stay standbys of the pool now carried on here.
    let remaining: Vec<([u8; 32], String)> = standbys
        .into_iter()
        .filter(|(key, _)| *key != store.sequencer_key())
        .collect();
    if !remaining.is_empty() {
        let _ = store.record_standbys(new_pool, &remaining);
    }
    if let Ok(mut added) = operator.newly_registered.lock() {
        added.push(request);
    }
    let _ = append_pool_to_file(&operator.pools_file, &new_entry);
    // The orders open at the silent service are finished here.
    match store.adopt_carried_orders(old_pool, unix_time()) {
        Ok(orders) => {
            let held = watch_adopted(store, operator, entry, old_pool).unwrap_or_else(|reason| {
                eprintln!(
                    "standby: the notes of the orders carried from pool {} are not watched yet: {reason}",
                    encode_hex(&old_pool)
                );
                0
            });
            eprintln!(
                "CARRIED: this standby finishes {} order(s) left open in pool {}, backed by {held} note(s)",
                orders.len(),
                encode_hex(&old_pool)
            );
        }
        Err(error) => eprintln!(
            "standby: the orders open in pool {} stay with the silent service: {error}",
            encode_hex(&old_pool)
        ),
    }
    Ok((encode_hex(&new_pool), registration.record.collateral_sats))
}

pub(crate) async fn standby_worker(
    store: Arc<SqliteSequencerStore>,
    operator: Arc<OperatorContext>,
    signing_key: Arc<SecretKey>,
    config: StandbyConfig,
) {
    let mut copies: HashMap<String, Copy> = HashMap::new();
    // Pools adopted before a restart are watched again.
    {
        let store = store.clone();
        let operator = operator.clone();
        let entries = config.entries.clone();
        let _ = tokio::task::spawn_blocking(move || {
            for pool in store.adopted_pools().unwrap_or_default() {
                let Ok(Some(registration)) = store.pool_registration(pool) else {
                    continue;
                };
                let provider = encode_hex(&registration.record.provider_key);
                if let Some(entry) = entries
                    .iter()
                    .find(|entry| entry["provider_key"].as_str() == Some(provider.as_str()))
                {
                    if let Err(reason) = watch_adopted(&store, &operator, entry, pool) {
                        eprintln!(
                            "standby: the notes of adopted pool {} are not watched: {reason}",
                            encode_hex(&pool)
                        );
                    }
                }
            }
        })
        .await;
    }
    let mut ticker = tokio::time::interval(config.poll);
    let config = Arc::new(config);
    loop {
        ticker.tick().await;
        let store = store.clone();
        let operator = operator.clone();
        let signing_key = signing_key.clone();
        let config = config.clone();
        let mut taken = std::mem::take(&mut copies);
        copies = tokio::task::spawn_blocking(move || {
            standby_round(&store, &operator, &signing_key, &config, &mut taken);
            taken
        })
        .await
        .unwrap_or_default();
    }
}

fn standby_round(
    store: &SqliteSequencerStore,
    operator: &OperatorContext,
    signing_key: &SecretKey,
    config: &StandbyConfig,
    copies: &mut HashMap<String, Copy>,
) {
    let now = unix_time();
    let alive = active_alive(&config.active);
    let mut open = Vec::new();
    for entry in &config.entries {
        let Some(entry_pool) = entry["pool_id"].as_str() else {
            continue;
        };
        let copy = copies.entry(entry_pool.to_owned()).or_default();
        if copy.done {
            continue;
        }
        if let Some(key) = alive {
            match copy_pool(&config.active, entry_pool, copy) {
                Ok(()) => {
                    copy.active_key = Some(key);
                    copy.last_alive_at = Some(now);
                    // The copy of the open orders is read after the head, so
                    // its head is the newest the active service signed.
                    let pool = copy.latest_pool.clone().unwrap_or_default();
                    match fetch_carry(&config.active, &pool, signing_key, &store.sequencer_key())
                    {
                        Ok(snapshot) => {
                            copy.last_head_hash = snapshot.head_hash;
                            if let Err(error) = store.store_carry_snapshot(&snapshot, now) {
                                eprintln!("standby: could not keep the open orders of pool {pool}: {error}");
                            }
                        }
                        Err(reason) => {
                            eprintln!("standby: could not copy the open orders of pool {pool}: {reason}");
                        }
                    }
                }
                Err(reason) => eprintln!("standby: could not copy pool {entry_pool}: {reason}"),
            }
            continue;
        }
        let (Some(last_alive), Some(old_key), Some(pool)) = (
            copy.last_alive_at,
            copy.active_key,
            copy.latest_pool.clone(),
        ) else {
            continue;
        };
        if now.saturating_sub(last_alive) < config.silence_seconds {
            continue;
        }
        open.push(json!({
            "pool_id": pool,
            "entry_pool_id": entry_pool,
            "old_sequencer_key": encode_hex(&old_key),
            "new_sequencer_key": encode_hex(&store.sequencer_key()),
            "last_head_hash": encode_hex(&copy.last_head_hash),
            "last_seen_alive_at": last_alive,
            "silence_seconds": config.silence_seconds,
        }));
        let Ok(pool_id) = decode_fixed::<32>(&pool) else {
            continue;
        };
        let confirmations = store.takeover_confirmations(pool_id).unwrap_or_default();
        let committee = entry["key_profile"]["committee_keys"]
            .as_array()
            .map_or(0, Vec::len);
        let needed = threshold_for(committee);
        if needed == 0 || confirmations.len() < needed {
            continue;
        }
        match carry_on(
            store,
            operator,
            signing_key,
            entry,
            copy,
            &confirmations,
            config.silence_seconds,
        ) {
            Ok((new_pool, collateral)) => {
                eprintln!(
                    "TAKEOVER: this standby carries pool {pool} on as {new_pool} with {collateral} sats; the silent service's key was {}",
                    encode_hex(&old_key)
                );
                copy.done = true;
                open.pop();
            }
            Err(reason) => eprintln!("standby: takeover of pool {pool} not done yet: {reason}"),
        }
    }
    if let Ok(mut shown) = OPEN_TAKEOVERS.lock() {
        *shown = open;
    }
}

/// As many key holders as the pool's collateral needs to spend: the
/// stages' rules (2 of 3, 4 of 5, 6 of 9). The store checks it again.
fn threshold_for(key_holders: usize) -> usize {
    match key_holders {
        3 => 2,
        5 => 4,
        9 => 6,
        _ => 0,
    }
}

/// The active service asks its pools' standbys whether one took a pool over
/// while it was silent, and if the key holders' confirmations hold, it does
/// nothing more for that pool.
pub(crate) fn learn_takeovers(store: &SqliteSequencerStore, pools: &[[u8; 32]]) {
    for pool in pools {
        let Ok(standbys) = store.standbys(*pool) else {
            continue;
        };
        if standbys.is_empty() || matches!(store.takeover(*pool), Ok(Some(_))) {
            continue;
        }
        for (_, service) in standbys {
            let Ok((200, answer)) = http(
                "GET",
                &service,
                &format!("/v1/pools/{}/takeover", encode_hex(pool)),
                "",
            ) else {
                continue;
            };
            let confirmations: Option<Vec<SignedSequencerTakeoverV1>> =
                answer["confirmations_hex"].as_array().map(|list| {
                    list.iter()
                        .filter_map(|text| {
                            SignedSequencerTakeoverV1::decode(&decode_hex(text.as_str()?).ok()?)
                                .ok()
                        })
                        .collect()
                });
            let Some(confirmations) = confirmations else {
                continue;
            };
            if let Ok(record) =
                store.record_takeover_out(&confirmations, min_silence(), unix_time())
            {
                eprintln!(
                    "pool {} was taken over by standby key {} while this service was silent; it does nothing more for it",
                    encode_hex(pool),
                    encode_hex(&record.approved.new_sequencer_key)
                );
                break;
            }
        }
    }
}

fn takeover_json(record: &TakeoverRecord) -> Value {
    let approved = &record.approved;
    json!({
        "pool_id": encode_hex(&approved.pool_id),
        "new_pool_id": record.new_pool_id.as_ref().map(|pool| encode_hex(pool)),
        "old_sequencer_key": encode_hex(&approved.old_sequencer_key),
        "new_sequencer_key": encode_hex(&approved.new_sequencer_key),
        "last_head_hash": encode_hex(&approved.last_head_hash),
        "approved_by": approved.approved_by.iter().map(|key| encode_hex(key)).collect::<Vec<_>>(),
        "confirmations_hex": record
            .approvals
            .iter()
            .filter_map(|approval| approval.encode().ok())
            .map(|bytes| encode_hex(&bytes))
            .collect::<Vec<_>>(),
        "recorded_at": record.recorded_at,
    })
}

/// Public: the pool's standby sequencers, in order.
pub(crate) async fn pool_standbys(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let standbys = state.store.standbys(pool_id).map_err(map_store_error)?;
    Ok(Json(json!({
        "pool_id": pool_hex,
        "standbys": standbys
            .iter()
            .map(|(key, service)| json!({"sequencer_key": encode_hex(key), "service": service}))
            .collect::<Vec<_>>(),
    })))
}

/// Public: where a pool's move to a standby stands, on either side.
pub(crate) async fn pool_takeover(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let record = state
        .store
        .takeover(pool_id)
        .map_err(map_store_error)?
        .ok_or(ApiError {
            code: StatusCode::NOT_FOUND,
            message: "no standby has taken this pool over",
        })?;
    let mut answer = takeover_json(&record);
    // Here the standby finishes the old pool's open orders: anyone checking
    // the record needs to know where its key took over.
    if let Ok(Some(events)) = state.store.carried_events(pool_id) {
        answer["carried_events"] = json!(events);
    }
    Ok(Json(answer))
}

/// Public: the takeovers this standby is asking the key holders to confirm.
pub(crate) async fn open_takeovers(State(state): State<AppState>) -> impl IntoResponse {
    let open = OPEN_TAKEOVERS
        .lock()
        .map(|open| open.clone())
        .unwrap_or_default();
    let open: Vec<Value> = open
        .into_iter()
        .map(|mut request| {
            let confirmed = request["pool_id"]
                .as_str()
                .and_then(|pool| decode_fixed::<32>(pool).ok())
                .and_then(|pool| state.store.takeover_confirmations(pool).ok())
                .map_or(0, |list| list.len());
            request["confirmations"] = json!(confirmed);
            request
        })
        .collect();
    Json(json!({"sequencer_key": encode_hex(&state.store.sequencer_key()), "takeovers": open}))
}

/// A key holder's confirmation that this standby may take the pool over.
pub(crate) async fn confirm_takeover(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
    Json(body): Json<HexBody>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let confirmation = SignedSequencerTakeoverV1::decode(
        &decode_hex(&body.record_hex).map_err(|()| bad_request())?,
    )
    .map_err(|_| bad_request())?;
    if confirmation.record.pool_id != pool_id {
        return Err(bad_request());
    }
    let kept = state
        .store
        .add_takeover_confirmation(&confirmation)
        .map_err(map_store_error)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"confirmations": kept.len()})),
    ))
}

/// Standbys only: what a standby needs to finish the pool's open orders.
/// The request carries `X-ABSL-Standby: <key> <unix time> <signature>`, made
/// by one of the pool's standbys in the last five minutes.
pub(crate) async fn pool_carry(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let refused = ApiError {
        code: StatusCode::FORBIDDEN,
        message: "only a standby of this pool may read its open orders",
    };
    let header = headers
        .get("x-absl-standby")
        .and_then(|value| value.to_str().ok())
        .ok_or(ApiError { ..refused })?;
    let mut parts = header.split_whitespace();
    let (Some(key), Some(at), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(refused);
    };
    let (Ok(key), Ok(at), Ok(signature)) = (
        decode_fixed::<32>(key),
        at.parse::<u64>(),
        decode_fixed::<64>(signature),
    ) else {
        return Err(refused);
    };
    let standbys = state.store.standbys(pool_id).map_err(map_store_error)?;
    if !standbys.iter().any(|(standby, _)| *standby == key)
        || !verify_carry_read(&pool_id, at, &key, &signature, unix_time())
    {
        return Err(refused);
    }
    let store = state.store.clone();
    let snapshot = tokio::task::spawn_blocking(move || store.carry_snapshot(pool_id))
        .await
        .map_err(|_| ApiError {
            code: StatusCode::INTERNAL_SERVER_ERROR,
            message: "the copy could not be made",
        })?
        .map_err(|error| match error {
            absl_adapters::sequencer::SequencerStoreError::InvalidCarry => ApiError {
                code: StatusCode::NOT_FOUND,
                message: "the pool has no signed head yet",
            },
            other => map_store_error(other),
        })?;
    Ok(Json(snapshot.to_json()))
}
