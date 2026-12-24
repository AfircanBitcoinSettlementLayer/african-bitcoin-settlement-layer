//! `abslctl keyholder-watch`: a key holder's own watchdog for a pool with
//! standby sequencers.
//!
//! While the active service runs, it notes when it last saw it well, the
//! pool's latest pool id and the latest head. When the active service has
//! been silent for the pool's silence by this key holder's own watch, and a
//! standby named in the pool's entry asks to take over from that same head,
//! it signs an `ABSL-TAKEOVER/1` confirmation and sends it. It confirms one
//! standby per pool and never changes its mind.
//!
//! The key is unlocked once, when the watch starts; then it runs by itself.

use std::{
    thread::sleep,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use absl_protocol::sequencer_takeover::{
    DEFAULT_TAKEOVER_SILENCE_SECONDS, SequencerTakeoverV1, SignedSequencerTakeoverV1,
};
use secp256k1::{Keypair, Secp256k1, SecretKey};
use serde_json::{Value, json};

use crate::{daemon_flag, decode_hex, flag, hex, refuse_unknown, request};

const BLOCK_TIMER_STALE_SECONDS: u64 = 180;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}

fn fixed(text: Option<&str>) -> Option<[u8; 32]> {
    decode_hex(text?)?.try_into().ok()
}

fn number(arguments: &[String], name: &str, default: u64) -> Result<u64, String> {
    flag(arguments, name)?.map_or(Ok(default), |value| {
        value
            .parse::<u64>()
            .ok()
            .filter(|value| *value > 0)
            .ok_or_else(|| format!("{name} must be a whole number of seconds"))
    })
}

/// The active service's key when it answers and its block timer runs.
fn alive(active: &str) -> Option<String> {
    let (status, answer) = request("GET", active, "/v1/sequencer", &[], "").ok()?;
    let now = answer["now"].as_u64()?;
    // A service that has just started has not run its block timer yet.
    let block = answer["last_block_run_at"]
        .as_u64()
        .or_else(|| answer["started_at"].as_u64())?;
    (status == 200 && now.saturating_sub(block) <= BLOCK_TIMER_STALE_SECONDS)
        .then(|| answer["sequencer_key"].as_str().map(str::to_owned))
        .flatten()
}

fn note_alive(
    active: &str,
    entry_pool: &str,
    key: String,
    state: &mut Value,
) -> Result<String, String> {
    let mut pool = state["latest_pool"]
        .as_str()
        .unwrap_or(entry_pool)
        .to_owned();
    for _ in 0..1_000 {
        let (code, answer) = request("GET", active, &format!("/v1/pools/{pool}/status"), &[], "")?;
        if code != 200 {
            return Err(format!("the pool's status answered HTTP {code}"));
        }
        match answer["successor_pool_id"].as_str() {
            Some(next) if next != pool => pool = next.to_owned(),
            _ => break,
        }
    }
    let (code, head) = request(
        "GET",
        active,
        &format!("/v1/pools/{pool}/head/signed"),
        &[],
        "",
    )?;
    let head_hash = match code {
        200 => head["head_hash"].as_str().unwrap_or_default().to_owned(),
        _ => hex(&[0; 32]),
    };
    state["active_key"] = json!(key);
    state["last_alive_at"] = json!(now());
    state["latest_pool"] = json!(pool);
    state["last_head_hash"] = json!(head_hash);
    Ok(format!(
        "pool {pool}, head {}",
        &head_hash[..12.min(head_hash.len())]
    ))
}

fn round(
    active: &str,
    entry: &Value,
    secret: &SecretKey,
    committee_key: [u8; 32],
    silence: u64,
    state: &mut Value,
) -> Result<String, String> {
    let entry_pool = entry["pool_id"]
        .as_str()
        .ok_or("the entry has no pool_id")?;
    if let Some(key) = alive(active) {
        let seen = note_alive(active, entry_pool, key, state)?;
        return Ok(format!("OK the active service runs: {seen}"));
    }
    let Some(last_alive) = state["last_alive_at"].as_u64() else {
        return Ok(
            "SILENT the active service is silent, but this watch never saw it well; it confirms nothing"
                .to_owned(),
        );
    };
    let silent_for = now().saturating_sub(last_alive);
    if silent_for < silence {
        return Ok(format!(
            "SILENT for {silent_for} s; a takeover waits for {silence} s"
        ));
    }
    let pool = state["latest_pool"].as_str().unwrap_or_default().to_owned();
    if let Some(done) = state["confirmed"][&pool].as_str() {
        return Ok(format!(
            "SILENT for {silent_for} s; already confirmed standby {done}"
        ));
    }
    let chain = fixed(entry["chain_genesis_hash"].as_str()).ok_or("the entry has no chain")?;
    for standby in entry["standbys"].as_array().into_iter().flatten() {
        let (Some(key), Some(service)) = (
            standby["sequencer_key"].as_str(),
            standby["service"].as_str(),
        ) else {
            continue;
        };
        let Ok((200, answer)) = request("GET", service, "/v1/takeovers", &[], "") else {
            continue;
        };
        if answer["sequencer_key"].as_str() != Some(key) {
            continue;
        }
        let Some(asked) = answer["takeovers"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|takeover| takeover["pool_id"].as_str() == Some(pool.as_str()))
        else {
            continue;
        };
        if asked["new_sequencer_key"].as_str() != Some(key)
            || asked["old_sequencer_key"] != state["active_key"]
            || asked["last_head_hash"] != state["last_head_hash"]
        {
            println!(
                "  standby {service} asks to take over from another key or head than this watch saw; not confirmed"
            );
            continue;
        }
        let confirmation = SignedSequencerTakeoverV1::sign(
            SequencerTakeoverV1 {
                chain_genesis_hash: chain,
                pool_id: fixed(Some(&pool)).ok_or("bad pool id")?,
                old_sequencer_key: fixed(state["active_key"].as_str()).ok_or("bad active key")?,
                new_sequencer_key: fixed(Some(key)).ok_or("bad standby key")?,
                last_head_hash: fixed(state["last_head_hash"].as_str()).ok_or("bad head")?,
                committee_key,
                last_seen_alive_at: last_alive,
                silence_seconds: silence,
                issued_at: now(),
            },
            secret,
        )
        .map_err(|error| error.to_string())?;
        let body =
            json!({"record_hex": hex(&confirmation.encode().map_err(|error| error.to_string())?)});
        let (code, kept) = request(
            "POST",
            service,
            &format!("/v1/takeovers/{pool}/confirmations"),
            &[],
            &body.to_string(),
        )?;
        if code != 202 {
            return Err(format!(
                "the standby refused the confirmation (HTTP {code}): {}",
                kept["error"].as_str().unwrap_or("no reason given")
            ));
        }
        state["confirmed"][&pool] = json!(key);
        return Ok(format!(
            "CONFIRMED after {silent_for} s of silence: standby {service} may carry pool {pool} on ({} confirmation(s) so far)",
            kept["confirmations"]
        ));
    }
    Ok(format!(
        "SILENT for {silent_for} s; no standby has asked to take over yet"
    ))
}

pub fn keyholder_watch_command(arguments: &[String]) -> Result<(), String> {
    refuse_unknown(
        arguments,
        &[
            "--pool-file",
            "--daemon",
            "--state",
            "--silence",
            "--every",
            "--once",
        ],
    )?;
    let pool_file = flag(arguments, "--pool-file")?.ok_or("--pool-file is required")?;
    let entry: Value = serde_json::from_str(
        &std::fs::read_to_string(pool_file)
            .map_err(|error| format!("cannot read {pool_file}: {error}"))?,
    )
    .map_err(|_| format!("{pool_file} is not a pool entry"))?;
    let active = daemon_flag(arguments)?;
    let state_path = flag(arguments, "--state")?
        .map_or_else(|| format!("{pool_file}.keyholder.json"), str::to_owned);
    let silence = number(arguments, "--silence", DEFAULT_TAKEOVER_SILENCE_SECONDS)?;
    let every = number(arguments, "--every", 30)?;
    let once = arguments.iter().any(|argument| argument == "--once");
    let secret = absl_protocol::keyfile::load_from_env("ABSL_COMMITTEE_KEY")?;
    let committee_key = Keypair::from_secret_key(&Secp256k1::new(), &secret)
        .x_only_public_key()
        .0
        .serialize();
    let ours = hex(&committee_key);
    if !entry["key_profile"]["committee_keys"]
        .as_array()
        .is_some_and(|keys| keys.iter().any(|key| key.as_str() == Some(ours.as_str())))
    {
        return Err("this committee key holds no seat on the pool".to_owned());
    }
    if entry["standbys"].as_array().is_none_or(Vec::is_empty) {
        return Err("the pool entry names no standbys".to_owned());
    }
    let mut state: Value = std::fs::read_to_string(&state_path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_else(|| json!({"confirmed": {}}));
    loop {
        let line = round(&active, &entry, &secret, committee_key, silence, &mut state)
            .unwrap_or_else(|reason| format!("ERROR {reason}"));
        println!("{} {line}", now());
        std::fs::write(&state_path, state.to_string())
            .map_err(|error| format!("cannot write {state_path}: {error}"))?;
        if once {
            return Ok(());
        }
        sleep(Duration::from_secs(every));
    }
}
