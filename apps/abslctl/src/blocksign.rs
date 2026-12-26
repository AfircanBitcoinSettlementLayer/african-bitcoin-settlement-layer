//! `abslctl sign-blocks`: a key holder signs the pool's blocks
//! (ABSL-BLOCKSIGN/1).
//!
//! Every few seconds it reads the block waiting for the pool's key holders
//! and the orders the service lists as waiting. It signs the block only if
//! it follows the block before it and leaves out no order this key holder
//! has seen waiting for longer than two minutes. A payer whose wallet saw no
//! block answer its order after two minutes can send the order here
//! (`--listen`); the key holder hands it to the service and from then on
//! refuses blocks that leave it out. So the service cannot quietly delay or
//! drop an order: the pool's blocks stop until it answers it.
//!
//! The committee key is unlocked once, when the command starts.

use std::{
    collections::HashMap,
    io::{Read, Write},
    net::TcpListener,
    sync::{Arc, Mutex},
    thread::{sleep, spawn},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use absl_protocol::{
    block_signature::{
        BlockSignatureV1, MAX_ORDER_WAIT_SECONDS, PROPOSAL_RETRY_SECONDS, SignedBlockSignatureV1,
    },
    order_intent::SignedOrderIntentV1,
    pool_block::SignedPoolBlockV1,
};
use secp256k1::{Keypair, Secp256k1, SecretKey};
use serde_json::{Value, json};

use crate::{daemon_flag, decode_hex, flag, hex, refuse_unknown, request};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}

/// An order a payer sent this key holder.
#[derive(Clone)]
struct Sent {
    intent: SignedOrderIntentV1,
    hex: String,
    first_seen: u64,
    handed_over: bool,
}

type Inbox = Arc<Mutex<HashMap<[u8; 32], Sent>>>;

/// Answer payers who send an order: `POST /v1/waiting {"record_hex"}`.
fn listen(address: &str, chain: [u8; 32], inbox: Inbox) -> Result<(), String> {
    let listener =
        TcpListener::bind(address).map_err(|error| format!("cannot listen on {address}: {error}"))?;
    spawn(move || {
        for stream in listener.incoming().flatten() {
            let inbox = inbox.clone();
            spawn(move || {
                let mut stream = stream;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut buffer = Vec::new();
                let mut chunk = [0_u8; 4096];
                loop {
                    let Ok(read) = stream.read(&mut chunk) else {
                        break;
                    };
                    if read == 0 {
                        break;
                    }
                    buffer.extend_from_slice(&chunk[..read]);
                    let text = String::from_utf8_lossy(&buffer);
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let length = head
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if body.len() >= length || buffer.len() > 65_536 {
                            break;
                        }
                    }
                }
                let text = String::from_utf8_lossy(&buffer).into_owned();
                let (code, answer) = handle(&text, chain, &inbox);
                let body = answer.to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 {code} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    if code < 300 { "OK" } else { "Refused" },
                    body.len()
                );
            });
        }
    });
    Ok(())
}

fn handle(text: &str, chain: [u8; 32], inbox: &Inbox) -> (u16, Value) {
    let first = text.lines().next().unwrap_or_default();
    if !first.starts_with("POST /v1/waiting ") {
        return (404, json!({"error": "send orders with POST /v1/waiting"}));
    }
    let body = text.split_once("\r\n\r\n").map_or("", |(_, body)| body);
    let Some(record) = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|value| value["record_hex"].as_str().map(str::to_owned))
    else {
        return (400, json!({"error": "expected {\"record_hex\": ...}"}));
    };
    let Some(intent) = decode_hex(&record).and_then(|bytes| SignedOrderIntentV1::decode(&bytes).ok())
    else {
        return (400, json!({"error": "not a signed order"}));
    };
    if intent.intent.chain_genesis_hash != chain || intent.verify_at(now()).is_err() {
        return (400, json!({"error": "the order is for another chain or no longer valid"}));
    }
    let Ok(mut inbox) = inbox.lock() else {
        return (500, json!({"error": "busy"}));
    };
    inbox.entry(intent.intent.order_id).or_insert(Sent {
        intent,
        hex: record,
        first_seen: now(),
        handed_over: false,
    });
    (202, json!({"kept": true}))
}

fn latest_pool(service: &str, start: &str) -> Result<String, String> {
    let mut pool = start.to_owned();
    for _ in 0..1_000 {
        let (code, answer) = request("GET", service, &format!("/v1/pools/{pool}/status"), &[], "")?;
        if code != 200 {
            return Err(format!("the pool's status answered HTTP {code}"));
        }
        match answer["successor_pool_id"].as_str() {
            Some(next) if next != pool => pool = next.to_owned(),
            _ => return Ok(pool),
        }
    }
    Err("the pool's chain does not end".to_owned())
}

/// Whether a block for this pool has answered the order.
fn answered(service: &str, pool: &str, order: &[u8; 32]) -> bool {
    matches!(
        request(
            "GET",
            service,
            &format!("/v1/pools/{pool}/orders/{}/block", hex(order)),
            &[],
            ""
        ),
        Ok((200, answer)) if answer["status"] == "accepted" || answer["status"] == "rejected"
    )
}

/// An order this key holder saw waiting longer than the rules allow, still
/// valid at the block's time, that the block does not answer.
fn left_out(
    listed: &[String],
    known: &HashMap<String, (u64, u64)>,
    committed_at: u64,
    now: u64,
) -> Option<(String, u64)> {
    let mut late: Vec<(String, u64)> = known
        .iter()
        .filter(|(id, (first, expires))| {
            now.saturating_sub(*first) > MAX_ORDER_WAIT_SECONDS
                && *expires >= committed_at
                && !listed.contains(id)
        })
        .map(|(id, (first, _))| (id.clone(), now.saturating_sub(*first)))
        .collect();
    late.sort();
    late.into_iter().next()
}

#[allow(clippy::too_many_lines)]
fn round(
    service: &str,
    entry: &Value,
    chain: [u8; 32],
    secret: &SecretKey,
    committee_key: [u8; 32],
    inbox: &Inbox,
    state: &mut Value,
) -> Result<String, String> {
    let entry_pool = entry["pool_id"].as_str().ok_or("the entry has no pool_id")?;
    let start = state["latest_pool"].as_str().unwrap_or(entry_pool).to_owned();
    let pool = latest_pool(service, &start)?;
    state["latest_pool"] = json!(pool);
    let at = now();
    // Orders the service lists as waiting, as first seen by this key holder.
    let (code, waiting) = request("GET", service, &format!("/v1/pools/{pool}/waiting"), &[], "")?;
    if code != 200 {
        return Err(format!("the waiting orders answered HTTP {code}"));
    }
    let mut known: HashMap<String, (u64, u64)> = HashMap::new();
    let mut seen = state["seen"].as_object().cloned().unwrap_or_default();
    for order in waiting["orders"].as_array().into_iter().flatten() {
        let (Some(id), Some(expires)) = (order["order_id"].as_str(), order["expires_at"].as_u64())
        else {
            continue;
        };
        let first = seen.get(id).and_then(Value::as_u64).unwrap_or(at);
        seen.insert(id.to_owned(), json!(first));
        known.insert(id.to_owned(), (first, expires));
    }
    // Keep only what is still waiting.
    seen.retain(|id, _| known.contains_key(id));
    state["seen"] = Value::Object(seen);
    // Orders payers sent here: hand each to the service once; drop it when a
    // block has answered it, or when the service refuses it as invalid.
    let sent: Vec<Sent> = inbox
        .lock()
        .map_err(|_| "the inbox is unusable")?
        .values()
        .cloned()
        .collect();
    let mut notes = Vec::new();
    for order in sent {
        let id = order.intent.intent.order_id;
        let order_pool = hex(&order.intent.intent.pool_id);
        if answered(service, &order_pool, &id) || answered(service, &pool, &id) {
            inbox.lock().map_err(|_| "the inbox is unusable")?.remove(&id);
            continue;
        }
        if order.intent.expires_at < at {
            inbox.lock().map_err(|_| "the inbox is unusable")?.remove(&id);
            continue;
        }
        if !order.handed_over {
            let (code, answer) = request(
                "POST",
                service,
                "/v1/intents",
                &[],
                &json!({"record_hex": order.hex}).to_string(),
            )?;
            if code == 202 || code == 409 {
                if let Some(kept) = inbox.lock().map_err(|_| "the inbox is unusable")?.get_mut(&id) {
                    kept.handed_over = true;
                }
                notes.push(format!("handed order {} to the service", &hex(&id)[..12]));
            } else {
                inbox.lock().map_err(|_| "the inbox is unusable")?.remove(&id);
                notes.push(format!(
                    "the service refused order {} (HTTP {code}): {}",
                    &hex(&id)[..12],
                    answer["error"].as_str().unwrap_or("no reason given")
                ));
                continue;
            }
        }
        let entry = known.entry(hex(&id)).or_insert((order.first_seen, order.intent.expires_at));
        entry.0 = entry.0.min(order.first_seen);
    }
    let notes = if notes.is_empty() {
        String::new()
    } else {
        format!("; {}", notes.join("; "))
    };
    // The block waiting for the key holders.
    let (code, proposal) = request("GET", service, &format!("/v1/pools/{pool}/proposal"), &[], "")?;
    if code == 404 {
        return Ok(format!("WAITING no block to sign; {} order(s) waiting{notes}", known.len()));
    }
    if code != 200 {
        return Err(format!("the proposal answered HTTP {code}"));
    }
    let block = SignedPoolBlockV1::decode(
        &decode_hex(proposal["block_hex"].as_str().ok_or("the proposal has no block")?)
            .ok_or("the proposal's block is not hex")?,
    )
    .map_err(|_| "the proposal is not a valid signed block")?;
    let body = &block.block;
    let hash = body.block_hash().map_err(|error| error.to_string())?;
    let hash_hex = hex(&hash);
    if hex(&body.pool_id) != pool || body.chain_genesis_hash != chain {
        return Ok(format!("REFUSED block {}: it is for another pool", body.sequence));
    }
    let (_, sequencer) = request("GET", service, "/v1/sequencer", &[], "")?;
    if sequencer["sequencer_key"].as_str() != Some(hex(&body.sequencer_key).as_str()) {
        return Ok(format!("REFUSED block {}: not signed by the service's key", body.sequence));
    }
    // It must follow the block the service stored before it.
    let previous = if body.sequence == 1 {
        [0; 32]
    } else {
        let (code, stored) = request(
            "GET",
            service,
            &format!("/v1/pools/{pool}/blocks/{}", body.sequence - 1),
            &[],
            "",
        )?;
        if code != 200 {
            return Ok(format!("REFUSED block {}: the block before it is not there", body.sequence));
        }
        SignedPoolBlockV1::decode(
            &decode_hex(stored["block_hex"].as_str().unwrap_or_default()).unwrap_or_default(),
        )
        .and_then(|block| block.block.block_hash())
        .map_err(|_| "the block before it is not valid")?
    };
    if body.previous_block_hash != previous {
        return Ok(format!("REFUSED block {}: it does not follow the block before it", body.sequence));
    }
    // One block per sequence, unless the last one was never completed.
    let last = &state["signed"][&pool];
    if last["sequence"].as_u64() == Some(body.sequence) {
        if last["hash"].as_str() == Some(hash_hex.as_str()) {
            return Ok(format!(
                "SIGNED block {} already; {} of {} so far{notes}",
                body.sequence,
                proposal["signed_by"].as_array().map_or(0, Vec::len),
                proposal["needed"]
            ));
        }
        if at < last["at"].as_u64().unwrap_or(0) + PROPOSAL_RETRY_SECONDS {
            return Ok(format!(
                "REFUSED block {}: a different block {} was signed here less than a minute ago",
                body.sequence, body.sequence
            ));
        }
    }
    // It must answer every order this key holder saw waiting too long.
    let listed: Vec<String> = body.entries.iter().map(|entry| hex(&entry.order_id)).collect();
    if let Some((id, waited)) = left_out(&listed, &known, body.committed_at, at) {
        return Ok(format!(
            "REFUSED block {}: it leaves out order {}, waiting {waited} s{notes}",
            body.sequence,
            &id[..12]
        ));
    }
    let signature = SignedBlockSignatureV1::sign(
        BlockSignatureV1 {
            chain_genesis_hash: chain,
            pool_id: body.pool_id,
            block_sequence: body.sequence,
            block_hash: hash,
            committee_key,
            signed_at: at,
        },
        secret,
    )
    .map_err(|error| error.to_string())?;
    let record = hex(&signature.encode().map_err(|error| error.to_string())?);
    let (code, answer) = request(
        "POST",
        service,
        &format!("/v1/pools/{pool}/proposal/signatures"),
        &[],
        &json!({"record_hex": record}).to_string(),
    )?;
    if code != 201 && code != 202 {
        return Err(format!(
            "the service refused the signature (HTTP {code}): {}",
            answer["error"].as_str().unwrap_or("no reason given")
        ));
    }
    state["signed"][&pool] = json!({"sequence": body.sequence, "hash": hash_hex, "at": at});
    Ok(format!(
        "SIGNED block {} of pool {}: {} order(s){}{notes}",
        body.sequence,
        &pool[..12],
        body.entries.len(),
        if code == 201 { "; enough key holders signed, the block is stored" } else { "" }
    ))
}

pub fn sign_blocks_command(arguments: &[String]) -> Result<(), String> {
    refuse_unknown(
        arguments,
        &["--pool-file", "--daemon", "--state", "--listen", "--every", "--once"],
    )?;
    let pool_file = flag(arguments, "--pool-file")?.ok_or("--pool-file is required")?;
    let entry: Value = serde_json::from_str(
        &std::fs::read_to_string(pool_file)
            .map_err(|error| format!("cannot read {pool_file}: {error}"))?,
    )
    .map_err(|_| format!("{pool_file} is not a pool entry"))?;
    let service = daemon_flag(arguments)?;
    let state_path = flag(arguments, "--state")?
        .map_or_else(|| format!("{pool_file}.blocks.json"), str::to_owned);
    let every = flag(arguments, "--every")?.map_or(Ok(5), |value| {
        value
            .parse::<u64>()
            .ok()
            .filter(|value| *value > 0)
            .ok_or("--every must be a whole number of seconds")
    })?;
    let once = arguments.iter().any(|argument| argument == "--once");
    let chain: [u8; 32] = entry["chain_genesis_hash"]
        .as_str()
        .and_then(decode_hex)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("the entry has no chain")?;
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
    let inbox: Inbox = Arc::new(Mutex::new(HashMap::new()));
    if let Some(address) = flag(arguments, "--listen")? {
        listen(address, chain, inbox.clone())?;
        println!("{} listening on {address} for orders no block has answered", now());
    }
    let mut state: Value = std::fs::read_to_string(&state_path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_else(|| json!({"signed": {}, "seen": {}}));
    loop {
        let line = round(&service, &entry, chain, &secret, committee_key, &inbox, &mut state)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_that_leaves_out_an_order_waiting_too_long_is_refused() {
        let mut known = HashMap::new();
        known.insert("aa".repeat(32), (1_000, 1_500));
        // Not yet two minutes: the block may leave it for later.
        assert!(left_out(&[], &known, 1_100, 1_100).is_none());
        // Past two minutes and still valid: a block without it is refused.
        let (id, waited) = left_out(&[], &known, 1_121, 1_121).unwrap();
        assert_eq!((id.as_str(), waited), ("aa".repeat(32).as_str(), 121));
        // A block that answers it is fine.
        assert!(left_out(&["aa".repeat(32)], &known, 1_121, 1_121).is_none());
        // Once the wallet's signature on it expired, no block can take it.
        assert!(left_out(&[], &known, 1_501, 1_501).is_none());
    }
}
