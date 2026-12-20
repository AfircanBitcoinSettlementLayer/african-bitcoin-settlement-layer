//! Commands for a pool's provider and its key holders: building a pool's
//! entry file, the renewal reminder, renewing notes and topping a pool up.
//!
//! Every command that signs rebuilds the pool's script from the pool's
//! entry file, checks the transaction the service shows and recomputes the
//! signature hash itself. It signs only what it computed, never a hash the
//! service hands over: a service that showed one transaction and asked for a
//! signature on another gets nothing.

use std::time::{SystemTime, UNIX_EPOCH};

use absl_adapters::{
    bitcoin_descriptor::{CompiledTaprootLeaf, build_block7_state_descriptors_v1},
    bitcoin_script::{
        BLOCK7_POLICY_VERSION_V1, Block7KeyProfileV1, build_provider_committee_6_of_9_leaf,
    },
    bitcoin_tx::script_spend_sighash_at,
};
use absl_protocol::{
    operator_request::{OPERATOR_SIGNATURE_HEADER, OPERATOR_TIME_HEADER, sign_operator_request},
    pool_registration::{PoolOutPointV1, PoolRegistrationV1},
};
use miniscript::bitcoin::{
    Amount, Network, ScriptBuf, Transaction, TxOut, consensus::deserialize, hashes::Hash,
};
use secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use serde_json::{Value, json};

use crate::{daemon_flag, decode_hex, flag, hex, post, refuse_unknown, request};

/// Notes per pool.
const NOTES_PER_POOL: usize = 20;
/// Exit codes of `abslctl notes`, for a scheduled job.
const NOTES_DUE_EXIT: i32 = 2;
const NOTES_STOPPED_EXIT: i32 = 3;

/// Every value given after `name`, in order.
fn flags<'a>(arguments: &'a [String], name: &str) -> Vec<&'a str> {
    arguments
        .windows(2)
        .filter(|pair| pair[0] == name)
        .map(|pair| pair[1].as_str())
        .collect()
}

fn fixed32(text: &str, what: &str) -> Result<[u8; 32], String> {
    decode_hex(text.trim())
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or_else(|| format!("{what} must be 64 hex characters"))
}

fn public_key(secret: &SecretKey) -> [u8; 32] {
    secp256k1::XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), secret))
        .0
        .serialize()
}

fn sign(secret: &SecretKey, sighash: [u8; 32]) -> [u8; 64] {
    let secp = Secp256k1::new();
    secp.sign_schnorr_no_aux_rand(
        &Message::from_digest(sighash),
        &Keypair::from_secret_key(&secp, secret),
    )
    .serialize()
}

/// A POST signed with `secret`, the way the service checks a provider's
/// request.
fn post_signed(
    daemon: &str,
    path: &str,
    body: &Value,
    secret: &SecretKey,
) -> Result<(u16, Value), String> {
    let text = body.to_string();
    let issued_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "the system clock is before 1970")?
        .as_secs();
    let signature = sign_operator_request(path, issued_at, text.as_bytes(), secret);
    post(
        daemon,
        path,
        &[
            (OPERATOR_TIME_HEADER, issued_at.to_string()),
            (OPERATOR_SIGNATURE_HEADER, hex(&signature)),
        ],
        &text,
    )
}

fn refused(status: u16, answer: &Value) -> String {
    format!(
        "the service refused (HTTP {status}): {}",
        answer
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("no reason given")
    )
}

/// What a signer needs to know about its pool, rebuilt from the pool's
/// entry file rather than taken from the service.
struct Pool {
    provider_key: [u8; 32],
    committee_keys: Vec<[u8; 32]>,
    script: ScriptBuf,
    /// The leaf every cooperative spend uses: the provider and the key
    /// holders' threshold.
    leaf: CompiledTaprootLeaf,
}

fn key_profile(
    provider_key: [u8; 32],
    backup_key: [u8; 32],
    committee_keys: Vec<[u8; 32]>,
) -> Block7KeyProfileV1 {
    Block7KeyProfileV1 {
        policy_version: BLOCK7_POLICY_VERSION_V1,
        network: Network::Signet,
        provider_key,
        backup_key,
        committee_keys,
    }
}

fn load_pool(path: &str) -> Result<Pool, String> {
    let raw =
        std::fs::read_to_string(path).map_err(|error| format!("cannot read {path}: {error}"))?;
    let parsed: Value =
        serde_json::from_str(&raw).map_err(|error| format!("{path} is not JSON: {error}"))?;
    let entry = match parsed.get("pools").and_then(Value::as_array) {
        None => parsed,
        Some(pools) if pools.len() == 1 => pools[0].clone(),
        Some(_) => return Err(format!("{path} must hold exactly one pool")),
    };
    let text = |name: &str| {
        entry
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("the pool entry has no {name}"))
    };
    let provider_key = fixed32(text("provider_key")?, "provider_key")?;
    let tweak = entry
        .get("nums_tweak")
        .and_then(Value::as_str)
        .or_else(|| entry["nums_tweaks"].get(0).and_then(Value::as_str))
        .ok_or("the pool entry has no nums_tweak")?;
    let profile = &entry["key_profile"];
    let committee_keys = profile["committee_keys"]
        .as_array()
        .ok_or("the pool entry has no committee keys")?
        .iter()
        .map(|key| fixed32(key.as_str().unwrap_or_default(), "a committee key"))
        .collect::<Result<Vec<_>, _>>()?;
    let validated = key_profile(
        provider_key,
        fixed32(
            profile["backup_key"].as_str().unwrap_or_default(),
            "backup_key",
        )?,
        committee_keys.clone(),
    )
    .validate()
    .map_err(|error| format!("the pool's keys are not valid: {error:?}"))?;
    let descriptor = build_block7_state_descriptors_v1(&validated, fixed32(tweak, "nums_tweak")?)
        .map_err(|error| format!("cannot rebuild the pool's script: {error:?}"))?
        .c;
    if hex(&descriptor.descriptor_hash) != text("collateral_policy_hash")? {
        return Err("the pool entry's policy hash is not the script its keys make".to_owned());
    }
    let cooperative = build_provider_committee_6_of_9_leaf(provider_key, &committee_keys)
        .map_err(|error| format!("cannot build the provider's leaf: {error:?}"))?;
    let leaf = descriptor
        .leaves
        .iter()
        .find(|leaf| leaf.script_hex == hex(cooperative.as_bytes()))
        .cloned()
        .ok_or("the pool's script has no leaf for the provider and the key holders")?;
    Ok(Pool {
        provider_key,
        committee_keys,
        script: ScriptBuf::from_bytes(
            decode_hex(&descriptor.script_pubkey_hex).ok_or("bad script")?,
        ),
        leaf,
    })
}

fn raw_transaction(answer: &Value) -> Result<Transaction, String> {
    let raw = answer["raw_transaction_hex"]
        .as_str()
        .and_then(decode_hex)
        .ok_or("the service sent no transaction")?;
    deserialize(&raw).map_err(|_| "the service sent a transaction that does not decode".to_owned())
}

// ---------------------------------------------------------------------------
// pool-entry

pub fn pool_entry_command(arguments: &[String]) -> Result<(), String> {
    refuse_unknown(
        arguments,
        &[
            "--chain-genesis",
            "--provider-key",
            "--backup-key",
            "--committee-keys",
            "--nums-tweak",
            "--funding-tx",
            "--seats",
            "--out",
        ],
    )?;
    let provider_key = fixed32(
        flag(arguments, "--provider-key")?.ok_or("--provider-key is required")?,
        "--provider-key",
    )?;
    let backup_key = fixed32(
        flag(arguments, "--backup-key")?.ok_or("--backup-key is required")?,
        "--backup-key",
    )?;
    let committee_keys = flag(arguments, "--committee-keys")?
        .ok_or("--committee-keys is required")?
        .split(',')
        .map(|key| fixed32(key, "a committee key"))
        .collect::<Result<Vec<_>, _>>()?;
    let tweak = match flag(arguments, "--nums-tweak")? {
        Some(tweak) => fixed32(tweak, "--nums-tweak")?,
        None => {
            if flag(arguments, "--funding-tx")?.is_some() {
                return Err("give the same --nums-tweak the address was made with".to_owned());
            }
            let mut tweak = [0; 32];
            getrandom::getrandom(&mut tweak).map_err(|_| "no randomness available")?;
            tweak
        }
    };
    let validated = key_profile(provider_key, backup_key, committee_keys.clone())
        .validate()
        .map_err(|error| format!("the keys are not valid: {error:?}"))?;
    let descriptor = build_block7_state_descriptors_v1(&validated, tweak)
        .map_err(|error| format!("cannot build the pool's script: {error:?}"))?
        .c;
    let Some(funding) = flag(arguments, "--funding-tx")? else {
        println!("Pool address   {}", descriptor.address);
        println!("NUMS tweak     {}", hex(&tweak));
        println!("Fund the address with one transaction of twenty equal outputs (the notes),");
        println!("each one twentieth of the stage's size. Then run this command again with");
        println!("the same keys, --nums-tweak and --funding-tx <raw transaction hex>.");
        return Ok(());
    };
    let chain_genesis = fixed32(
        flag(arguments, "--chain-genesis")?.ok_or("--chain-genesis is required")?,
        "--chain-genesis",
    )?;
    let raw = std::fs::read_to_string(funding)
        .map(|text| text.trim().to_owned())
        .unwrap_or_else(|_| funding.to_owned());
    let funding: Transaction =
        deserialize(&decode_hex(&raw).ok_or("--funding-tx is neither a file nor transaction hex")?)
            .map_err(|_| "--funding-tx does not decode as a transaction")?;
    let script =
        ScriptBuf::from_bytes(decode_hex(&descriptor.script_pubkey_hex).ok_or("bad script")?);
    let txid = funding.compute_txid().to_byte_array();
    let notes: Vec<(u32, u64)> = funding
        .output
        .iter()
        .enumerate()
        .filter(|(_, output)| output.script_pubkey == script)
        .map(|(vout, output)| (vout as u32, output.value.to_sat()))
        .collect();
    if notes.len() != NOTES_PER_POOL || notes.iter().any(|(_, value)| *value != notes[0].1) {
        return Err(format!(
            "the funding transaction must pay twenty equal notes to the pool address; it pays {} outputs there",
            notes.len()
        ));
    }
    let outpoints: Vec<PoolOutPointV1> = notes
        .iter()
        .map(|(vout, _)| PoolOutPointV1 { txid, vout: *vout })
        .collect();
    let pool_id = PoolRegistrationV1::derive_pool_id(
        &chain_genesis,
        &provider_key,
        &descriptor.descriptor_hash,
        &PoolRegistrationV1::outpoint_set_commitment(&outpoints)
            .map_err(|_| "cannot commit to the notes")?,
    );
    let seats: Vec<String> = match flag(arguments, "--seats")? {
        None => Vec::new(),
        Some(path) => std::fs::read_to_string(path)
            .map_err(|error| format!("cannot read {path}: {error}"))?
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect(),
    };
    let entry = json!({
        "chain_genesis_hash": hex(&chain_genesis),
        "pool_id": hex(&pool_id),
        "provider_key": hex(&provider_key),
        "collateral_policy_hash": hex(&descriptor.descriptor_hash),
        "nums_tweak": hex(&tweak),
        "state": "C",
        "minimum_confirmations": 6,
        "key_profile": {
            "policy_version": BLOCK7_POLICY_VERSION_V1,
            "backup_key": hex(&backup_key),
            "committee_keys": committee_keys.iter().map(|key| hex(key)).collect::<Vec<_>>(),
        },
        "outpoints": outpoints
            .iter()
            .map(|outpoint| json!({"txid": hex(&outpoint.txid), "vout": outpoint.vout}))
            .collect::<Vec<_>>(),
        "committee_seats": seats,
    });
    let text = serde_json::to_string_pretty(&entry).map_err(|error| error.to_string())?;
    match flag(arguments, "--out")? {
        Some(path) => {
            std::fs::write(path, &text).map_err(|error| format!("cannot write {path}: {error}"))?;
            println!("Pool entry written to {path}");
            println!("  pool id      {}", hex(&pool_id));
            println!("  notes        twenty of {} sats", notes[0].1);
        }
        None => println!("{text}"),
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// notes: the renewal reminder

pub fn notes_command(arguments: &[String]) -> Result<(), String> {
    refuse_unknown(arguments, &["--pool", "--daemon"])?;
    let pool = flag(arguments, "--pool")?.ok_or("--pool is required")?;
    let daemon = daemon_flag(arguments)?;
    let (status, answer) = request("GET", &daemon, &format!("/v1/pools/{pool}/status"), &[], "")?;
    if status != 200 {
        return Err(refused(status, &answer));
    }
    let notes = &answer["notes"];
    if notes.is_null() {
        return Err("this pool is not held as notes".to_owned());
    }
    let pool = answer["successor_pool_id"].as_str().unwrap_or(pool);
    println!("Notes of pool {pool}");
    println!("  chain tip          block {}", notes["tip_height"]);
    println!(
        "  renewal due from   block {}  (about four months)",
        notes["renew_from_height"]
    );
    println!(
        "  no new orders from block {}  (about five months)",
        notes["no_orders_from_height"]
    );
    println!(
        "  your door opens at block {}  (about six months)",
        notes["door_opens_height"]
    );
    if notes["renewal_open"] == true {
        println!("A renewal is out for signing.");
    }
    if notes["stop_backing_orders"] == true {
        println!(
            "RENEW NOW: the oldest notes are past five months and back no new orders. Run `abslctl renew`."
        );
        std::process::exit(NOTES_STOPPED_EXIT);
    }
    if notes["renewal_due"] == true {
        println!(
            "RENEWAL DUE: renew before block {} with `abslctl renew`.",
            notes["no_orders_from_height"]
        );
        std::process::exit(NOTES_DUE_EXIT);
    }
    println!("Nothing to do.");
    Ok(())
}

// ---------------------------------------------------------------------------
// renewing notes

/// Check the renewal the service shows against the pool and recompute what
/// each input signs. Returns the sighashes.
fn check_renewal(pool: &Pool, answer: &Value) -> Result<Vec<[u8; 32]>, String> {
    let renewal = &answer["renewal"];
    if renewal.is_null() {
        return Err("the pool has no renewal out for signing".to_owned());
    }
    let transaction = raw_transaction(renewal)?;
    let notes = answer["notes"]
        .as_array()
        .ok_or("the service listed no notes")?;
    // Every input is a free note of the pool; its value is the note's.
    let prevouts = transaction
        .input
        .iter()
        .map(|input| {
            notes
                .iter()
                .find(|note| {
                    note["txid"].as_str() == Some(&input.previous_output.txid.to_string())
                        && note["vout"].as_u64() == Some(u64::from(input.previous_output.vout))
                        && note["held_by_an_order"] == false
                })
                .and_then(|note| note["value_sats"].as_u64())
                .map(|value| TxOut {
                    value: Amount::from_sat(value),
                    script_pubkey: pool.script.clone(),
                })
                .ok_or_else(|| {
                    format!(
                        "input {} is not a free note of the pool",
                        input.previous_output
                    )
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    // Every output is a note at the pool's own script, one for each input.
    if transaction.output.len() != transaction.input.len()
        || transaction
            .output
            .iter()
            .any(|output| output.script_pubkey != pool.script)
    {
        return Err("the renewal sends sats somewhere other than the pool: refused".to_owned());
    }
    let spent: u64 = prevouts.iter().map(|prevout| prevout.value.to_sat()).sum();
    let made: u64 = transaction
        .output
        .iter()
        .map(|output| output.value.to_sat())
        .sum();
    let fee = spent.saturating_sub(made);
    if made > spent || Some(fee) != renewal["miner_fee_sats"].as_u64() {
        return Err("the renewal's fee is not the one the service states: refused".to_owned());
    }
    let mine = (0..transaction.input.len())
        .map(|index| {
            script_spend_sighash_at(&transaction, &prevouts, &pool.leaf, index)
                .ok_or("cannot compute the renewal's signature hash")
        })
        .collect::<Result<Vec<_>, _>>()?;
    let theirs: Vec<String> = renewal["sighashes"]
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    if theirs != mine.iter().map(|sighash| hex(sighash)).collect::<Vec<_>>() {
        return Err(
            "the service asks for signatures on something other than this renewal: refused"
                .to_owned(),
        );
    }
    println!(
        "  checked: {} notes renewed at the pool's own script, {} sats fee from one note",
        transaction.input.len(),
        fee
    );
    Ok(mine)
}

fn send_renewal_signatures(
    daemon: &str,
    pool: &str,
    secret: &SecretKey,
    sighashes: &[[u8; 32]],
) -> Result<Value, String> {
    let (status, answer) = post(
        daemon,
        &format!("/v1/pools/{pool}/renewal/signatures"),
        &[],
        &json!({
            "committee_key_hex": hex(&public_key(secret)),
            "signatures_hex": sighashes
                .iter()
                .map(|sighash| hex(&sign(secret, *sighash)))
                .collect::<Vec<_>>(),
        })
        .to_string(),
    )?;
    if status != 202 {
        return Err(refused(status, &answer));
    }
    Ok(answer)
}

fn print_renewal_state(answer: &Value) {
    let renewal = &answer["renewal"];
    if renewal["complete"] == true {
        println!(
            "Complete: the service broadcasts it. Renewal transaction {}",
            renewal["txid"].as_str().unwrap_or_default()
        );
    } else {
        let holders = renewal["signers"].as_array().map_or(0, Vec::len)
            - usize::from(renewal["provider_signed"] == true);
        println!(
            "Signed. Key holders so far: {holders} of {} needed{}.",
            renewal["signatures_needed"],
            if renewal["provider_signed"] == true {
                ""
            } else {
                "; the provider has not signed yet"
            }
        );
    }
}

pub fn renew_command(arguments: &[String]) -> Result<(), String> {
    refuse_unknown(
        arguments,
        &["--pool", "--pool-file", "--feerate", "--daemon"],
    )?;
    let pool_hex = flag(arguments, "--pool")?.ok_or("--pool is required")?;
    let pool = load_pool(flag(arguments, "--pool-file")?.ok_or("--pool-file is required")?)?;
    let daemon = daemon_flag(arguments)?;
    let secret = absl_protocol::keyfile::load_from_env("ABSL_PROVIDER_KEY")?;
    if public_key(&secret) != pool.provider_key {
        return Err("ABSL_PROVIDER_KEY_FILE is not this pool's provider key".to_owned());
    }
    let mut body = json!({});
    if let Some(feerate) = flag(arguments, "--feerate")? {
        body["feerate_sat_per_vb"] = json!(
            feerate
                .parse::<u64>()
                .map_err(|_| "--feerate must be a whole number")?
        );
    }
    println!("Renewing the free notes of pool {pool_hex}");
    let (status, answer) = post_signed(
        &daemon,
        &format!("/v1/pools/{pool_hex}/renewal"),
        &body,
        &secret,
    )?;
    if status != 201 {
        return Err(refused(status, &answer));
    }
    let sighashes = check_renewal(&pool, &answer)?;
    let state = send_renewal_signatures(&daemon, pool_hex, &secret, &sighashes)?;
    print_renewal_state(&state);
    println!(
        "Each key holder signs with `abslctl sign-renewal --pool {pool_hex} --pool-file <entry>`."
    );
    Ok(())
}

pub fn sign_renewal_command(arguments: &[String]) -> Result<(), String> {
    refuse_unknown(arguments, &["--pool", "--pool-file", "--daemon"])?;
    let pool_hex = flag(arguments, "--pool")?.ok_or("--pool is required")?;
    let pool = load_pool(flag(arguments, "--pool-file")?.ok_or("--pool-file is required")?)?;
    let daemon = daemon_flag(arguments)?;
    let secret = absl_protocol::keyfile::load_from_env("ABSL_COMMITTEE_KEY")?;
    if !pool.committee_keys.contains(&public_key(&secret)) {
        return Err("ABSL_COMMITTEE_KEY_FILE is not a key holder's key of this pool".to_owned());
    }
    let (status, answer) = request(
        "GET",
        &daemon,
        &format!("/v1/pools/{pool_hex}/renewal"),
        &[],
        "",
    )?;
    if status != 200 {
        return Err(refused(status, &answer));
    }
    println!("Signing the renewal of pool {pool_hex}");
    let sighashes = check_renewal(&pool, &answer)?;
    let state = send_renewal_signatures(&daemon, pool_hex, &secret, &sighashes)?;
    print_renewal_state(&state);
    Ok(())
}

// ---------------------------------------------------------------------------
// topping up

/// Check the top-up the service shows and recompute what input 0, the
/// pool's note, signs. `coins` are the provider's own outputs, if known.
fn check_top_up(
    pool: &Pool,
    top_up: &Value,
    coins: Option<&[(String, u32)]>,
    change: Option<&ScriptBuf>,
) -> Result<[u8; 32], String> {
    let transaction = raw_transaction(top_up)?;
    let prevouts = top_up["prevouts"]
        .as_array()
        .ok_or("the service sent no prevouts")?
        .iter()
        .map(|prevout| {
            Some(TxOut {
                value: Amount::from_sat(prevout["value_sats"].as_u64()?),
                script_pubkey: ScriptBuf::from_bytes(decode_hex(
                    prevout["script_pubkey_hex"].as_str()?,
                )?),
            })
        })
        .collect::<Option<Vec<_>>>()
        .ok_or("the service sent prevouts that do not read")?;
    if prevouts.len() != transaction.input.len() || prevouts[0].script_pubkey != pool.script {
        return Err("input 0 is not a note of this pool: refused".to_owned());
    }
    if let Some(coins) = coins {
        let named: Vec<(String, u32)> = transaction.input[1..]
            .iter()
            .map(|input| {
                (
                    input.previous_output.txid.to_string(),
                    input.previous_output.vout,
                )
            })
            .collect();
        if named.len() != coins.len() || coins.iter().any(|coin| !named.contains(coin)) {
            return Err(
                "the top-up does not spend exactly the coins you named: refused".to_owned(),
            );
        }
    }
    // Outputs: notes at the pool's script, and at most one other, the change.
    let others: Vec<&TxOut> = transaction
        .output
        .iter()
        .filter(|output| output.script_pubkey != pool.script)
        .collect();
    if others.len() > 1
        || change.is_some_and(|change| others.iter().any(|o| &o.script_pubkey != change))
    {
        return Err(
            "the top-up sends sats somewhere other than the pool and the change: refused"
                .to_owned(),
        );
    }
    let to_pool: u64 = transaction
        .output
        .iter()
        .filter(|output| output.script_pubkey == pool.script)
        .map(|output| output.value.to_sat())
        .sum();
    if to_pool < prevouts[0].value.to_sat() {
        return Err("the top-up gives the pool less than its note held: refused".to_owned());
    }
    let mine = script_spend_sighash_at(&transaction, &prevouts, &pool.leaf, 0)
        .ok_or("cannot compute the top-up's signature hash")?;
    if top_up["sighash"].as_str() != Some(&hex(&mine)) {
        return Err(
            "the service asks for a signature on something other than this top-up: refused"
                .to_owned(),
        );
    }
    println!(
        "  checked: the pool gets {to_pool} sats back at its own script; {} of your coins go in",
        transaction.input.len() - 1
    );
    Ok(mine)
}

fn sign_top_up(
    daemon: &str,
    pool: &str,
    secret: &SecretKey,
    sighash: [u8; 32],
) -> Result<Value, String> {
    let (status, answer) = post(
        daemon,
        &format!("/v1/pools/{pool}/top-up/signatures"),
        &[],
        &json!({
            "committee_key_hex": hex(&public_key(secret)),
            "signature_hex": hex(&sign(secret, sighash)),
        })
        .to_string(),
    )?;
    if status != 202 {
        return Err(refused(status, &answer));
    }
    Ok(answer)
}

pub fn top_up_command(arguments: &[String]) -> Result<(), String> {
    refuse_unknown(
        arguments,
        &[
            "--pool",
            "--pool-file",
            "--coin",
            "--change-script",
            "--daemon",
        ],
    )?;
    let pool_hex = flag(arguments, "--pool")?.ok_or("--pool is required")?;
    let pool = load_pool(flag(arguments, "--pool-file")?.ok_or("--pool-file is required")?)?;
    let daemon = daemon_flag(arguments)?;
    let change = ScriptBuf::from_bytes(
        flag(arguments, "--change-script")?
            .and_then(decode_hex)
            .ok_or("--change-script <script hex> is required")?,
    );
    let coins = flags(arguments, "--coin")
        .into_iter()
        .map(|coin| {
            let (txid, vout) = coin.split_once(':').ok_or("--coin is <txid>:<vout>")?;
            Ok((
                txid.to_owned(),
                vout.parse::<u32>().map_err(|_| "--coin is <txid>:<vout>")?,
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;
    if coins.is_empty() {
        return Err("name at least one of your coins with --coin <txid>:<vout>".to_owned());
    }
    let secret = absl_protocol::keyfile::load_from_env("ABSL_PROVIDER_KEY")?;
    if public_key(&secret) != pool.provider_key {
        return Err("ABSL_PROVIDER_KEY_FILE is not this pool's provider key".to_owned());
    }
    let route = format!("/v1/pools/{pool_hex}/top-up");
    let body = json!({
        "inputs": coins
            .iter()
            .map(|(txid, vout)| json!({"txid": txid, "vout": vout}))
            .collect::<Vec<_>>(),
        "change_script_pubkey_hex": hex(change.as_bytes()),
    });
    println!("Topping up pool {pool_hex}");
    let (status, top_up) = post_signed(&daemon, &route, &body, &secret)?;
    if status != 201 {
        return Err(refused(status, &top_up));
    }
    let sighash = check_top_up(&pool, &top_up, Some(&coins), Some(&change))?;
    sign_top_up(&daemon, pool_hex, &secret, sighash)?;
    println!(
        "  {} -> {} sats, miner fee {} sats, from your coins",
        top_up["collateral_sats"], top_up["new_collateral_sats"], top_up["miner_fee_sats"]
    );
    println!("Signed for the pool's note. Now sign your own coins with your wallet:");
    println!(
        "  bitcoin-cli -signet signrawtransactionwithwallet {}",
        top_up["raw_transaction_hex"].as_str().unwrap_or_default()
    );
    println!("then send your signatures:");
    println!("  abslctl top-up-finish --pool {pool_hex} --signed-tx <hex from the wallet>");
    println!("Key holders sign with `abslctl sign-top-up --pool {pool_hex} --pool-file <entry>`.");
    Ok(())
}

pub fn top_up_finish_command(arguments: &[String]) -> Result<(), String> {
    refuse_unknown(arguments, &["--pool", "--signed-tx", "--daemon"])?;
    let pool_hex = flag(arguments, "--pool")?.ok_or("--pool is required")?;
    let daemon = daemon_flag(arguments)?;
    let given = flag(arguments, "--signed-tx")?.ok_or("--signed-tx is required")?;
    let raw = std::fs::read_to_string(given)
        .map(|text| text.trim().to_owned())
        .unwrap_or_else(|_| given.to_owned());
    // The wallet may answer with JSON ({"hex": ...}).
    let raw = serde_json::from_str::<Value>(&raw)
        .ok()
        .and_then(|value| value["hex"].as_str().map(str::to_owned))
        .unwrap_or(raw);
    let signed: Transaction =
        deserialize(&decode_hex(&raw).ok_or("--signed-tx is not transaction hex")?)
            .map_err(|_| "--signed-tx does not decode as a transaction")?;
    let secret = absl_protocol::keyfile::load_from_env("ABSL_PROVIDER_KEY")?;
    let inputs: Vec<Value> = signed
        .input
        .iter()
        .enumerate()
        .skip(1)
        .map(|(index, input)| {
            json!({
                "index": index,
                "witness": input.witness.iter().map(hex).collect::<Vec<_>>(),
            })
        })
        .collect();
    if inputs
        .iter()
        .any(|input| input["witness"].as_array().is_none_or(Vec::is_empty))
    {
        return Err("the wallet did not sign every one of your inputs".to_owned());
    }
    let (status, answer) = post_signed(
        &daemon,
        &format!("/v1/pools/{pool_hex}/top-up/witnesses"),
        &json!({"inputs": inputs}),
        &secret,
    )?;
    if status != 202 {
        return Err(refused(status, &answer));
    }
    if answer["signed_transaction_hex"].is_string() {
        println!(
            "Complete: the service broadcasts it. Top-up transaction {}",
            answer["txid"].as_str().unwrap_or_default()
        );
    } else {
        println!("Your signatures are in; the top-up still waits for the key holders.");
    }
    Ok(())
}

pub fn sign_top_up_command(arguments: &[String]) -> Result<(), String> {
    refuse_unknown(arguments, &["--pool", "--pool-file", "--daemon"])?;
    let pool_hex = flag(arguments, "--pool")?.ok_or("--pool is required")?;
    let pool = load_pool(flag(arguments, "--pool-file")?.ok_or("--pool-file is required")?)?;
    let daemon = daemon_flag(arguments)?;
    let secret = absl_protocol::keyfile::load_from_env("ABSL_COMMITTEE_KEY")?;
    if !pool.committee_keys.contains(&public_key(&secret)) {
        return Err("ABSL_COMMITTEE_KEY_FILE is not a key holder's key of this pool".to_owned());
    }
    let (status, top_up) = request(
        "GET",
        &daemon,
        &format!("/v1/pools/{pool_hex}/top-up"),
        &[],
        "",
    )?;
    if status != 200 {
        return Err(refused(status, &top_up));
    }
    println!("Signing the top-up of pool {pool_hex}");
    let sighash = check_top_up(&pool, &top_up, None, None)?;
    let answer = sign_top_up(&daemon, pool_hex, &secret, sighash)?;
    println!(
        "Signed. {} of {} signatures held.",
        answer["signatures"].as_array().map_or(0, Vec::len),
        top_up["signatures_needed"]
    );
    Ok(())
}
