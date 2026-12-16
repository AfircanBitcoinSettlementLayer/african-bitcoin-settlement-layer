//! Operator and checker command line for a running `absl-sequencerd`.
//!
//! ```text
//! abslctl register-pool --pool <entry.json> --fee-reserve <sats>
//!                       [--order-limit <sats>] [--daemon <host:port>]
//! abslctl check-pool    --pool <pool id> --sequencer-key <public key>
//!                       [--daemon <host:port>]
//! ```
//!
//! `check-pool` needs no key and no trust in the service: it replays the
//! pool's public record and checks it against the sequencer's public key.
//!
//! `register-pool` asks the running service to check the pool's committee
//! seats, verify its collateral on both Bitcoin nodes, sign the registration
//! and start watching the collateral. Nothing is stopped or restarted. The
//! request is signed with the sequencer key from `ABSL_SEQUENCER_KEY_HEX`, so
//! only whoever holds that key can make the sequencer sign.

use std::{
    io::{Read, Write},
    net::{TcpStream, ToSocketAddrs},
    process::ExitCode,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use absl_protocol::operator_request::{
    OPERATOR_SIGNATURE_HEADER, OPERATOR_TIME_HEADER, sign_operator_request,
};
use abslctl::check::{Source, check_pool};
use secp256k1::SecretKey;
use serde_json::{Value, json};

const REGISTER_POOL_ROUTE: &str = "/v1/operator/pools";
const DEFAULT_DAEMON: &str = "127.0.0.1:8090";

const USAGE: &str = "\
abslctl: operator commands for a running absl-sequencerd

  abslctl register-pool --pool <entry.json> --fee-reserve <sats>
                        [--order-limit <sats>] [--daemon <host:port>]

    --pool         One pool in pools-file form: a single entry, or a pools
                   file that holds exactly one pool.
    --fee-reserve  Sats of the collateral set aside for refund miner fees.
    --order-limit  Most sats of open orders at once. Left out, it is the most
                   the rules allow: half of collateral less the fee reserve.
    --daemon       Where the service listens. Default: ABSL_SEQUENCER_BIND,
                   or 127.0.0.1:8090.

  The sequencer key is read from ABSL_SEQUENCER_KEY_HEX.

  abslctl check-pool --pool <pool id> --sequencer-key <public key>
                     [--daemon <host:port>]

    Replays the pool's public record and checks it without trusting the
    service: every block, order event, vote and decision. Anyone can run it.

    --pool           The pool's ID, 64 hex characters.
    --sequencer-key  The sequencer's public key, 64 hex characters. Get it
                     from somewhere other than the service you are checking.
";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let result = match arguments.first().map(String::as_str) {
        Some("register-pool") => register_pool(&arguments[1..]),
        Some("check-pool") => check_pool_command(&arguments[1..]),
        Some("help" | "--help" | "-h") | None => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Some(other) => Err(format!("unknown command `{other}`\n\n{USAGE}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("abslctl: {reason}");
            ExitCode::FAILURE
        }
    }
}

/// The value after a `--name` flag, if the flag was given.
fn flag<'a>(arguments: &'a [String], name: &str) -> Result<Option<&'a str>, String> {
    match arguments.iter().position(|argument| argument == name) {
        None => Ok(None),
        Some(at) => arguments
            .get(at + 1)
            .map(|value| Some(value.as_str()))
            .ok_or_else(|| format!("{name} needs a value")),
    }
}

fn sats(arguments: &[String], name: &str) -> Result<Option<u64>, String> {
    flag(arguments, name)?
        .map(|value| {
            value
                .replace(['_', ','], "")
                .parse::<u64>()
                .map_err(|_| format!("{name} must be a whole number of sats"))
        })
        .transpose()
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn register_pool(arguments: &[String]) -> Result<(), String> {
    let known = ["--pool", "--fee-reserve", "--order-limit", "--daemon"];
    if let Some(unknown) = arguments
        .iter()
        .find(|argument| argument.starts_with("--") && !known.contains(&argument.as_str()))
    {
        return Err(format!("unknown option `{unknown}`\n\n{USAGE}"));
    }
    let pool_path = flag(arguments, "--pool")?.ok_or("--pool is required")?;
    let fee_reserve = sats(arguments, "--fee-reserve")?.ok_or("--fee-reserve is required")?;
    let order_limit = sats(arguments, "--order-limit")?;
    let daemon = flag(arguments, "--daemon")?
        .map(str::to_owned)
        .or_else(|| std::env::var("ABSL_SEQUENCER_BIND").ok())
        .unwrap_or_else(|| DEFAULT_DAEMON.to_owned());

    let secret = std::env::var("ABSL_SEQUENCER_KEY_HEX")
        .ok()
        .and_then(|value| decode_hex(&value))
        .and_then(|bytes| SecretKey::from_slice(&bytes).ok())
        .ok_or("ABSL_SEQUENCER_KEY_HEX is missing or is not a valid key")?;

    let raw = std::fs::read_to_string(pool_path)
        .map_err(|error| format!("cannot read {pool_path}: {error}"))?;
    let parsed: Value =
        serde_json::from_str(&raw).map_err(|error| format!("{pool_path} is not JSON: {error}"))?;
    let pool = match parsed.get("pools").and_then(Value::as_array) {
        None => parsed,
        Some(pools) if pools.len() == 1 => pools[0].clone(),
        Some(pools) => {
            return Err(format!(
                "{pool_path} holds {} pools; give a file with exactly one",
                pools.len()
            ));
        }
    };
    let pool_id = pool
        .get("pool_id")
        .and_then(Value::as_str)
        .ok_or("the pool entry has no pool_id")?
        .to_owned();

    let mut body = json!({"pool": pool, "fee_reserve_sats": fee_reserve});
    if let Some(limit) = order_limit {
        body["aggregate_cap_sats"] = json!(limit);
    }
    let body = body.to_string();
    let issued_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "the system clock is before 1970")?
        .as_secs();
    let signature = sign_operator_request(REGISTER_POOL_ROUTE, issued_at, body.as_bytes(), &secret);

    println!("Registering pool {pool_id}");
    println!("  service      {daemon}");
    println!("  fee reserve  {fee_reserve} sats");
    let (status, answer) = post(
        &daemon,
        REGISTER_POOL_ROUTE,
        &[
            (OPERATOR_TIME_HEADER, issued_at.to_string()),
            (OPERATOR_SIGNATURE_HEADER, hex(&signature)),
        ],
        &body,
    )?;
    if status != 201 {
        let reason = answer
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("no reason given");
        return Err(format!("the service refused (HTTP {status}): {reason}"));
    }
    println!("Registered.");
    println!(
        "  collateral   {} sats, seen on both nodes",
        answer["collateral_sats"]
    );
    println!("  order limit  {} sats", answer["aggregate_cap_sats"]);
    if answer["saved_to_pools_file"] == true {
        println!("  The service is watching the collateral and saved the pool to its pools file.");
    } else {
        println!(
            "  WARNING: the service is watching the collateral but could not save the pool to its\n  pools file. Add the entry by hand, or the pool will not be watched after a restart."
        );
    }
    Ok(())
}

/// The running service, read over HTTP.
struct Service {
    daemon: String,
}

impl Source for Service {
    fn get(&self, path: &str) -> Result<(u16, Value), String> {
        request("GET", &self.daemon, path, &[], "")
    }
}

fn check_pool_command(arguments: &[String]) -> Result<(), String> {
    let known = ["--pool", "--sequencer-key", "--daemon"];
    if let Some(unknown) = arguments
        .iter()
        .find(|argument| argument.starts_with("--") && !known.contains(&argument.as_str()))
    {
        return Err(format!("unknown option `{unknown}`\n\n{USAGE}"));
    }
    let key = |name: &str| -> Result<[u8; 32], String> {
        flag(arguments, name)?
            .ok_or_else(|| format!("{name} is required"))
            .and_then(|value| {
                decode_hex(value)
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                    .ok_or_else(|| format!("{name} must be 64 hex characters"))
            })
    };
    let pool_id = key("--pool")?;
    let sequencer_key = key("--sequencer-key")?;
    let daemon = flag(arguments, "--daemon")?
        .map(str::to_owned)
        .or_else(|| std::env::var("ABSL_SEQUENCER_BIND").ok())
        .unwrap_or_else(|| DEFAULT_DAEMON.to_owned());

    println!("Checking pool {}", hex(&pool_id));
    println!("  service        {daemon}");
    println!("  sequencer key  {}", hex(&sequencer_key));
    let report = check_pool(&Service { daemon }, pool_id, sequencer_key)
        .map_err(|finding| format!("CHECK FAILED: {finding}"))?;
    for line in &report.checked {
        println!("  ok: {line}");
    }
    println!("Not checked by this command:");
    for line in &report.not_checked {
        println!("  - {line}");
    }
    println!("CHECK PASSED: the record shown is sound.");
    Ok(())
}

/// One HTTP POST with a JSON body; returns the status and the JSON answer.
fn post(
    daemon: &str,
    path: &str,
    headers: &[(&str, String)],
    body: &str,
) -> Result<(u16, Value), String> {
    request("POST", daemon, path, headers, body)
}

/// One HTTP request; returns the status and the JSON answer.
fn request(
    method: &str,
    daemon: &str,
    path: &str,
    headers: &[(&str, String)],
    body: &str,
) -> Result<(u16, Value), String> {
    let address = daemon
        .to_socket_addrs()
        .ok()
        .and_then(|mut addresses| addresses.next())
        .ok_or_else(|| format!("`{daemon}` is not a host:port address"))?;
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(5))
        .map_err(|error| format!("cannot reach the service at {daemon}: {error}"))?;
    // Verifying collateral asks two nodes several questions; allow for it.
    stream
        .set_read_timeout(Some(Duration::from_secs(120)))
        .map_err(|error| error.to_string())?;
    let extra: String = headers
        .iter()
        .map(|(name, value)| format!("{name}: {value}\r\n"))
        .collect();
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {daemon}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .map_err(|error| format!("cannot send to the service: {error}"))?;
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .map_err(|error| format!("no answer from the service: {error}"))?;
    let text = String::from_utf8_lossy(&response);
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or("the service sent no HTTP status")?;
    let payload = text
        .split_once("\r\n\r\n")
        .map_or("", |(_, payload)| payload);
    Ok((status, serde_json::from_str(payload).unwrap_or(Value::Null)))
}
