//! Operator and checker command line for a running `absl-sequencerd`.
//!
//! ```text
//! abslctl register-pool --pool <entry.json> --fee-reserve <sats>
//!                       [--order-limit <sats>] [--daemon <host:port>]
//! abslctl check-pool    --pool <pool id> --sequencer-key <public key>
//!                       [--daemon <host:port>]
//! ```
//!
//! abslctl witness-head  --pool <pool id> --sequencer-key <public key>
//!                       --state <file> [--daemon <host:port>]
//! abslctl prove-fault   --sequencer-key <public key> --first <file>
//!                       --second <file>
//!
//! `check-pool` needs no key and no trust in the service: it replays the
//! pool's public record and checks it against the sequencer's public key.
//!
//! `register-pool` asks the running service to check the pool's committee
//! seats, verify its collateral on both Bitcoin nodes, sign the registration
//! and start watching the collateral. Nothing is stopped or restarted. The
//! request is signed with the sequencer key from the locked key file `ABSL_SEQUENCER_KEY_FILE`, so
//! only whoever holds that key can make the sequencer sign.

use std::{
    process::ExitCode,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use absl_protocol::{
    ledger_head::{SignedLedgerHeadV1, heads_conflict},
    operator_request::{OPERATOR_SIGNATURE_HEADER, OPERATOR_TIME_HEADER, sign_operator_request},
};
use abslctl::check::{Source, check_pool_against};

mod fault;
mod blocksign;
mod keyholder;
mod provider;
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

  The sequencer key is read from the key file ABSL_SEQUENCER_KEY_FILE.

  abslctl check-pool --pool <pool id> --sequencer-key <public key>
                     [--kept-head <file>] [--daemon <host:port>]

    Replays the pool's public record and checks it without trusting the
    service: every block, order event, vote and decision. Anyone can run it.

    --pool           The pool's ID, 64 hex characters.
    --sequencer-key  The sequencer's public key, 64 hex characters. Get it
                     from somewhere other than the service you are checking.
    --kept-head      A signed head held outside the service, such as a key
                     holder's --state file. The record must contain it, or
                     the service is hiding entries or showing another record.

  abslctl witness-head --pool <pool id> --sequencer-key <public key>
                       --state <file> [--daemon <host:port>]

    For a key holder of the pool. Replays the record, checks that it contains
    the head kept in --state from last time, countersigns the service's
    latest signed head, sends the countersignature and keeps the head in
    --state. It signs nothing if anything is wrong. The key holder's
    operator key is read from the key file ABSL_WITNESS_KEY_FILE.

  abslctl key new --out <file>
  abslctl key lock --out <file>
  abslctl key show --file <file>

    Keys are kept in files locked with a passphrase (ABSL-KEY/1): a stolen
    file is useless without it. `new` makes a new key; `lock` locks an
    existing key read from ABSL_KEY_TO_LOCK_HEX; `show` prints a file's
    public key without opening it. The passphrase is read from
    ABSL_KEY_PASSPHRASE_FILE or ABSL_KEY_PASSPHRASE, or typed in. Programs
    load a key with <NAME>_FILE (for example ABSL_SEQUENCER_KEY_FILE) and
    the same passphrase setting. Keep the passphrase, and a copy of the file,
    offline: neither can be recovered.

  abslctl prove-fault --sequencer-key <public key> --first <file>
                      --second <file> [--out <file>]

    Checks whether two signed heads, each in a file as hex or as a --state
    file, prove that the sequencer showed two records. Needs no service.
    --out writes the proof (ABSL-FAULT/1) for the commands below.

  abslctl report-fault --fault <file> [--daemon <host:port>]

    Shows the proof to a service. Against its own key the key is frozen:
    no new orders and no new pools. Refunds the provider signed in advance,
    judging, renewals and exits go on.

  abslctl sign-handover --pool <pool id> --fault <file>
                        --new-sequencer-key <public key> --out <file>
                        [--kept-head <file>] [--daemon <host:port>]

    For each key holder of the pool, once nothing is open in it. Checks the
    frozen service and signs an approval (ABSL-HANDOVER/1) of the new key,
    naming the pool's latest head. The committee key is read from
    ABSL_COMMITTEE_KEY_FILE.

  abslctl hand-over --pool <pool id> --fault <file> --approvals <f1,f2,...>
                    [--daemon <host:port>]

    Gives the approvals to the frozen service, which then does nothing more
    for the pool. The new service takes the pool on with
    `register-pool --handover-fault <file> --handover-approvals <f1,f2,...>`.

  abslctl sign-blocks --pool-file <entry> [--daemon <host:port>]
                      [--listen <host:port>] [--state <file>] [--every <s>]
                      [--once]

    A key holder signs the pool's blocks (ABSL-BLOCKSIGN/1): a block counts
    only when as many key holders as the collateral needs have signed it.
    It signs a block only if it follows the block before it and answers
    every order this key holder saw waiting for more than two minutes:
    orders in the service's waiting list, and orders a payer sent to
    --listen (POST /v1/waiting with the signed order) because no block answered
    them. Those it hands to the service. Every --every seconds (5). The
    committee key is read from ABSL_COMMITTEE_KEY, as for the other key
    holder commands.

  abslctl keyholder-watch --pool-file <entry> [--daemon <host:port>]
                          [--state <file>] [--silence <s>] [--every <s>]
                          [--once]

    A key holder's own watchdog for a pool with standby sequencers (the
    entry's standbys). While the active service runs it notes the pool's
    latest pool and head. When the service has been silent for --silence
    seconds (600) by this watch, and a standby asks to take over from that
    same head, it signs an ABSL-TAKEOVER/1 confirmation and sends it. It
    confirms one standby per pool. The committee key is read from
    ABSL_COMMITTEE_KEY_FILE once, at the start.

  abslctl watch [--daemon <host:port>] [--every <s>] [--stale-after <s>]
                [--monitor-stale-after <s>] [--once] [--on-alarm <command>]

    The watchdog. Raises an ALARM when the service does not answer, its
    one-minute block timer has not run for --stale-after seconds (180), its
    Bitcoin timer for --monitor-stale-after (1800), or its key is frozen.
    --on-alarm runs a shell command with the reason in ABSL_ALARM. --once
    checks once and exits 4 on an alarm, for a scheduled job.

For a pool's provider and its key holders:

  abslctl pool-entry --provider-key <key> --backup-key <key>
                     --committee-keys <key,key,...> [--nums-tweak <hex>]
  abslctl pool-entry ... --nums-tweak <hex> --chain-genesis <hash>
                     --funding-tx <hex or file> [--seats <file>] [--out <file>]

    First run: prints the pool's address and a new NUMS tweak. Fund the
    address with twenty equal outputs, then run it again with the same keys
    and tweak and the funding transaction: it writes the pool's entry file,
    ready for `register-pool`. --seats is a file of the key holders' hex
    seat records, one per line.

  abslctl notes --pool <pool id> [--daemon <host:port>]

    The renewal reminder. Shows when the pool's notes are due for renewal
    (about four months), when they stop backing new orders (about five) and
    when the provider's own door opens (about six). Exits 2 when renewal is
    due and 3 when notes no longer back new orders, so a scheduled job can
    alert the provider.

  abslctl renew --pool <pool id> --pool-file <entry.json> [--feerate <sat/vB>]
  abslctl sign-renewal --pool <pool id> --pool-file <entry.json>

    The provider asks to renew every free note and signs; each key holder
    then signs. Both check the transaction against the pool's script from
    the entry file and recompute what they sign. Keys come from
    ABSL_PROVIDER_KEY_FILE and ABSL_COMMITTEE_KEY_FILE.

  abslctl top-up --pool <pool id> --pool-file <entry.json>
                 --coin <txid>:<vout> [--coin ...] --change-script <hex>
  abslctl top-up-finish --pool <pool id> --signed-tx <hex or file>
  abslctl sign-top-up --pool <pool id> --pool-file <entry.json>

    The provider tops a short pool back up with its own coins: `top-up`
    opens it and signs for the pool's note, the provider's wallet signs its
    coins, `top-up-finish` sends those signatures, and each key holder runs
    `sign-top-up`.
";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let result = match arguments.first().map(String::as_str) {
        Some("register-pool") => register_pool(&arguments[1..]),
        Some("check-pool") => check_pool_command(&arguments[1..]),
        Some("witness-head") => witness_head_command(&arguments[1..]),
        Some("prove-fault") => prove_fault_command(&arguments[1..]),
        Some("report-fault") => fault::report_fault_command(&arguments[1..]),
        Some("sign-handover") => fault::sign_handover_command(&arguments[1..]),
        Some("hand-over") => fault::hand_over_command(&arguments[1..]),
        Some("watch") => fault::watch_command(&arguments[1..]),
        Some("keyholder-watch") => keyholder::keyholder_watch_command(&arguments[1..]),
        Some("sign-blocks") => blocksign::sign_blocks_command(&arguments[1..]),
        Some("key") => key_command(&arguments[1..]),
        Some("pool-entry") => provider::pool_entry_command(&arguments[1..]),
        Some("notes") => provider::notes_command(&arguments[1..]),
        Some("renew") => provider::renew_command(&arguments[1..]),
        Some("sign-renewal") => provider::sign_renewal_command(&arguments[1..]),
        Some("top-up") => provider::top_up_command(&arguments[1..]),
        Some("top-up-finish") => provider::top_up_finish_command(&arguments[1..]),
        Some("sign-top-up") => provider::sign_top_up_command(&arguments[1..]),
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

/// The passphrase for a key file: from ABSL_KEY_PASSPHRASE_FILE,
/// ABSL_KEY_PASSPHRASE, or typed on standard input.
fn passphrase() -> Result<String, String> {
    if let Ok(file) = std::env::var("ABSL_KEY_PASSPHRASE_FILE") {
        return std::fs::read_to_string(&file)
            .map(|text| text.trim_end_matches(['\r', '\n']).to_owned())
            .map_err(|error| format!("cannot read {file}: {error}"));
    }
    if let Ok(passphrase) = std::env::var("ABSL_KEY_PASSPHRASE") {
        return Ok(passphrase);
    }
    eprint!("passphrase: ");
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|error| format!("cannot read the passphrase: {error}"))?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

fn key_command(arguments: &[String]) -> Result<(), String> {
    use absl_protocol::keyfile;
    let write_new = |path: &str, secret: &SecretKey| -> Result<(), String> {
        if std::path::Path::new(path).exists() {
            return Err(format!("{path} exists; a key file is never overwritten"));
        }
        let text = keyfile::lock(secret, &passphrase()?).map_err(|error| error.to_string())?;
        std::fs::write(path, text).map_err(|error| format!("cannot write {path}: {error}"))?;
        println!("Locked key written to {path}");
        println!("  public key   {}", hex(&keyfile::public_key(secret)));
        Ok(())
    };
    match arguments.first().map(String::as_str) {
        Some("new") => {
            refuse_unknown(&arguments[1..], &["--out"])?;
            let out = flag(&arguments[1..], "--out")?.ok_or("--out is required")?;
            write_new(
                out,
                &keyfile::new_secret().map_err(|error| error.to_string())?,
            )
        }
        Some("lock") => {
            refuse_unknown(&arguments[1..], &["--out"])?;
            let out = flag(&arguments[1..], "--out")?.ok_or("--out is required")?;
            let secret = std::env::var("ABSL_KEY_TO_LOCK_HEX")
                .ok()
                .and_then(|text| decode_hex(text.trim()))
                .and_then(|bytes| SecretKey::from_slice(&bytes).ok())
                .ok_or("ABSL_KEY_TO_LOCK_HEX must hold the key to lock, 64 hex characters")?;
            write_new(out, &secret)
        }
        Some("show") => {
            refuse_unknown(&arguments[1..], &["--file"])?;
            let file = flag(&arguments[1..], "--file")?.ok_or("--file is required")?;
            let text = std::fs::read_to_string(file)
                .map_err(|error| format!("cannot read {file}: {error}"))?;
            let public = keyfile::file_public_key(&text).map_err(|error| error.to_string())?;
            println!("{}", hex(&public));
            Ok(())
        }
        _ => Err(format!("key needs new, lock or show\n\n{USAGE}")),
    }
}

fn register_pool(arguments: &[String]) -> Result<(), String> {
    let known = [
        "--pool",
        "--fee-reserve",
        "--order-limit",
        "--daemon",
        "--handover-fault",
        "--handover-approvals",
    ];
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

    let secret = absl_protocol::keyfile::load_from_env("ABSL_SEQUENCER_KEY")?;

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
    let handover = fault::handover_body(arguments)?;
    if let Some(handover) = &handover {
        body["handover"] = handover.clone();
    }
    let body = body.to_string();
    let issued_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "the system clock is before 1970")?
        .as_secs();
    let signature = sign_operator_request(REGISTER_POOL_ROUTE, issued_at, body.as_bytes(), &secret);

    println!("Registering pool {pool_id}");
    if handover.is_some() {
        println!("  taken over from a frozen sequencer key, with its key holders' approvals");
    }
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

/// A 32-byte value given as 64 hex characters after `name`.
fn key_flag(arguments: &[String], name: &str) -> Result<[u8; 32], String> {
    flag(arguments, name)?
        .ok_or_else(|| format!("{name} is required"))
        .and_then(|value| {
            decode_hex(value)
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .ok_or_else(|| format!("{name} must be 64 hex characters"))
        })
}

fn refuse_unknown(arguments: &[String], known: &[&str]) -> Result<(), String> {
    match arguments
        .iter()
        .find(|argument| argument.starts_with("--") && !known.contains(&argument.as_str()))
    {
        Some(unknown) => Err(format!("unknown option `{unknown}`\n\n{USAGE}")),
        None => Ok(()),
    }
}

fn daemon_flag(arguments: &[String]) -> Result<String, String> {
    Ok(flag(arguments, "--daemon")?
        .map(str::to_owned)
        .or_else(|| std::env::var("ABSL_SEQUENCER_BIND").ok())
        .unwrap_or_else(|| DEFAULT_DAEMON.to_owned()))
}

/// A signed head read from a file: either the head as hex, or a key
/// holder's state file, which holds it as `head_hex`.
fn read_head(path: &str) -> Result<SignedLedgerHeadV1, String> {
    let content =
        std::fs::read_to_string(path).map_err(|error| format!("cannot read {path}: {error}"))?;
    let text = match serde_json::from_str::<Value>(&content) {
        Ok(state) => state
            .get("head_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{path} has no `head_hex`"))?
            .to_owned(),
        Err(_) => content.trim().to_owned(),
    };
    decode_hex(&text)
        .and_then(|bytes| SignedLedgerHeadV1::decode(&bytes).ok())
        .ok_or_else(|| format!("{path} does not hold a valid signed head"))
}

fn print_report(report: &abslctl::check::Report) {
    for line in &report.checked {
        println!("  ok: {line}");
    }
    println!("Not checked by this command:");
    for line in &report.not_checked {
        println!("  - {line}");
    }
}

fn check_pool_command(arguments: &[String]) -> Result<(), String> {
    refuse_unknown(
        arguments,
        &["--pool", "--sequencer-key", "--kept-head", "--daemon"],
    )?;
    let pool_id = key_flag(arguments, "--pool")?;
    let sequencer_key = key_flag(arguments, "--sequencer-key")?;
    let kept: Vec<SignedLedgerHeadV1> = match flag(arguments, "--kept-head")? {
        Some(path) => vec![read_head(path)?],
        None => Vec::new(),
    };
    let daemon = daemon_flag(arguments)?;

    println!("Checking pool {}", hex(&pool_id));
    println!("  service        {daemon}");
    println!("  sequencer key  {}", hex(&sequencer_key));
    let report = check_pool_against(&Service { daemon }, pool_id, sequencer_key, &kept)
        .map_err(|finding| format!("CHECK FAILED: {finding}"))?;
    print_report(&report);
    println!("CHECK PASSED: the record shown is sound.");
    Ok(())
}

fn witness_head_command(arguments: &[String]) -> Result<(), String> {
    refuse_unknown(
        arguments,
        &["--pool", "--sequencer-key", "--state", "--daemon"],
    )?;
    let pool_id = key_flag(arguments, "--pool")?;
    let sequencer_key = key_flag(arguments, "--sequencer-key")?;
    let state_path = flag(arguments, "--state")?.ok_or("--state is required")?;
    let daemon = daemon_flag(arguments)?;
    let secret = absl_protocol::keyfile::load_from_env("ABSL_WITNESS_KEY")?;
    // A key holder does not countersign for a key proven to cheat.
    if let Ok((200, service)) = request("GET", &daemon, "/v1/sequencer", &[], "") {
        if !service["frozen"].is_null() {
            return Err(
                "the sequencer key is frozen: a proof that it signed two records was shown. Countersign nothing; sign a handover once the pool has nothing open"
                    .to_owned(),
            );
        }
    }

    let kept: Vec<SignedLedgerHeadV1> = if std::path::Path::new(state_path).exists() {
        let head = read_head(state_path)?;
        if head.record.pool_id != pool_id {
            return Err(format!("{state_path} holds a head of another pool"));
        }
        vec![head]
    } else {
        Vec::new()
    };
    println!("Witnessing pool {}", hex(&pool_id));
    println!("  service        {daemon}");
    match kept.first() {
        Some(head) => println!(
            "  head kept      block {}, event {}",
            head.record.block_sequence, head.record.event_count
        ),
        None => println!("  head kept      none yet: this is the first"),
    }
    let service = Service {
        daemon: daemon.clone(),
    };
    let report = check_pool_against(&service, pool_id, sequencer_key, &kept)
        .map_err(|finding| format!("NOT SIGNED: {finding}"))?;
    for line in &report.checked {
        println!("  ok: {line}");
    }
    let head = report
        .head
        .ok_or("NOT SIGNED: the service has not signed a head for this pool yet")?;
    let (witness_key, signature) = head
        .countersign(&secret)
        .map_err(|_| "NOT SIGNED: this key cannot countersign the head".to_owned())?;
    let head_hash = head.head_hash().map_err(|_| "the head cannot be hashed")?;
    let head_hex = hex(&head.encode().map_err(|_| "the head cannot be encoded")?);
    // Keep the head before sending anything: what was signed is never lost.
    let state = json!({
        "pool_id": hex(&pool_id),
        "head_hex": head_hex,
        "head_hash": hex(&head_hash),
        "witness_key_hex": hex(&witness_key),
        "signature_hex": hex(&signature),
    });
    let temporary = format!("{state_path}.new");
    std::fs::write(
        &temporary,
        serde_json::to_string_pretty(&state).map_err(|error| error.to_string())?,
    )
    .and_then(|()| std::fs::rename(&temporary, state_path))
    .map_err(|error| format!("NOT SIGNED: cannot write {state_path}: {error}"))?;
    let (status, answer) = post(
        &daemon,
        &format!("/v1/pools/{}/head/countersignatures", hex(&pool_id)),
        &[],
        &json!({
            "head_hash_hex": hex(&head_hash),
            "witness_key_hex": hex(&witness_key),
            "signature_hex": hex(&signature),
        })
        .to_string(),
    )?;
    if status != 202 {
        return Err(format!(
            "the head is countersigned and kept in {state_path}, but the service refused the countersignature (HTTP {status}): {}",
            answer["error"].as_str().unwrap_or("no reason given")
        ));
    }
    println!(
        "Countersigned: block {}, event {}, {} judge list(s).",
        head.record.block_sequence, head.record.event_count, head.record.judge_list_count
    );
    println!(
        "  held by        {} of this pool's key holders",
        answer["countersignatures"].as_array().map_or(0, Vec::len)
    );
    println!("  kept in        {state_path}");
    Ok(())
}

fn prove_fault_command(arguments: &[String]) -> Result<(), String> {
    refuse_unknown(
        arguments,
        &["--sequencer-key", "--first", "--second", "--out"],
    )?;
    let sequencer_key = key_flag(arguments, "--sequencer-key")?;
    let first = read_head(flag(arguments, "--first")?.ok_or("--first is required")?)?;
    let second = read_head(flag(arguments, "--second")?.ok_or("--second is required")?)?;
    for (name, head) in [("first", &first), ("second", &second)] {
        if head.record.sequencer_key != sequencer_key {
            return Err(format!(
                "NO PROOF: the {name} head is not signed by this sequencer key"
            ));
        }
        println!(
            "  {name:<6} head: pool {}, block {}, event {}, {} judge list(s)",
            hex(&head.record.pool_id[..6]),
            head.record.block_sequence,
            head.record.event_count,
            head.record.judge_list_count
        );
    }
    match heads_conflict(&first, &second).map_err(|_| "NO PROOF: a head's signature is invalid")? {
        Some(fault) => {
            println!(
                "FAULT PROVEN ({fault:?}): this sequencer key signed two heads for one pool that cannot both be true."
            );
            if let Some(out) = flag(arguments, "--out")? {
                fault::write_fault(
                    flag(arguments, "--first")?.unwrap_or_default(),
                    flag(arguments, "--second")?.unwrap_or_default(),
                    out,
                )?;
            }
            Ok(())
        }
        None => {
            Err("NO PROOF: the two heads can both be true, or are for different pools".to_owned())
        }
    }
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

/// One HTTP request; returns the status and the JSON answer. `daemon` is
/// `host:port`, or `https://host:port` for a service behind TLS.
fn request(
    method: &str,
    daemon: &str,
    path: &str,
    headers: &[(&str, String)],
    body: &str,
) -> Result<(u16, Value), String> {
    let (host, _) = absl_adapters::transport::service_address(daemon);
    let extra: String = headers
        .iter()
        .map(|(name, value)| format!("{name}: {value}\r\n"))
        .collect();
    let sent = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    // Verifying collateral asks two nodes several questions; allow for it.
    let response =
        absl_adapters::transport::exchange(daemon, sent.as_bytes(), Duration::from_secs(120))?;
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
