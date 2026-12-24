//! A sequencer caught cheating, handing its pools to a new key, and the
//! watchdog.
//!
//! `prove-fault --out` turns two heads into a proof anyone can check;
//! `report-fault` shows it to a service, which freezes the key if it is its
//! own. Each key holder of a pool then runs `sign-handover` once nothing is
//! open in the pool, and the approvals go to the frozen service
//! (`hand-over`) and to the new one (`register-pool --handover-*`).
//!
//! `watch` raises an alarm when a service stops answering, its timers stop,
//! or its key is frozen.

use std::{
    process::Command,
    thread::sleep,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use absl_protocol::sequencer_handover::{
    SequencerFaultV1, SequencerHandoverV1, SignedSequencerHandoverV1,
};
use secp256k1::{Keypair, Secp256k1};
use serde_json::{Value, json};

use crate::{
    daemon_flag, decode_hex, flag, hex, key_flag, post, read_head, refuse_unknown, request,
};

/// Exit code of `abslctl watch --once` when something is wrong.
const ALARM_EXIT: i32 = 4;

fn refused(status: u16, answer: &Value) -> String {
    format!(
        "the service refused (HTTP {status}): {}",
        answer
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("no reason given")
    )
}

fn read_hex_file(path: &str) -> Result<Vec<u8>, String> {
    let text =
        std::fs::read_to_string(path).map_err(|error| format!("cannot read {path}: {error}"))?;
    decode_hex(text.trim()).ok_or_else(|| format!("{path} does not hold hex"))
}

pub fn read_fault(path: &str) -> Result<SequencerFaultV1, String> {
    SequencerFaultV1::decode(&read_hex_file(path)?).map_err(|_| {
        format!("{path} does not hold a proof that a sequencer key signed two records")
    })
}

/// Approvals from a comma-separated list of files.
pub fn read_approvals(list: &str) -> Result<Vec<SignedSequencerHandoverV1>, String> {
    list.split(',')
        .filter(|path| !path.trim().is_empty())
        .map(|path| {
            SignedSequencerHandoverV1::decode(&read_hex_file(path.trim())?)
                .map_err(|_| format!("{path} does not hold a signed handover"))
        })
        .collect()
}

/// The handover part of a register-pool request, when one was asked for.
pub fn handover_body(arguments: &[String]) -> Result<Option<Value>, String> {
    match (
        flag(arguments, "--handover-fault")?,
        flag(arguments, "--handover-approvals")?,
    ) {
        (None, None) => Ok(None),
        (Some(fault), Some(approvals)) => {
            let fault = read_fault(fault)?;
            let approvals = read_approvals(approvals)?;
            Ok(Some(json!({
                "fault_hex": hex(&fault.encode().map_err(|error| error.to_string())?),
                "approvals_hex": approvals
                    .iter()
                    .map(|approval| approval.encode().map(|bytes| hex(&bytes)))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|error| error.to_string())?,
            })))
        }
        _ => Err("--handover-fault and --handover-approvals go together".to_owned()),
    }
}

/// Write the proof two heads make, for `report-fault` and `sign-handover`.
pub fn write_fault(first_path: &str, second_path: &str, out: &str) -> Result<(), String> {
    let fault = SequencerFaultV1::new(read_head(first_path)?, read_head(second_path)?)
        .map_err(|_| "NO PROOF: the two heads can both be true".to_owned())?;
    std::fs::write(
        out,
        hex(&fault.encode().map_err(|error| error.to_string())?),
    )
    .map_err(|error| format!("cannot write {out}: {error}"))?;
    println!("  proof written to {out}");
    Ok(())
}

pub fn report_fault_command(arguments: &[String]) -> Result<(), String> {
    refuse_unknown(arguments, &["--fault", "--daemon"])?;
    let fault = read_fault(flag(arguments, "--fault")?.ok_or("--fault is required")?)?;
    let daemon = daemon_flag(arguments)?;
    let body = json!({"fault_hex": hex(&fault.encode().map_err(|error| error.to_string())?)});
    let (status, answer) = post(&daemon, "/v1/faults", &[], &body.to_string())?;
    if status != 201 {
        return Err(refused(status, &answer));
    }
    println!("Fault shown to {daemon}");
    println!("  sequencer key  {}", hex(&fault.sequencer_key()));
    println!(
        "  proof          {}",
        answer["conflict"].as_str().unwrap_or("?")
    );
    if answer["this_service"] == true {
        println!(
            "FROZEN: this is the service's own key. It takes no new orders and opens no new pools; refunds, judging, renewals and exits go on."
        );
    } else {
        println!("The key is not this service's; the service keeps the proof.");
    }
    Ok(())
}

pub fn sign_handover_command(arguments: &[String]) -> Result<(), String> {
    refuse_unknown(
        arguments,
        &[
            "--pool",
            "--fault",
            "--new-sequencer-key",
            "--kept-head",
            "--daemon",
            "--out",
        ],
    )?;
    let pool_id = key_flag(arguments, "--pool")?;
    let fault = read_fault(flag(arguments, "--fault")?.ok_or("--fault is required")?)?;
    let new_key = key_flag(arguments, "--new-sequencer-key")?;
    let out = flag(arguments, "--out")?.ok_or("--out is required")?;
    let daemon = daemon_flag(arguments)?;
    let pool = hex(&pool_id);
    // The service the pool is leaving must be the key the proof is against.
    let (status, service) = request("GET", &daemon, "/v1/sequencer", &[], "")?;
    if status != 200 {
        return Err(refused(status, &service));
    }
    if service["sequencer_key"].as_str() != Some(hex(&fault.sequencer_key()).as_str()) {
        return Err("the proof is not against this service's key".to_owned());
    }
    // Nothing may be open in the pool.
    let (status, answer) = request("GET", &daemon, &format!("/v1/pools/{pool}/status"), &[], "")?;
    if status != 200 {
        return Err(refused(status, &answer));
    }
    if answer["successor_pool_id"]
        .as_str()
        .is_some_and(|next| next != pool)
    {
        return Err(format!(
            "the pool has a successor; hand over {} instead",
            answer["successor_pool_id"].as_str().unwrap_or("?")
        ));
    }
    if answer["orders_open"].as_u64() != Some(0) || answer["open_exposure_sats"].as_u64() != Some(0)
    {
        return Err(
            "the pool still has open orders; hand it over once they are settled or refunded"
                .to_owned(),
        );
    }
    // The last head of the pool: the service's latest, which must be the one
    // this key holder kept, if it kept one.
    let (status, head) = request(
        "GET",
        &daemon,
        &format!("/v1/pools/{pool}/head/signed"),
        &[],
        "",
    )?;
    let last_head_hash = match status {
        200 => {
            let hash = head["head_hash"]
                .as_str()
                .and_then(decode_hex)
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .ok_or("the service sent no head hash")?;
            if let Some(kept) = flag(arguments, "--kept-head")? {
                let kept = read_head(kept)?;
                if kept.record.pool_id != pool_id
                    || kept.head_hash().map_err(|error| error.to_string())? != hash
                {
                    return Err(
                        "the service's latest head is not the head you kept: check the record with `abslctl check-pool --kept-head` first"
                            .to_owned(),
                    );
                }
            }
            hash
        }
        404 => [0; 32],
        _ => return Err(refused(status, &head)),
    };
    let secret = absl_protocol::keyfile::load_from_env("ABSL_COMMITTEE_KEY")?;
    let committee_key = Keypair::from_secret_key(&Secp256k1::new(), &secret)
        .x_only_public_key()
        .0
        .serialize();
    let issued_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "the system clock is before 1970")?
        .as_secs();
    let signed = SignedSequencerHandoverV1::sign(
        SequencerHandoverV1 {
            chain_genesis_hash: fault.chain_genesis_hash(),
            pool_id,
            old_sequencer_key: fault.sequencer_key(),
            new_sequencer_key: new_key,
            fault_hash: fault.fault_hash().map_err(|error| error.to_string())?,
            last_head_hash,
            committee_key,
            issued_at,
        },
        &secret,
    )
    .map_err(|error| error.to_string())?;
    std::fs::write(
        out,
        hex(&signed.encode().map_err(|error| error.to_string())?),
    )
    .map_err(|error| format!("cannot write {out}: {error}"))?;
    println!("Handover of pool {pool} signed");
    println!("  from key       {}", hex(&fault.sequencer_key()));
    println!("  to key         {}", hex(&new_key));
    println!(
        "  last head      {}",
        if last_head_hash == [0; 32] {
            "none: the pool has no record yet".to_owned()
        } else {
            hex(&last_head_hash)
        }
    );
    println!("  written to     {out}");
    Ok(())
}

pub fn hand_over_command(arguments: &[String]) -> Result<(), String> {
    refuse_unknown(arguments, &["--pool", "--fault", "--approvals", "--daemon"])?;
    let pool = hex(&key_flag(arguments, "--pool")?);
    let fault = read_fault(flag(arguments, "--fault")?.ok_or("--fault is required")?)?;
    let approvals =
        read_approvals(flag(arguments, "--approvals")?.ok_or("--approvals is required")?)?;
    let daemon = daemon_flag(arguments)?;
    let body = json!({
        "fault_hex": hex(&fault.encode().map_err(|error| error.to_string())?),
        "approvals_hex": approvals
            .iter()
            .map(|approval| approval.encode().map(|bytes| hex(&bytes)))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?,
    });
    let (status, answer) = post(
        &daemon,
        &format!("/v1/pools/{pool}/handover"),
        &[],
        &body.to_string(),
    )?;
    if status != 200 {
        return Err(refused(status, &answer));
    }
    println!("Pool {pool} handed over");
    println!(
        "  to key         {}",
        answer["new_sequencer_key"].as_str().unwrap_or("?")
    );
    println!(
        "  approved by    {} key holders",
        answer["approved_by"].as_array().map_or(0, Vec::len)
    );
    println!("The frozen service does nothing more for this pool.");
    Ok(())
}

/// What is wrong with the service, or `None` when it is well.
fn check_once(
    daemon: &str,
    stale_after: u64,
    monitor_stale_after: u64,
) -> (Option<String>, String) {
    let (status, answer) = match request("GET", daemon, "/v1/sequencer", &[], "") {
        Ok(answer) => answer,
        Err(reason) => {
            return (
                Some(format!("the service does not answer: {reason}")),
                String::new(),
            );
        }
    };
    if status != 200 {
        return (
            Some(format!("the service answers HTTP {status}")),
            String::new(),
        );
    }
    let now = answer["now"].as_u64().unwrap_or(0);
    let age = |field: &str| answer[field].as_u64().map(|at| now.saturating_sub(at));
    let summary = format!(
        "blocks {} s ago, Bitcoin checks {} s ago, {} pools",
        age("last_block_run_at").map_or("never".to_owned(), |age| age.to_string()),
        age("last_monitor_run_at").map_or("never".to_owned(), |age| age.to_string()),
        answer["pools"]
    );
    if !answer["frozen"].is_null() {
        return (
            Some(format!(
                "the sequencer key is frozen ({}): hand its pools to a new key",
                answer["frozen"]["conflict"].as_str().unwrap_or("?")
            )),
            summary,
        );
    }
    match age("last_block_run_at") {
        Some(age) if age <= stale_after => {}
        Some(age) => {
            return (
                Some(format!("the block timer has not run for {age} seconds")),
                summary,
            );
        }
        None => match age("started_at") {
            Some(age) if age <= stale_after => {}
            _ => return (Some("the block timer has never run".to_owned()), summary),
        },
    }
    if answer["pools"].as_u64().unwrap_or(0) > 0 {
        match age("last_monitor_run_at") {
            Some(age) if age <= monitor_stale_after => {}
            Some(age) => {
                return (
                    Some(format!("the Bitcoin timer has not run for {age} seconds")),
                    summary,
                );
            }
            None => return (Some("the Bitcoin timer has never run".to_owned()), summary),
        }
    }
    (None, summary)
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

pub fn watch_command(arguments: &[String]) -> Result<(), String> {
    refuse_unknown(
        arguments,
        &[
            "--daemon",
            "--every",
            "--stale-after",
            "--monitor-stale-after",
            "--once",
            "--on-alarm",
        ],
    )?;
    let daemon = daemon_flag(arguments)?;
    let every = number(arguments, "--every", 30)?;
    let stale_after = number(arguments, "--stale-after", 180)?;
    let monitor_stale_after = number(arguments, "--monitor-stale-after", 1_800)?;
    let once = arguments.iter().any(|argument| argument == "--once");
    let on_alarm = flag(arguments, "--on-alarm")?;
    let mut last_alarm: Option<String> = None;
    loop {
        let (alarm, summary) = check_once(&daemon, stale_after, monitor_stale_after);
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |time| time.as_secs());
        match &alarm {
            None => {
                if last_alarm.is_some() {
                    println!("{at} RECOVERED {daemon}: {summary}");
                } else {
                    println!("{at} OK {daemon}: {summary}");
                }
            }
            Some(reason) => {
                println!("{at} ALARM {daemon}: {reason}");
                if last_alarm.as_ref() != Some(reason) {
                    if let Some(command) = on_alarm {
                        let _ = Command::new("sh")
                            .args(["-c", command])
                            .env("ABSL_ALARM", reason)
                            .env("ABSL_ALARM_SERVICE", &daemon)
                            .status();
                    }
                }
            }
        }
        if once {
            if alarm.is_some() {
                std::process::exit(ALARM_EXIT);
            }
            return Ok(());
        }
        last_alarm = alarm;
        sleep(Duration::from_secs(every));
    }
}
