//! Signet collateral verification through two local Bitcoin Core JSON-RPC nodes.
//!
//! RPC credentials and connections are restricted to loopback. Operators can
//! expose a remote node only through a separately secured tunnel. This module
//! verifies outputs against an exact descriptor scriptPubKey and reserves them
//! in the shared outpoint registry only after both nodes agree.

use absl_engine::committee::{CommitteeStage, check_stage_collateral};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use absl_protocol::pool_registration::{PoolOutPointV1, PoolRegistrationV1};
use miniscript::bitcoin::{Transaction, Txid, consensus, hashes::Hash};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::bitcoin::{
    BitcoinCollateralVerifier, BitcoinVerificationError, CollateralState, OutpointRegistryError,
    PoolCollateralRequest, SqliteOutpointRegistry, VerifiedPoolCollateral,
};
use crate::bitcoin_descriptor::build_block7_state_descriptors_v1;

pub const MINIMUM_COLLATERAL_CONFIRMATIONS: u32 = 6;
const COINBASE_MATURITY: u32 = 100;
const MAX_MONEY_SATS: u64 = 2_100_000_000_000_000;
const MAX_RPC_RESPONSE_BYTES: usize = 5_242_880;
const RPC_TIMEOUT: Duration = Duration::from_secs(10);
const REPORT_DOMAIN: &[u8] = b"ABSL/BITCOIN-CORE-COLLATERAL-REPORT/1\0";
const QUORUM_REPORT_DOMAIN: &[u8] = b"ABSL/BITCOIN-CORE-QUORUM-REPORT/1\0";

static NEXT_RPC_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoreChainSnapshot {
    pub chain: String,
    pub tip_height: u32,
    pub tip_hash: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoreUtxo {
    pub value_sats: u64,
    pub confirmations: u32,
    pub script_pubkey: Vec<u8>,
    pub coinbase: bool,
}

/// A transaction Bitcoin Core reports as spending a tracked collateral output.
/// `block_hash` is absent while the transaction is only in the mempool.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoreSpendingTransaction {
    pub txid: [u8; 32],
    pub raw_transaction: Vec<u8>,
    pub block_hash: Option<[u8; 32]>,
    pub block_height: Option<u32>,
    pub confirmations: u32,
}

/// Minimal interface so the policy logic can be tested without a live node.
pub trait BitcoinCoreRpc: Send + Sync {
    fn genesis_hash(&self) -> Result<[u8; 32], BitcoinVerificationError>;
    fn chain_snapshot(&self) -> Result<CoreChainSnapshot, BitcoinVerificationError>;
    fn get_txout(
        &self,
        outpoint: PoolOutPointV1,
    ) -> Result<Option<CoreUtxo>, BitcoinVerificationError>;

    /// Return the current spender, including confirmed spenders from
    /// `txospenderindex`. Implementations without that index may report the
    /// mempool spender only, but must not represent an unknown result as none.
    fn get_spending_transaction(
        &self,
        _outpoint: PoolOutPointV1,
    ) -> Result<Option<CoreSpendingTransaction>, BitcoinVerificationError> {
        Err(BitcoinVerificationError::Unavailable)
    }

    /// The median feerate, in satoshis per virtual byte, of each of the last
    /// `blocks` blocks ending at the current tip, with the tip height.
    /// Implementations that cannot read block statistics must return an
    /// error, never an empty or invented list.
    fn recent_median_feerates(
        &self,
        _blocks: u32,
    ) -> Result<(u32, Vec<u64>), BitcoinVerificationError> {
        Err(BitcoinVerificationError::Unavailable)
    }

    /// The hash of the block at `height` in the node's best chain.
    fn block_hash_at(&self, _height: u32) -> Result<[u8; 32], BitcoinVerificationError> {
        Err(BitcoinVerificationError::Unavailable)
    }

    /// Hand a signed transaction to the node for relay and return its txid.
    /// Implementations that cannot broadcast must return an error.
    fn send_raw_transaction(
        &self,
        _raw_transaction: &[u8],
    ) -> Result<[u8; 32], BitcoinVerificationError> {
        Err(BitcoinVerificationError::Unavailable)
    }
}

/// Confirmations a refund needs, by both nodes' agreement, before the order
/// it pays is closed. The same depth collateral needs before it is accepted.
pub const REFUND_CONFIRMATIONS: u32 = 6;

/// Where a refund transaction stands on Bitcoin, by both nodes' agreement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefundChainState {
    /// Neither node knows a transaction spending the collateral.
    NotSeen,
    /// Both nodes have the refund, in the mempool (0) or in a block.
    Seen { confirmations: u32 },
    /// Both nodes report the collateral spent by a different transaction.
    /// The refund can never confirm; this needs a person.
    /// `in_block` is true once a block holds the other transaction.
    SpentByAnotherTransaction { txid: [u8; 32], in_block: bool },
}

/// How many times a recheck is tried when it cannot be completed, before the
/// pool is paused until the next timer run.
const REVALIDATION_ATTEMPTS: u32 = 3;

/// How many recent blocks the fee gauge reads.
pub const FEE_GAUGE_BLOCKS: u32 = 6;

/// A fee reading both nodes produced. `feerate_sat_per_vb` is the highest
/// median feerate either node saw in the last [`FEE_GAUGE_BLOCKS`] blocks,
/// and never below 1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FeeObservation {
    pub feerate_sat_per_vb: u64,
    pub tip_height: u32,
}

/// Bitcoin Core JSON-RPC client restricted to a loopback socket and HTTP.
/// This avoids sending Basic credentials over an unencrypted network.
pub struct BitcoinCoreClient {
    address: SocketAddr,
    path: String,
    basic_auth: String,
}

impl BitcoinCoreClient {
    /// Create a local-node RPC client. Use Bitcoin Core's `rpcauth` or cookie
    /// credentials. The endpoint must be loopback; use an SSH tunnel for remote
    /// nodes and point this client at its local forwarded port.
    pub fn new(
        address: SocketAddr,
        path: impl Into<String>,
        username: &str,
        password: &str,
    ) -> Result<Self, BitcoinVerificationError> {
        let path = path.into();
        if !address.ip().is_loopback()
            || !path.starts_with('/')
            || path.contains(['\r', '\n', ' '])
            || username.contains(['\r', '\n', ':'])
            || password.contains(['\r', '\n'])
            || username.is_empty()
            || password.is_empty()
        {
            return Err(BitcoinVerificationError::InvalidRequest);
        }
        Ok(Self {
            address,
            path,
            basic_auth: base64_encode(format!("{username}:{password}").as_bytes()),
        })
    }

    /// Read Bitcoin Core's standard `.cookie` file without displaying or
    /// logging its contents.
    pub fn from_cookie_file(
        address: SocketAddr,
        path: impl Into<String>,
        cookie_path: impl AsRef<std::path::Path>,
    ) -> Result<Self, BitcoinVerificationError> {
        let contents = std::fs::read_to_string(cookie_path)
            .map_err(|_| BitcoinVerificationError::Unavailable)?;
        let (username, password) = contents
            .trim()
            .split_once(':')
            .ok_or(BitcoinVerificationError::InvalidRequest)?;
        Self::new(address, path, username, password)
    }

    fn call(&self, method: &str, params: Value) -> Result<Value, BitcoinVerificationError> {
        let id = NEXT_RPC_ID.fetch_add(1, Ordering::Relaxed);
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "1.0",
            "id": id,
            "method": method,
            "params": params,
        }))
        .map_err(|_| BitcoinVerificationError::Unavailable)?;

        let mut stream = TcpStream::connect_timeout(&self.address, RPC_TIMEOUT)
            .map_err(|_| BitcoinVerificationError::Unavailable)?;
        stream
            .set_read_timeout(Some(RPC_TIMEOUT))
            .map_err(|_| BitcoinVerificationError::Unavailable)?;
        stream
            .set_write_timeout(Some(RPC_TIMEOUT))
            .map_err(|_| BitcoinVerificationError::Unavailable)?;
        write!(
            stream,
            "POST {} HTTP/1.1\r\nHost: {}\r\nAuthorization: Basic {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.path,
            self.address,
            self.basic_auth,
            body.len()
        )
        .and_then(|()| stream.write_all(&body))
        .map_err(|_| BitcoinVerificationError::Unavailable)?;

        let mut response = Vec::new();
        stream
            .take((MAX_RPC_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut response)
            .map_err(|_| BitcoinVerificationError::Unavailable)?;
        parse_http_rpc_response(&response, id)
    }
}

impl BitcoinCoreRpc for BitcoinCoreClient {
    fn genesis_hash(&self) -> Result<[u8; 32], BitcoinVerificationError> {
        let value = self.call("getblockhash", json!([0]))?;
        let text = value
            .as_str()
            .ok_or(BitcoinVerificationError::Unavailable)?;
        let hash = miniscript::bitcoin::BlockHash::from_str(text)
            .map_err(|_| BitcoinVerificationError::Unavailable)?;
        Ok(hash.to_byte_array())
    }

    fn block_hash_at(&self, height: u32) -> Result<[u8; 32], BitcoinVerificationError> {
        let value = self.call("getblockhash", json!([height]))?;
        let text = value
            .as_str()
            .ok_or(BitcoinVerificationError::Unavailable)?;
        let hash = miniscript::bitcoin::BlockHash::from_str(text)
            .map_err(|_| BitcoinVerificationError::Unavailable)?;
        Ok(hash.to_byte_array())
    }

    fn chain_snapshot(&self) -> Result<CoreChainSnapshot, BitcoinVerificationError> {
        let value = self.call("getblockchaininfo", json!([]))?;
        let chain = value
            .get("chain")
            .and_then(Value::as_str)
            .ok_or(BitcoinVerificationError::Unavailable)?;
        let height = value
            .get("blocks")
            .and_then(Value::as_u64)
            .and_then(|height| u32::try_from(height).ok())
            .ok_or(BitcoinVerificationError::Unavailable)?;
        let best_hash = value
            .get("bestblockhash")
            .and_then(Value::as_str)
            .ok_or(BitcoinVerificationError::Unavailable)?;
        let tip_hash = miniscript::bitcoin::BlockHash::from_str(best_hash)
            .map_err(|_| BitcoinVerificationError::Unavailable)?
            .to_byte_array();
        Ok(CoreChainSnapshot {
            chain: chain.to_owned(),
            tip_height: height,
            tip_hash,
        })
    }

    fn recent_median_feerates(
        &self,
        blocks: u32,
    ) -> Result<(u32, Vec<u64>), BitcoinVerificationError> {
        if blocks == 0 {
            return Err(BitcoinVerificationError::InvalidRequest);
        }
        let tip = self.chain_snapshot()?.tip_height;
        let first = tip.saturating_sub(blocks - 1);
        let mut medians = Vec::new();
        for height in first..=tip {
            // feerate_percentiles is [10th, 25th, 50th, 75th, 90th] in sat/vB.
            let stats = self.call("getblockstats", json!([height, ["feerate_percentiles"]]))?;
            let median = stats
                .get("feerate_percentiles")
                .and_then(Value::as_array)
                .filter(|values| values.len() == 5)
                .and_then(|values| values[2].as_u64())
                .ok_or(BitcoinVerificationError::Unavailable)?;
            medians.push(median);
        }
        Ok((tip, medians))
    }

    fn send_raw_transaction(
        &self,
        raw_transaction: &[u8],
    ) -> Result<[u8; 32], BitcoinVerificationError> {
        let transaction: Transaction = consensus::deserialize(raw_transaction)
            .map_err(|_| BitcoinVerificationError::InvalidRequest)?;
        let hex: String = raw_transaction
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let value = self.call("sendrawtransaction", json!([hex]))?;
        let reported = value
            .as_str()
            .and_then(|text| Txid::from_str(text).ok())
            .ok_or(BitcoinVerificationError::Unavailable)?;
        if reported != transaction.compute_txid() {
            return Err(BitcoinVerificationError::Unavailable);
        }
        Ok(reported.to_byte_array())
    }

    fn get_txout(
        &self,
        outpoint: PoolOutPointV1,
    ) -> Result<Option<CoreUtxo>, BitcoinVerificationError> {
        let txid = Txid::from_byte_array(outpoint.txid).to_string();
        let value = self.call("gettxout", json!([txid, outpoint.vout, true]))?;
        if value.is_null() {
            return Ok(None);
        }
        let value_sats = value
            .get("value")
            .and_then(Value::as_number)
            .and_then(|number| parse_btc_sats(&number.to_string()).ok())
            .ok_or(BitcoinVerificationError::Unavailable)?;
        let confirmations = value
            .get("confirmations")
            .and_then(Value::as_u64)
            .and_then(|count| u32::try_from(count).ok())
            .ok_or(BitcoinVerificationError::Unavailable)?;
        let coinbase = value
            .get("coinbase")
            .and_then(Value::as_bool)
            .ok_or(BitcoinVerificationError::Unavailable)?;
        let script_hex = value
            .get("scriptPubKey")
            .and_then(|script| script.get("hex"))
            .and_then(Value::as_str)
            .ok_or(BitcoinVerificationError::Unavailable)?;
        let script_pubkey = decode_hex(script_hex)?;
        Ok(Some(CoreUtxo {
            value_sats,
            confirmations,
            script_pubkey,
            coinbase,
        }))
    }

    fn get_spending_transaction(
        &self,
        outpoint: PoolOutPointV1,
    ) -> Result<Option<CoreSpendingTransaction>, BitcoinVerificationError> {
        let txid = Txid::from_byte_array(outpoint.txid).to_string();
        let result = self.call(
            "gettxspendingprevout",
            json!([[{"txid": txid, "vout": outpoint.vout}], {
                "mempool_only": false,
                "return_spending_tx": true
            }]),
        )?;
        let item = result
            .as_array()
            .and_then(|items| items.first())
            .ok_or(BitcoinVerificationError::Unavailable)?;
        if item.get("spendingtxid").is_none() {
            return Ok(None);
        }
        let spending_hex = item
            .get("spendingtx")
            .and_then(Value::as_str)
            .ok_or(BitcoinVerificationError::Unavailable)?;
        let raw_transaction = decode_hex(spending_hex)?;
        let transaction: Transaction = consensus::deserialize(&raw_transaction)
            .map_err(|_| BitcoinVerificationError::Unavailable)?;
        let reported_txid = item
            .get("spendingtxid")
            .and_then(Value::as_str)
            .and_then(|text| Txid::from_str(text).ok())
            .ok_or(BitcoinVerificationError::Unavailable)?;
        if transaction.compute_txid() != reported_txid
            || !transaction.input.iter().any(|input| {
                input.previous_output.txid.to_byte_array() == outpoint.txid
                    && input.previous_output.vout == outpoint.vout
            })
        {
            return Err(BitcoinVerificationError::Unavailable);
        }

        let (block_hash, block_height, confirmations) =
            if let Some(block_hash_text) = item.get("blockhash").and_then(Value::as_str) {
                let block_hash = miniscript::bitcoin::BlockHash::from_str(block_hash_text)
                    .map_err(|_| BitcoinVerificationError::Unavailable)?;
                let header = self.call("getblockheader", json!([block_hash_text, true]))?;
                let confirmations = header
                    .get("confirmations")
                    .and_then(Value::as_i64)
                    .filter(|count| *count > 0)
                    .and_then(|count| u32::try_from(count).ok())
                    .ok_or(BitcoinVerificationError::Unavailable)?;
                let height = header
                    .get("height")
                    .and_then(Value::as_u64)
                    .and_then(|height| u32::try_from(height).ok())
                    .ok_or(BitcoinVerificationError::Unavailable)?;
                (
                    Some(block_hash.to_byte_array()),
                    Some(height),
                    confirmations,
                )
            } else {
                (None, None, 0)
            };

        Ok(Some(CoreSpendingTransaction {
            txid: reported_txid.to_byte_array(),
            raw_transaction,
            block_hash,
            block_height,
            confirmations,
        }))
    }
}

/// Requires two nodes with distinct configured operator identities. The
/// software can check identity labels differ; operators must independently
/// attest that organizations and infrastructure are not affiliated.
pub struct BitcoinCoreQuorumVerifier {
    primary: Arc<dyn BitcoinCoreRpc>,
    primary_operator_id: [u8; 32],
    secondary: Arc<dyn BitcoinCoreRpc>,
    secondary_operator_id: [u8; 32],
    registry: Arc<SqliteOutpointRegistry>,
}

impl BitcoinCoreQuorumVerifier {
    pub fn new(
        primary: Arc<dyn BitcoinCoreRpc>,
        primary_operator_id: [u8; 32],
        secondary: Arc<dyn BitcoinCoreRpc>,
        secondary_operator_id: [u8; 32],
        registry: Arc<SqliteOutpointRegistry>,
    ) -> Result<Self, BitcoinVerificationError> {
        if primary_operator_id == [0; 32]
            || secondary_operator_id == [0; 32]
            || primary_operator_id == secondary_operator_id
        {
            return Err(BitcoinVerificationError::InvalidRequest);
        }
        Ok(Self {
            primary,
            primary_operator_id,
            secondary,
            secondary_operator_id,
            registry,
        })
    }

    /// Read recent block feerates from both nodes for the fee gauge. If
    /// either node cannot answer there is no reading. When the nodes differ,
    /// the higher feerate is used, since a reserve sized for the lower one
    /// could fall short.
    pub fn observe_feerate(&self) -> Result<FeeObservation, BitcoinVerificationError> {
        let (primary_tip, primary) = self.primary.recent_median_feerates(FEE_GAUGE_BLOCKS)?;
        let (secondary_tip, secondary) = self.secondary.recent_median_feerates(FEE_GAUGE_BLOCKS)?;
        if primary.is_empty() || secondary.is_empty() {
            return Err(BitcoinVerificationError::Unavailable);
        }
        let highest = primary
            .iter()
            .chain(secondary.iter())
            .copied()
            .max()
            .unwrap_or(0)
            .max(1);
        Ok(FeeObservation {
            feerate_sat_per_vb: highest,
            tip_height: primary_tip.min(secondary_tip),
        })
    }

    /// The chain tip both nodes agree on, as (height, block hash). If the
    /// nodes differ there is no answer; the caller tries again later.
    /// The hash of the block at `height`, when both nodes agree on it.
    pub fn agreed_block_hash(&self, height: u32) -> Result<[u8; 32], BitcoinVerificationError> {
        let first = self.primary.block_hash_at(height)?;
        if self.secondary.block_hash_at(height)? != first {
            return Err(BitcoinVerificationError::NodeDisagreement);
        }
        Ok(first)
    }

    /// The txid of the transaction spending `outpoint`, when both nodes
    /// agree on it; `None` when it is unspent on both.
    pub fn agreed_spending_txid(
        &self,
        outpoint: PoolOutPointV1,
    ) -> Result<Option<[u8; 32]>, BitcoinVerificationError> {
        let first = self
            .primary
            .get_spending_transaction(outpoint)?
            .map(|spender| spender.txid);
        let second = self
            .secondary
            .get_spending_transaction(outpoint)?
            .map(|spender| spender.txid);
        if first != second {
            return Err(BitcoinVerificationError::NodeDisagreement);
        }
        Ok(first)
    }

    /// Hand a signed transaction to both nodes again, as after a reorg that
    /// put it back in the mempool or dropped it. Refusals are ignored: a node
    /// that already has it, or has it in a block, says so.
    pub fn resend_transaction(&self, signed_transaction: &[u8]) {
        let _ = self.primary.send_raw_transaction(signed_transaction);
        let _ = self.secondary.send_raw_transaction(signed_transaction);
    }

    pub fn agreed_tip(&self) -> Result<(u32, [u8; 32]), BitcoinVerificationError> {
        let primary = self.primary.chain_snapshot()?;
        let secondary = self.secondary.chain_snapshot()?;
        if primary != secondary {
            return Err(BitcoinVerificationError::Unavailable);
        }
        Ok((primary.tip_height, primary.tip_hash))
    }

    /// Where the refund that spends `request`'s single collateral output
    /// stands. Both nodes must agree on the chain tip and on what, if
    /// anything, spends the collateral; otherwise there is no answer and the
    /// caller tries again later.
    pub fn refund_chain_state(
        &self,
        request: &PoolCollateralRequest,
        refund_txid: [u8; 32],
    ) -> Result<RefundChainState, BitcoinVerificationError> {
        let [outpoint] = request.outpoints.as_slice() else {
            return Err(BitcoinVerificationError::InvalidRequest);
        };
        self.spend_chain_state(request, *outpoint, refund_txid)
    }

    /// Where the transaction `txid`, which spends `outpoint` of the pool
    /// described by `request`, stands. For a pool held as notes, `outpoint`
    /// is one of the notes the refund or top-up spends.
    pub fn spend_chain_state(
        &self,
        request: &PoolCollateralRequest,
        outpoint: PoolOutPointV1,
        refund_txid: [u8; 32],
    ) -> Result<RefundChainState, BitcoinVerificationError> {
        let outpoint = &outpoint;
        let before = self.primary.chain_snapshot()?;
        if before.chain != "signet"
            || self.secondary.chain_snapshot()? != before
            || self.primary.genesis_hash()? != request.chain_genesis_hash
            || self.secondary.genesis_hash()? != request.chain_genesis_hash
        {
            return Err(BitcoinVerificationError::NodeDisagreement);
        }
        let first = self.primary.get_spending_transaction(*outpoint)?;
        let second = self.secondary.get_spending_transaction(*outpoint)?;
        if first != second {
            return Err(BitcoinVerificationError::NodeDisagreement);
        }
        let state = match first {
            None => RefundChainState::NotSeen,
            Some(spender) if spender.txid != refund_txid => {
                RefundChainState::SpentByAnotherTransaction {
                    txid: spender.txid,
                    in_block: spender.block_hash.is_some(),
                }
            }
            Some(spender) => {
                // A confirmation count must match the height the node gives.
                let confirmations = match spender.block_height {
                    Some(height) => before
                        .tip_height
                        .checked_sub(height)
                        .and_then(|depth| depth.checked_add(1))
                        .filter(|expected| {
                            spender.block_hash.is_some() && *expected == spender.confirmations
                        })
                        .ok_or(BitcoinVerificationError::NodeDisagreement)?,
                    None if spender.block_hash.is_none() && spender.confirmations == 0 => 0,
                    None => return Err(BitcoinVerificationError::NodeDisagreement),
                };
                RefundChainState::Seen { confirmations }
            }
        };
        if self.primary.chain_snapshot()? != before || self.secondary.chain_snapshot()? != before {
            return Err(BitcoinVerificationError::ChainChangedDuringVerification);
        }
        Ok(state)
    }

    /// Broadcast a signed refund transaction, unless the nodes already have
    /// it. It must spend exactly `request`'s single collateral output. If the
    /// collateral is already spent by another transaction nothing is sent.
    /// Returns where the refund stands after the attempt.
    ///
    /// The transaction is handed to both nodes. The first node must accept
    /// it; the second may refuse because it already received it by relay.
    pub fn broadcast_refund(
        &self,
        request: &PoolCollateralRequest,
        signed_transaction: &[u8],
    ) -> Result<RefundChainState, BitcoinVerificationError> {
        self.broadcast_collateral_spend(request, signed_transaction, false, &[])
    }

    /// As [`Self::broadcast_refund`], but an unconfirmed spend whose txid is
    /// in `replaces` (a refund this one replaces at a higher fee) does not
    /// stop the broadcast: the nodes replace it with this one.
    pub fn broadcast_refund_replacing(
        &self,
        request: &PoolCollateralRequest,
        signed_transaction: &[u8],
        replaces: &[[u8; 32]],
    ) -> Result<RefundChainState, BitcoinVerificationError> {
        self.broadcast_collateral_spend(request, signed_transaction, false, replaces)
    }

    /// Broadcast a fully signed top-up. Its first input must be `request`'s
    /// single collateral output; the inputs after it are the provider's.
    /// Otherwise it behaves as [`Self::broadcast_refund`].
    pub fn broadcast_top_up(
        &self,
        request: &PoolCollateralRequest,
        signed_transaction: &[u8],
    ) -> Result<RefundChainState, BitcoinVerificationError> {
        self.broadcast_collateral_spend(request, signed_transaction, true, &[])
    }

    /// The value and script of an output both nodes show as unspent and in
    /// a block. Used for the coins a provider adds in a top-up: the key
    /// holders' signatures commit to these exact values.
    pub fn agreed_confirmed_output(
        &self,
        outpoint: PoolOutPointV1,
    ) -> Result<CoreUtxo, BitcoinVerificationError> {
        let first = self
            .primary
            .get_txout(outpoint)?
            .ok_or(BitcoinVerificationError::MissingOrSpentOutpoint)?;
        let second = self
            .secondary
            .get_txout(outpoint)?
            .ok_or(BitcoinVerificationError::MissingOrSpentOutpoint)?;
        if first.value_sats != second.value_sats || first.script_pubkey != second.script_pubkey {
            return Err(BitcoinVerificationError::NodeDisagreement);
        }
        if first.confirmations == 0 || second.confirmations == 0 {
            return Err(BitcoinVerificationError::InsufficientConfirmations);
        }
        Ok(first)
    }

    fn broadcast_collateral_spend(
        &self,
        request: &PoolCollateralRequest,
        signed_transaction: &[u8],
        provider_inputs_allowed: bool,
        replaces: &[[u8; 32]],
    ) -> Result<RefundChainState, BitcoinVerificationError> {
        let transaction: Transaction = consensus::deserialize(signed_transaction)
            .map_err(|_| BitcoinVerificationError::InvalidRequest)?;
        let Some(input) = transaction.input.first() else {
            return Err(BitcoinVerificationError::InvalidRequest);
        };
        let of_pool = |input: &miniscript::bitcoin::TxIn| {
            request.outpoints.iter().any(|outpoint| {
                input.previous_output.txid.to_byte_array() == outpoint.txid
                    && input.previous_output.vout == outpoint.vout
            })
        };
        // A refund spends only the pool's outputs (one, or an order's notes);
        // a top-up spends one of them first, then the provider's.
        // A top-up or a move: the pool's outputs first, then the provider's.
        let inputs_fit = if provider_inputs_allowed {
            let pool_inputs = transaction.input.iter().take_while(|input| of_pool(input)).count();
            pool_inputs > 0
                && transaction
                    .input
                    .iter()
                    .skip(pool_inputs)
                    .all(|input| !of_pool(input))
        } else {
            transaction.input.iter().all(of_pool)
        };
        if !inputs_fit
            || transaction
                .input
                .iter()
                .any(|input| input.witness.is_empty())
        {
            return Err(BitcoinVerificationError::InvalidRequest);
        }
        let first_spent = PoolOutPointV1 {
            txid: input.previous_output.txid.to_byte_array(),
            vout: input.previous_output.vout,
        };
        let txid = transaction.compute_txid().to_byte_array();
        let state = self.spend_chain_state(request, first_spent, txid)?;
        let replaceable = matches!(
            state,
            RefundChainState::SpentByAnotherTransaction { txid: other, in_block: false }
                if replaces.contains(&other)
        );
        if state != RefundChainState::NotSeen && !replaceable {
            return Ok(state);
        }
        if self.primary.send_raw_transaction(signed_transaction)? != txid {
            return Err(BitcoinVerificationError::Unavailable);
        }
        let _ = self.secondary.send_raw_transaction(signed_transaction);
        Ok(RefundChainState::Seen { confirmations: 0 })
    }

    /// Recheck a registered pool. A finding (collateral spent, wrong script,
    /// wrong amount, too few confirmations) persists a halt. A check that
    /// could not be completed pauses the pool until the next clean check.
    /// Either way new orders are refused while there is doubt. This is the
    /// operation a monitor calls periodically and after a reorg or mempool
    /// alert.
    pub fn revalidate_active_pool(
        &self,
        request: &PoolCollateralRequest,
    ) -> Result<VerifiedPoolCollateral, BitcoinVerificationError> {
        self.revalidate(request, false)
    }

    /// As [`Self::revalidate_active_pool`], soon after a reorg: collateral
    /// with too few confirmations, or not in a block yet, pauses the pool
    /// instead of halting it. The reorg may have put the transaction that
    /// made it back in the mempool, and the next blocks take it again.
    pub fn revalidate_after_reorg(
        &self,
        request: &PoolCollateralRequest,
    ) -> Result<VerifiedPoolCollateral, BitcoinVerificationError> {
        self.revalidate(request, true)
    }

    fn revalidate(
        &self,
        request: &PoolCollateralRequest,
        after_reorg: bool,
    ) -> Result<VerifiedPoolCollateral, BitcoinVerificationError> {
        if self
            .registry
            .pool_halt(request.chain_genesis_hash, request.pool_id)
            .map_err(map_registry_error)?
            .is_some()
        {
            return Err(BitcoinVerificationError::PoolHalted);
        }
        if !self
            .registry
            .pool_has_registered_outpoints(request.chain_genesis_hash, request.pool_id)
            .map_err(map_registry_error)?
        {
            return Err(BitcoinVerificationError::InvalidRequest);
        }
        // The amount in a fixed output cannot change, so the stage minimum was
        // already decided when the pool was registered. Rechecking it here
        // would halt a pool that is legitimately short after paying a refund.
        //
        // A check that could not be completed is tried again at once, since a
        // block arriving mid-check is ordinary. If it still cannot complete,
        // the pool is paused, not halted: nothing wrong was seen.
        let mut result = self.verify_collateral(request, false, true);
        for _ in 1..REVALIDATION_ATTEMPTS {
            match result {
                Err(error) if error.is_inconclusive() => {
                    result = self.verify_collateral(request, false, true);
                }
                _ => break,
            }
        }
        match result {
            Ok(verified) => {
                self.registry
                    .clear_pool_pause(request.chain_genesis_hash, request.pool_id)
                    .map_err(map_registry_error)?;
                Ok(verified)
            }
            Err(error) if error.is_inconclusive() => {
                self.registry
                    .pause_pool(
                        request.chain_genesis_hash,
                        request.pool_id,
                        error.reason_code(),
                    )
                    .map_err(map_registry_error)?;
                Err(error)
            }
            Err(
                error @ (BitcoinVerificationError::InsufficientConfirmations
                | BitcoinVerificationError::MissingOrSpentOutpoint),
            ) if after_reorg => {
                self.registry
                    .pause_pool(request.chain_genesis_hash, request.pool_id, "after_reorg")
                    .map_err(map_registry_error)?;
                // Paused, not halted: the caller decides how long to wait.
                Err(error)
            }
            Err(error) => {
                self.registry
                    .halt_pool(
                        request.chain_genesis_hash,
                        request.pool_id,
                        error.reason_code(),
                    )
                    .map_err(map_registry_error)?;
                Err(error)
            }
        }
    }

    /// Observe spends of tracked pool notes on both configured nodes. The method only
    /// reports Bitcoin facts; it deliberately does not change the signed pool
    /// registration or admit a successor output. A confirmed spend must be
    /// followed by the explicit successor-registration flow.
    pub fn observe_pool_spends(
        &self,
        request: &PoolCollateralRequest,
    ) -> Result<Vec<PoolSpendObservation>, BitcoinVerificationError> {
        validate_request(request)?;
        let primary_before = self.primary.chain_snapshot()?;
        let secondary_before = self.secondary.chain_snapshot()?;
        if primary_before.chain != "signet"
            || secondary_before.chain != "signet"
            || primary_before != secondary_before
            || self.primary.genesis_hash()? != request.chain_genesis_hash
            || self.secondary.genesis_hash()? != request.chain_genesis_hash
        {
            return Err(BitcoinVerificationError::NodeDisagreement);
        }
        let profile = request
            .key_profile
            .clone()
            .validate()
            .map_err(|_| BitcoinVerificationError::InvalidPolicyDescriptor)?;
        let descriptors = build_block7_state_descriptors_v1(&profile, request.nums_tweak)
            .map_err(|_| BitcoinVerificationError::InvalidPolicyDescriptor)?;
        let allowed_scripts = [(
            CollateralState::C,
            decode_hex(&descriptors.c.script_pubkey_hex)?,
        )];
        let mut observations = Vec::new();
        for outpoint in &request.outpoints {
            let first = self.primary.get_spending_transaction(*outpoint)?;
            let second = self.secondary.get_spending_transaction(*outpoint)?;
            if first != second {
                return Err(BitcoinVerificationError::NodeDisagreement);
            }
            let Some(spender) = first else { continue };
            if let Some(block_height) = spender.block_height {
                let expected_confirmations = primary_before
                    .tip_height
                    .checked_sub(block_height)
                    .and_then(|depth| depth.checked_add(1))
                    .ok_or(BitcoinVerificationError::Unavailable)?;
                if spender.block_hash.is_none() || expected_confirmations != spender.confirmations {
                    return Err(BitcoinVerificationError::NodeDisagreement);
                }
            } else if spender.block_hash.is_some() || spender.confirmations != 0 {
                return Err(BitcoinVerificationError::NodeDisagreement);
            }
            let transaction: Transaction = consensus::deserialize(&spender.raw_transaction)
                .map_err(|_| BitcoinVerificationError::Unavailable)?;
            if transaction.compute_txid().to_byte_array() != spender.txid
                || !transaction.input.iter().any(|input| {
                    input.previous_output.txid.to_byte_array() == outpoint.txid
                        && input.previous_output.vout == outpoint.vout
                })
            {
                return Err(BitcoinVerificationError::Unavailable);
            }
            let successors = transaction
                .output
                .iter()
                .enumerate()
                .filter_map(|(vout, output)| {
                    allowed_scripts
                        .iter()
                        .find(|(_, script)| script == output.script_pubkey.as_bytes())
                        .map(|(state, _)| PoolSuccessorCandidate {
                            state: *state,
                            outpoint: PoolOutPointV1 {
                                txid: spender.txid,
                                vout: u32::try_from(vout).unwrap_or(u32::MAX),
                            },
                            value_sats: output.value.to_sat(),
                            state_transition_rule_candidate: matches!(
                                (request.state, *state),
                                (CollateralState::C, CollateralState::C)
                            ),
                        })
                })
                .collect();
            observations.push(PoolSpendObservation {
                spent_outpoint: *outpoint,
                state_before: request.state,
                spender,
                successor_candidates: successors,
                requires_successor_authorization: true,
            });
        }
        if self.primary.chain_snapshot()? != primary_before
            || self.secondary.chain_snapshot()? != secondary_before
        {
            return Err(BitcoinVerificationError::ChainChangedDuringVerification);
        }
        Ok(observations)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PoolSuccessorCandidate {
    pub state: CollateralState,
    pub outpoint: PoolOutPointV1,
    pub value_sats: u64,
    /// Whether the pair is present in the current high-level transition map.
    /// This does not establish that the permitted leaf or transaction
    /// template was used.
    pub state_transition_rule_candidate: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoolSpendObservation {
    pub spent_outpoint: PoolOutPointV1,
    pub state_before: CollateralState,
    pub spender: CoreSpendingTransaction,
    pub successor_candidates: Vec<PoolSuccessorCandidate>,
    /// True until transaction templates, signatures, state rules and a
    /// successor PoolRegistration record have all been validated.
    pub requires_successor_authorization: bool,
}

impl BitcoinCollateralVerifier for BitcoinCoreQuorumVerifier {
    fn verify_pool_collateral(
        &self,
        request: &PoolCollateralRequest,
    ) -> Result<VerifiedPoolCollateral, BitcoinVerificationError> {
        self.verify_collateral(request, true, false)
    }

    fn verify_successor_collateral(
        &self,
        request: &PoolCollateralRequest,
    ) -> Result<VerifiedPoolCollateral, BitcoinVerificationError> {
        self.verify_collateral(request, false, false)
    }

    fn verify_note_successor_collateral(
        &self,
        request: &PoolCollateralRequest,
        predecessor_pool_id: [u8; 32],
    ) -> Result<VerifiedPoolCollateral, BitcoinVerificationError> {
        // The notes the spend left behind now belong to the successor.
        self.registry
            .transfer_outpoints(
                request.chain_genesis_hash,
                predecessor_pool_id,
                request.pool_id,
                &request.outpoints,
            )
            .map_err(map_registry_error)?;
        let result = self.verify_collateral(request, false, false);
        if result.is_err() {
            let _ = self.registry.transfer_outpoints(
                request.chain_genesis_hash,
                request.pool_id,
                predecessor_pool_id,
                &request.outpoints,
            );
        }
        result
    }
}

impl BitcoinCoreQuorumVerifier {
    /// Verify a pool's collateral on both nodes and reserve its outputs.
    /// `enforce_stage_minimum` is false only for collateral left after a
    /// refund, which may be below a fixed stage size but never above it.
    ///
    /// `recheck` is true when the pool is already verified and this is a
    /// periodic recheck: the stored verification reference is then kept,
    /// since the pool's signed registration commits to it.
    fn verify_collateral(
        &self,
        request: &PoolCollateralRequest,
        enforce_stage_minimum: bool,
        recheck: bool,
    ) -> Result<VerifiedPoolCollateral, BitcoinVerificationError> {
        validate_request(request)?;
        let profile = request
            .key_profile
            .clone()
            .validate()
            .map_err(|_| BitcoinVerificationError::InvalidPolicyDescriptor)?;
        if profile.provider_key.serialize() != request.provider_key {
            return Err(BitcoinVerificationError::InvalidPolicyDescriptor);
        }
        let descriptors = build_block7_state_descriptors_v1(&profile, request.nums_tweak)
            .map_err(|_| BitcoinVerificationError::InvalidPolicyDescriptor)?;
        let descriptor = match request.state {
            CollateralState::C => descriptors.c,
        };
        if descriptor.descriptor_hash != request.collateral_policy_hash {
            return Err(BitcoinVerificationError::InvalidPolicyDescriptor);
        }
        let expected_script_pubkey = decode_hex(&descriptor.script_pubkey_hex)?;
        let first = verify_node(
            self.primary.as_ref(),
            self.primary_operator_id,
            request,
            &expected_script_pubkey,
        )?;
        let second = verify_node(
            self.secondary.as_ref(),
            self.secondary_operator_id,
            request,
            &expected_script_pubkey,
        )?;
        if first.snapshot != second.snapshot
            || first.outpoint_set_commitment != second.outpoint_set_commitment
            || first.collateral_sats != second.collateral_sats
            || first.note_values != second.note_values
            || first.note_heights != second.note_heights
            || first.lowest_confirmation_height != second.lowest_confirmation_height
        {
            return Err(BitcoinVerificationError::NodeDisagreement);
        }

        // An active pool must hold what its committee stage allows: a fixed
        // size at stages one and two, a minimum at stage three. Pools that are
        // exiting (E) or frozen (F) are winding down and are not held to it.
        let stage = CommitteeStage::for_key_holders(profile.committee_keys.len())
            .ok_or(BitcoinVerificationError::InvalidPolicyDescriptor)?;
        if request.state == CollateralState::C {
            let rules = stage.rules();
            let above_maximum = rules
                .max_collateral_sats
                .is_some_and(|maximum| first.collateral_sats > maximum);
            let below_minimum = first.collateral_sats < rules.min_collateral_sats;
            debug_assert_eq!(
                above_maximum || below_minimum,
                check_stage_collateral(stage, first.collateral_sats).is_err()
            );
            if above_maximum || (below_minimum && enforce_stage_minimum) {
                return Err(BitcoinVerificationError::CollateralOutsideStageLimits);
            }
        }

        let mut hash = Sha256::new();
        hash.update(QUORUM_REPORT_DOMAIN);
        hash.update(request.pool_id);
        hash.update(first.report_hash);
        hash.update(second.report_hash);
        let verified = VerifiedPoolCollateral {
            outpoint_set_commitment: first.outpoint_set_commitment,
            collateral_sats: first.collateral_sats,
            note_values: first.note_values.clone(),
            note_heights: first.note_heights.clone(),
            tip_height: first.snapshot.tip_height,
            lowest_confirmation_height: first.lowest_confirmation_height,
            tip_hash: first.snapshot.tip_hash,
            verification_reference: hash.finalize().into(),
        };
        let noted = recheck
            && self
                .registry
                .note_revalidation(request.chain_genesis_hash, request.pool_id, &verified)
                .map_err(map_registry_error)?;
        if !noted {
            self.registry
                .reserve_verified_for_pool(
                    request.chain_genesis_hash,
                    request.pool_id,
                    &request.outpoints,
                    &verified,
                )
                .map_err(map_registry_error)?;
        }
        self.registry
            .record_committee_size(
                request.chain_genesis_hash,
                request.pool_id,
                profile.committee_keys.len(),
            )
            .map_err(map_registry_error)?;
        Ok(verified)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct NodeVerification {
    snapshot: CoreChainSnapshot,
    outpoint_set_commitment: [u8; 32],
    collateral_sats: u64,
    note_values: Vec<u64>,
    note_heights: Vec<u32>,
    lowest_confirmation_height: u32,
    report_hash: [u8; 32],
}

fn validate_request(request: &PoolCollateralRequest) -> Result<(), BitcoinVerificationError> {
    if request.chain_genesis_hash == [0; 32]
        || request.pool_id == [0; 32]
        || request.provider_key == [0; 32]
        || request.collateral_policy_hash == [0; 32]
        || request.outpoints.is_empty()
        || request.minimum_confirmations < MINIMUM_COLLATERAL_CONFIRMATIONS
    {
        return Err(BitcoinVerificationError::InvalidRequest);
    }
    PoolRegistrationV1::outpoint_set_commitment(&request.outpoints)
        .map_err(|_| BitcoinVerificationError::DuplicateOutpoint)?;
    Ok(())
}

fn verify_node(
    node: &dyn BitcoinCoreRpc,
    operator_id: [u8; 32],
    request: &PoolCollateralRequest,
    expected_script_pubkey: &[u8],
) -> Result<NodeVerification, BitcoinVerificationError> {
    let genesis = node.genesis_hash()?;
    if genesis != request.chain_genesis_hash {
        return Err(BitcoinVerificationError::WrongNetwork);
    }
    let before = node.chain_snapshot()?;
    if before.chain != "signet" {
        return Err(BitcoinVerificationError::WrongNetwork);
    }

    let mut total = 0u64;
    let mut lowest_confirmation_height = u32::MAX;
    let mut checked_utxos = Vec::with_capacity(request.outpoints.len());
    let mut note_values = Vec::with_capacity(request.outpoints.len());
    let mut note_heights = Vec::with_capacity(request.outpoints.len());
    let mut hash = Sha256::new();
    hash.update(REPORT_DOMAIN);
    hash.update(operator_id);
    hash.update(request.pool_id);
    hash.update(before.tip_height.to_be_bytes());
    hash.update(before.tip_hash);
    let commitment = PoolRegistrationV1::outpoint_set_commitment(&request.outpoints)
        .map_err(|_| BitcoinVerificationError::DuplicateOutpoint)?;
    hash.update(commitment);

    for outpoint in &request.outpoints {
        let utxo = node
            .get_txout(*outpoint)?
            .ok_or(BitcoinVerificationError::MissingOrSpentOutpoint)?;
        if utxo.script_pubkey != expected_script_pubkey {
            return Err(BitcoinVerificationError::ScriptDoesNotMatchPolicy);
        }
        if utxo.confirmations < request.minimum_confirmations {
            return Err(BitcoinVerificationError::InsufficientConfirmations);
        }
        if utxo.coinbase && utxo.confirmations < COINBASE_MATURITY {
            return Err(BitcoinVerificationError::InsufficientConfirmations);
        }
        if utxo.value_sats == 0 || utxo.value_sats > MAX_MONEY_SATS {
            return Err(BitcoinVerificationError::InvalidRequest);
        }
        total = total
            .checked_add(utxo.value_sats)
            .ok_or(BitcoinVerificationError::InvalidRequest)?;
        if total > MAX_MONEY_SATS {
            return Err(BitcoinVerificationError::InvalidRequest);
        }
        let confirmation_height = before
            .tip_height
            .checked_sub(utxo.confirmations.saturating_sub(1))
            .ok_or(BitcoinVerificationError::Unavailable)?;
        lowest_confirmation_height = lowest_confirmation_height.min(confirmation_height);
        hash.update(outpoint.txid);
        hash.update(outpoint.vout.to_be_bytes());
        hash.update(utxo.value_sats.to_be_bytes());
        hash.update(utxo.confirmations.to_be_bytes());
        hash.update(&utxo.script_pubkey);
        note_values.push(utxo.value_sats);
        note_heights.push(confirmation_height);
        checked_utxos.push((*outpoint, utxo));
    }

    let after = node.chain_snapshot()?;
    if before != after {
        return Err(BitcoinVerificationError::ChainChangedDuringVerification);
    }
    for (outpoint, expected) in &checked_utxos {
        match node.get_txout(*outpoint)? {
            Some(again) if again == *expected => {}
            // The same output, only deeper or shallower: a block arrived or
            // left between the two reads. Nothing is wrong with the output;
            // the check just has to be made again.
            Some(again)
                if again.value_sats == expected.value_sats
                    && again.script_pubkey == expected.script_pubkey
                    && again.coinbase == expected.coinbase =>
            {
                return Err(BitcoinVerificationError::ChainChangedDuringVerification);
            }
            _ => return Err(BitcoinVerificationError::MissingOrSpentOutpoint),
        }
    }
    if before != node.chain_snapshot()? {
        return Err(BitcoinVerificationError::ChainChangedDuringVerification);
    }
    hash.update(lowest_confirmation_height.to_be_bytes());
    hash.update(total.to_be_bytes());
    Ok(NodeVerification {
        snapshot: before,
        outpoint_set_commitment: commitment,
        collateral_sats: total,
        note_values,
        note_heights,
        lowest_confirmation_height,
        report_hash: hash.finalize().into(),
    })
}

fn parse_http_rpc_response(
    bytes: &[u8],
    expected_id: u64,
) -> Result<Value, BitcoinVerificationError> {
    if bytes.len() > MAX_RPC_RESPONSE_BYTES {
        return Err(BitcoinVerificationError::Unavailable);
    }
    let header_end = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or(BitcoinVerificationError::Unavailable)?;
    let headers = std::str::from_utf8(&bytes[..header_end])
        .map_err(|_| BitcoinVerificationError::Unavailable)?;
    let mut lines = headers.split("\r\n");
    let status = lines.next().ok_or(BitcoinVerificationError::Unavailable)?;
    if !status.starts_with("HTTP/1.1 200 ") && !status.starts_with("HTTP/1.0 200 ") {
        return Err(BitcoinVerificationError::Unavailable);
    }
    let content_length = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .ok_or(BitcoinVerificationError::Unavailable)?;
    let body_start = header_end + 4;
    if content_length > MAX_RPC_RESPONSE_BYTES || bytes.len() - body_start != content_length {
        return Err(BitcoinVerificationError::Unavailable);
    }
    let response: Value = serde_json::from_slice(&bytes[body_start..])
        .map_err(|_| BitcoinVerificationError::Unavailable)?;
    if response.get("id").and_then(Value::as_u64) != Some(expected_id)
        || !response.get("error").is_some_and(Value::is_null)
    {
        return Err(BitcoinVerificationError::Unavailable);
    }
    response
        .get("result")
        .cloned()
        .ok_or(BitcoinVerificationError::Unavailable)
}

fn parse_btc_sats(value: &str) -> Result<u64, BitcoinVerificationError> {
    if value.starts_with('-') || value.contains(['e', 'E', '+']) {
        return Err(BitcoinVerificationError::Unavailable);
    }
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if whole.is_empty()
        || !whole.bytes().all(|byte| byte.is_ascii_digit())
        || !fraction.bytes().all(|byte| byte.is_ascii_digit())
        || fraction.len() > 8
    {
        return Err(BitcoinVerificationError::Unavailable);
    }
    let whole = whole
        .parse::<u64>()
        .map_err(|_| BitcoinVerificationError::Unavailable)?;
    let mut fractional_text = fraction.to_owned();
    fractional_text.extend(std::iter::repeat_n('0', 8 - fraction.len()));
    let fractional = if fractional_text.is_empty() {
        0
    } else {
        fractional_text
            .parse::<u64>()
            .map_err(|_| BitcoinVerificationError::Unavailable)?
    };
    whole
        .checked_mul(100_000_000)
        .and_then(|sats| sats.checked_add(fractional))
        .ok_or(BitcoinVerificationError::Unavailable)
}

fn decode_hex(value: &str) -> Result<Vec<u8>, BitcoinVerificationError> {
    if value.len() % 2 != 0 {
        return Err(BitcoinVerificationError::Unavailable);
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let text =
                std::str::from_utf8(pair).map_err(|_| BitcoinVerificationError::Unavailable)?;
            u8::from_str_radix(text, 16).map_err(|_| BitcoinVerificationError::Unavailable)
        })
        .collect()
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = *chunk.get(1).unwrap_or(&0);
        let c = *chunk.get(2).unwrap_or(&0);
        output.push(TABLE[usize::from(a >> 2)] as char);
        output.push(TABLE[usize::from(((a & 0x03) << 4) | (b >> 4))] as char);
        if chunk.len() > 1 {
            output.push(TABLE[usize::from(((b & 0x0f) << 2) | (c >> 6))] as char);
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(TABLE[usize::from(c & 0x3f)] as char);
        } else {
            output.push('=');
        }
    }
    output
}

fn map_registry_error(error: OutpointRegistryError) -> BitcoinVerificationError {
    match error {
        OutpointRegistryError::AlreadyAssignedToAnotherPool => {
            BitcoinVerificationError::DuplicateOutpoint
        }
        OutpointRegistryError::InvalidRequest => BitcoinVerificationError::InvalidRequest,
        OutpointRegistryError::PoolHalted => BitcoinVerificationError::PoolHalted,
        OutpointRegistryError::InvalidHaltRecord => BitcoinVerificationError::InvalidRequest,
        OutpointRegistryError::Database | OutpointRegistryError::LockPoisoned => {
            BitcoinVerificationError::Unavailable
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };

    use serde_json::json;

    use super::{BitcoinCoreClient, base64_encode, parse_btc_sats, parse_http_rpc_response};
    use crate::bitcoin::BitcoinVerificationError;

    #[test]
    fn bitcoin_core_amounts_convert_to_exact_sats_and_reject_ambiguous_numbers() {
        assert_eq!(parse_btc_sats("0.00000001"), Ok(1));
        assert_eq!(parse_btc_sats("1.23456789"), Ok(123_456_789));
        assert_eq!(
            parse_btc_sats("21000000.00000000"),
            Ok(2_100_000_000_000_000)
        );
        for invalid in ["-0.1", "1e-8", "1.000000001", "", "+1.0"] {
            assert_eq!(
                parse_btc_sats(invalid),
                Err(BitcoinVerificationError::Unavailable)
            );
        }
    }

    #[test]
    fn rpc_response_requires_http_success_valid_length_matching_id_and_no_error() {
        let body = r#"{"result":{"ok":true},"error":null,"id":7}"#;
        let valid = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        assert_eq!(
            parse_http_rpc_response(valid.as_bytes(), 7).unwrap()["ok"],
            true
        );

        let wrong_id = valid.replace("\"id\":7", "\"id\":8");
        assert_eq!(
            parse_http_rpc_response(wrong_id.as_bytes(), 7),
            Err(BitcoinVerificationError::Unavailable)
        );
        let wrong_status = valid.replace("200 OK", "401 Unauthorized");
        assert_eq!(
            parse_http_rpc_response(wrong_status.as_bytes(), 7),
            Err(BitcoinVerificationError::Unavailable)
        );
        let chunked = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{body}");
        assert_eq!(
            parse_http_rpc_response(chunked.as_bytes(), 7),
            Err(BitcoinVerificationError::Unavailable)
        );
    }

    #[test]
    fn basic_auth_encoder_uses_standard_base64() {
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
    }

    #[test]
    fn local_rpc_transport_sends_authenticated_json_and_parses_response() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut buffer = [0; 512];
            loop {
                let count = stream.read(&mut buffer).unwrap();
                assert_ne!(count, 0);
                request.extend_from_slice(&buffer[..count]);
                if let Some(header_end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = String::from_utf8(request[..header_end].to_vec()).unwrap();
                    let content_length = headers
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().unwrap())
                        })
                        .unwrap();
                    if request.len() >= header_end + 4 + content_length {
                        break;
                    }
                }
            }
            let request_text = String::from_utf8(request).unwrap();
            assert!(request_text.contains("Authorization: Basic dXNlcjpwYXNz\r\n"));
            assert!(request_text.contains("\"method\":\"getblockhash\""));
            let body = r#"{"result":"mock-hash","error":null,"id":1}"#;
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });
        let client = BitcoinCoreClient::new(address, "/", "user", "pass").unwrap();
        assert_eq!(
            client.call("getblockhash", json!([0])).unwrap(),
            "mock-hash"
        );
        server.join().unwrap();
    }
}
