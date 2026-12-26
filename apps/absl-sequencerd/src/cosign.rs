//! Routes for blocks the pool's key holders sign together
//! (ABSL-BLOCKSIGN/1).
//!
//! For a pool with key holders the block timer proposes the next block
//! instead of storing it. Each key holder's watch reads the proposal and the
//! orders waiting, checks them and posts its signature. When as many have
//! signed as the pool's collateral needs, the block is stored and its orders
//! are answered.

use absl_protocol::block_signature::SignedBlockSignatureV1;
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use serde_json::json;

use super::{
    ApiError, AppState, HexBody, bad_request, decode_fixed, decode_hex, encode_hex,
    map_store_error,
};
use absl_adapters::sequencer::SequencerStoreError;

fn refused(error: SequencerStoreError) -> ApiError {
    match error {
        SequencerStoreError::InvalidBlockSignature => ApiError {
            code: StatusCode::CONFLICT,
            message: "not a signature of one of the pool's key holders on the block waiting for them",
        },
        other => map_store_error(other),
    }
}

/// The block waiting for the pool's key holders, with how many have signed.
pub(crate) async fn pool_proposal(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let proposal = state
        .store
        .block_proposal(pool_id)
        .map_err(map_store_error)?
        .ok_or(ApiError {
            code: StatusCode::NOT_FOUND,
            message: "no block waits for the key holders",
        })?;
    Ok(Json(json!({
        "block_hex": encode_hex(&proposal.block.encode().map_err(|_| bad_request())?),
        "block_sequence": proposal.block.block.sequence,
        "block_hash": encode_hex(&proposal.block.block.block_hash().map_err(|_| bad_request())?),
        "proposed_at": proposal.proposed_at,
        "event_count": proposal.event_count,
        "event_hash": encode_hex(&proposal.event_hash),
        "signed_by": proposal
            .signatures
            .iter()
            .map(|signature| encode_hex(&signature.record.committee_key))
            .collect::<Vec<_>>(),
        "needed": proposal.needed,
    })))
}

/// A key holder's signature on the waiting block. 201 when it completed the
/// block, 202 when more are needed.
pub(crate) async fn add_proposal_signature(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
    Json(body): Json<HexBody>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let signature = SignedBlockSignatureV1::decode(
        &decode_hex(&body.record_hex).map_err(|()| bad_request())?,
    )
    .map_err(|_| bad_request())?;
    if signature.record.pool_id != pool_id {
        return Err(bad_request());
    }
    let store = state.store.clone();
    let stored = tokio::task::spawn_blocking(move || store.add_block_signature(&signature))
        .await
        .map_err(|_| bad_request())?
        .map_err(refused)?;
    Ok(match stored {
        Some(block) => (
            StatusCode::CREATED,
            Json(json!({"stored": true, "block_sequence": block.block.sequence})),
        ),
        None => (StatusCode::ACCEPTED, Json(json!({"stored": false}))),
    })
}

/// Orders queued for the pool that no block has answered yet.
pub(crate) async fn waiting_orders(
    State(state): State<AppState>,
    Path(pool_hex): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let orders = state.store.waiting_orders(pool_id).map_err(map_store_error)?;
    Ok(Json(json!({
        "orders": orders.iter().map(|order| json!({
            "queue_sequence": order.queue_sequence,
            "order_id": encode_hex(&order.order_id),
            "sats_amount": order.sats_amount,
            "request_commitment": encode_hex(&order.request_commitment),
            "received_at": order.received_at,
            "expires_at": order.expires_at,
        })).collect::<Vec<_>>(),
    })))
}

/// The key holders' signatures on a stored block.
pub(crate) async fn block_signatures(
    State(state): State<AppState>,
    Path((pool_hex, sequence)): Path<(String, u64)>,
) -> Result<impl IntoResponse, ApiError> {
    let pool_id = decode_fixed::<32>(&pool_hex).map_err(|()| bad_request())?;
    let signatures = state
        .store
        .block_signatures(pool_id, sequence)
        .map_err(map_store_error)?;
    let encoded = signatures
        .iter()
        .map(|signature| signature.encode().map(|bytes| encode_hex(&bytes)))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| bad_request())?;
    Ok(Json(json!({"signatures_hex": encoded})))
}
