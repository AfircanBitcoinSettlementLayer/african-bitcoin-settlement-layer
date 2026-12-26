//! Interfaces between the protocol engine and external systems.

pub mod bitcoin;
pub mod bitcoin_core;
pub mod bitcoin_descriptor;
pub mod bitcoin_script;
pub mod bitcoin_tx;
pub mod bolt11;
pub mod case_service;
pub mod case_store;
pub mod clock;
pub mod lightning;
pub mod note_refund;
pub mod sequencer;
pub mod storage;
pub mod transport;
