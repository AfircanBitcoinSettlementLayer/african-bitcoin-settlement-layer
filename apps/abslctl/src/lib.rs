//! Operator and checker commands for an ABSL sequencer service.
//!
//! [`check`] is the independent record checker. It uses only the protocol
//! formats and the rules; it shares no code with the sequencer's own storage.

pub mod check;
