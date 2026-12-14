# ABSL-RESERVE/1 vector status

`valid-first-record.json` is a deterministic first-record example generated
by `cargo run -p absl-protocol --example generate_reservation_vector`. The
fixed private key is public test data only. Never use it to sign real records.

The vector is self-generated from the current Rust implementation. It checks
the proposed byte layout, BIP340 signing digest, signature, full signed wire
item, and record hash, but it is not an independent implementation and does
not ratify the format.

`invalid-cases.json` specifies semantic and signature rejection cases. They
remain draft conformance cases until an independent implementation reproduces
the expected behavior.
