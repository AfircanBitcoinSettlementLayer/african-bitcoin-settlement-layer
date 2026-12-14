# Block 5 dispute vectors

These deterministic fixtures are generated and checked by the current Rust
implementation. They are **draft vectors**, not independent conformance
evidence. A separate TypeScript implementation must reproduce the expected
signed ballot bytes, entropy seed, deterministic panel membership, and frozen
panel commitment before the record family can be called interoperable.

`test_only_secret_key` is public test material. Never use it or any fixture
key, salt, or commitment in a real dispute.

The panel selection vector assumes that the authenticated registry has already
validated each candidate's identity, role, collateral, ownership group,
seasoning and status. The algorithm cannot make dishonest registry data true.
The six-block anchor-depth check also assumes that the caller obtained the
filing height and Bitcoin block hash from a trusted chain-verification adapter.
