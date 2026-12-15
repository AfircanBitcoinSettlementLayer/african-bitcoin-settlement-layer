# Test vectors

Each vector directory stores valid and invalid JSON inputs plus expected canonical bytes, digests, signatures, state changes, and rejection codes. Never use placeholder label hashes as public keys; key fixtures must be valid secp256k1 points and test-only private keys must be clearly marked.

Vectors marked `self-generated-draft` are reproducible from this repository's
implementation, but are not independent conformance evidence. Do not claim
interoperability until a separately written implementation reproduces the
expected bytes, digests, and signatures.

Each record family's `invalid-cases.json` lists rejection cases and expected
stable error codes. Those cases must be implemented as executable conformance
checks before the format is frozen.

The refund commitment fixture shows a public test script and salt so the exact
preimage and digest can be reproduced. Never reuse its salt or script as a
real payer destination.

Payer receipt fixtures are signed claims from a deterministic test key. They
demonstrate attribution and wire encoding only, not Lightning settlement.

Exposure/checkpoint/fork fixtures show the provider-only append model. Their
fork summary is a deterministic reconciliation manifest, not a spend decision.

Dispute-v1 fixtures cover signed commit/reveal ballots, six-confirmation draw
entropy, deterministic panel selection, and frozen-panel commitments. They are
Rust-generated regression vectors only; a separate implementation must
reproduce them before they count as conformance evidence.
- `fiat-offer-v1/`: self-generated accepted fiat offer with its rail ID, recipient commitment and both signatures.
- `payer-registration-v1/`: self-generated payer registration with payer and registrar signatures.
- `relay-access-v1/`: self-generated signed relay-access request.
- `payer-block-v1/`: self-generated provider-signed payer block.
- `committee-seat-v1/`: self-generated provider admission and committee seat.
- `judge-vote-v1/`: self-generated judge votes and the decision that commits to them.
