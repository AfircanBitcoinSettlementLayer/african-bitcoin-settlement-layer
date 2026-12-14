# Terms v2 vector status

`valid-mainnet-proposal.json` is a deterministic draft vector using the valid
secp256k1 generator point for both key encodings and the Bitcoin mainnet genesis
hash for the chain identifier. Its expected bytes and digest are generated from
the proposal in `spec/schemas/terms-v2.md`; this is not yet an independently
implemented vector or a ratified protocol fixture.

The previously supplied sample had internally consistent bytes and digest but
invalid secp256k1 public-key encodings. Do not treat it as a valid semantic
vector. Keep it only as an explicitly invalid historical fixture if it is later
added to this directory.

`invalid-cases.json` lists decoder and semantic rejection behavior. It is a
draft conformance checklist, not evidence of an independent implementation.
