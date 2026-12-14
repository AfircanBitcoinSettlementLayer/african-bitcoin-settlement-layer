# ABSL refund commitment v2 (draft)

**Status:** implemented draft helper; not a complete refund transaction or a
ratified protocol rule.

The commitment hides the payer's on-chain refund destination in public Terms.
The wallet first parses the chosen address for the selected Bitcoin network
and obtains its exact `scriptPubKey`. It generates a fresh cryptographically
random 32-byte salt, keeps the script and salt private, and computes:

```text
refund_commitment = SHA256(
    ASCII("ABSL/refund/v2") ||
    chain_genesis_hash[32] ||
    salt[32] ||
    CompactSize(scriptPubKey_length) ||
    scriptPubKey
)
```

`CompactSize` is Bitcoin's canonical variable-length integer encoding. The
script must be between 1 and 10,000 bytes. No address string, script, salt, or
private destination data is part of the public commitment. The commitment
does not prove that the script is spendable, that a refund is owed, or that a
Bitcoin payout transaction has been constructed.

The implementation is `refund::refund_commitment`. A valid fixture is in
`spec/vectors/refund-v2/valid-p2wpkh.json`. Independent implementations must
reproduce the digest before this construction is frozen.
