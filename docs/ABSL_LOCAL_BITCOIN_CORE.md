# Local Bitcoin Core for ABSL Signet development

This note describes the local Bitcoin Core RPC used by the Block 7 verifier and spend monitor. It is a development setup only. Do not copy Bitcoin Core binaries, wallet files, RPC cookies, or chain data into the ABSL repository.

## What is installed

For this development machine, the official Bitcoin Core 31.1 macOS arm64 archive was checksum- and signature-verified before extraction. The binaries and Signet chain data are outside the repository under the user's local data directories. The Signet daemon was started with `txospenderindex=1`; the local CLI confirmed that `gettxspendingprevout` is available.

The node has 22,276 Signet headers and is still downloading blocks. At the last check it was at block 0, so it has not yet been used to verify real collateral or a real spend. Let initial block download finish before treating chain queries as useful integration evidence.

## Run a local Signet node

Install Bitcoin Core from the official [Bitcoin Core download page](https://bitcoincore.org/en/download/) and verify the archive against the signed checksums published for that release. Keep the install and data directories outside this repository. Start a node with RPC limited to loopback and the spender index enabled:

```sh
bitcoind -signet \
  -datadir="/absolute/path/to/bitcoin-signet" \
  -server=1 \
  -txospenderindex=1 \
  -rpcbind=127.0.0.1 \
  -rpcallowip=127.0.0.1
```

Bitcoin Core's cookie authentication is enabled by default. ABSL reads the cookie locally using `BitcoinCoreClient::from_cookie_file`; never paste or log the cookie. The cookie is normally in the Signet data directory under `signet/.cookie`.

Check that the index has finished syncing:

```sh
bitcoin-cli -signet -datadir="/absolute/path/to/bitcoin-signet" getindexinfo
```

The `txospenderindex` entry should report `synced: true` and its best height should catch up with the chain tip. The monitor uses `gettxspendingprevout` to distinguish a genuinely unspent output from one spent in the mempool or in a confirmed block. Bitcoin Core documents this RPC as using the mempool and, when available, `txospenderindex`; confirmed spend lookup needs the index.

## ABSL sequencer RPC settings

`absl-sequencerd` accepts local addresses and cookie-file paths, not raw cookie values in its config:

```text
ABSL_BITCOIN_PRIMARY_RPC_ADDR=127.0.0.1:38332
ABSL_BITCOIN_PRIMARY_COOKIE=/absolute/path/to/bitcoin-signet/signet/.cookie
ABSL_BITCOIN_PRIMARY_OPERATOR_ID_HEX=<32-byte operator identifier>
ABSL_BITCOIN_SECONDARY_RPC_ADDR=127.0.0.1:<tunnel-forwarded-port>
ABSL_BITCOIN_SECONDARY_COOKIE=/absolute/path/to/second-node/signet/.cookie
ABSL_BITCOIN_SECONDARY_OPERATOR_ID_HEX=<different 32-byte operator identifier>
```

The second address must reach a separately operated Bitcoin Core node, normally over a secured tunnel. Running two local data directories or assigning two operator labels to one node does not create independent verification. The RPC client refuses non-loopback sockets; use a tunnel to make a remote node appear on loopback.

Both nodes must have the same Signet chain tip, the expected Signet genesis, and a synced spender index. If either node cannot answer, the nodes disagree, or a spend is detected, the pool is halted and admissions fail closed. A confirmed transaction with an output matching a known C/E/F script is only a successor candidate. ABSL still needs exact templates, script-path/witness checking, a signed successor-registration flow, and independent validation before it can resume that pool automatically.

## Relevant implementation

- `crates/absl-adapters/src/bitcoin_core.rs`: loopback RPC client, two-node verifier, and C/E/F spend observer.
- `crates/absl-adapters/src/bitcoin.rs`: shared SQLite outpoint registry, persistent pool halts, and spend-observation records.
- `apps/absl-sequencerd/src/main.rs`: startup and periodic collateral monitor.

Core's RPC documentation: [gettxspendingprevout](https://bitcoincore.org/en/doc/31.0.0/rpc/blockchain/gettxspendingprevout/).
