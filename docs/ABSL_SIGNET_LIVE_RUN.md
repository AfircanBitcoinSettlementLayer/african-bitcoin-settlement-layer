# Live run on a private Signet

`crates/absl-adapters/examples/signet_live_run.rs` takes one order the whole
way against two real Bitcoin Core nodes: a stage-one pool of exactly
1,000,000 sats is funded and registered, a payer opens an order, the provider
stays silent, the payer appeals, the three key holders rule for a refund, two
of them sign, the refund transaction is broadcast and confirmed six blocks
deep, the order is closed, and the leftover collateral is registered as the
successor pool.

## What is real and what is not

Real: every Bitcoin fact. The collateral is a real Taproot output, the refund
is a real transaction that the nodes validate and mine, and both nodes must
agree on every reading.

Simulated: the clock and the people. The rules make a payer wait 45 minutes
before appealing, so the run passes later timestamps instead of sleeping. One
program holds every key. The run calls the sequencer store directly; it does
not start `absl-sequencerd` or use its HTTP routes.

## Set up two nodes

Bitcoin Core 31.0 or newer is required (`txospenderindex`). A private Signet
with the challenge `51` lets anyone mine, so no coins need to be requested.

```
mkdir -p ~/absl-signet/node1 ~/absl-signet/node2

cat > ~/absl-signet/node1/bitcoin.conf <<'CONF'
signet=1
[signet]
signetchallenge=51
txindex=1
txospenderindex=1
server=1
port=38333
rpcport=38332
fallbackfee=0.0001
CONF

cat > ~/absl-signet/node2/bitcoin.conf <<'CONF'
signet=1
[signet]
signetchallenge=51
txindex=1
txospenderindex=1
server=1
port=38343
rpcport=38342
addnode=127.0.0.1:38333
fallbackfee=0.0001
CONF

bitcoind -datadir=$HOME/absl-signet/node1 -daemon
bitcoind -datadir=$HOME/absl-signet/node2 -daemon

bitcoin-cli -datadir=$HOME/absl-signet/node1 createwallet test
bitcoin-cli -datadir=$HOME/absl-signet/node1 -rpcclienttimeout=0 \
  generatetoaddress 110 \
  $(bitcoin-cli -datadir=$HOME/absl-signet/node1 getnewaddress) 2000000000
```

Signet blocks need real proof of work, so mining takes a second or two per
block and `generatetoaddress` needs the large last argument (its try limit).

## Run

```
cargo run --release -p absl-adapters --example signet_live_run
```

The run mines about 160 blocks, most of them the 144-block refund round, and
prints each step with its checks. It ends with `LIVE RUN PASSED` or with the
step that failed. Each run uses new keys and a new ledger database beside the
node directories, so it can be repeated.

Settings, all optional: `ABSL_LIVE_BITCOIN_CLI`, `ABSL_LIVE_NODE1_DIR`,
`ABSL_LIVE_NODE2_DIR`, `ABSL_LIVE_NODE1_RPC`, `ABSL_LIVE_NODE2_RPC`,
`ABSL_LIVE_WALLET`, `ABSL_LIVE_ORDER_SATS`. Defaults are listed at the top of
the example file.

## Result of the first run

2026-12-16, two Bitcoin Core 32.1 nodes on one Mac, private Signet: all twelve
steps passed. The nodes accepted and mined the refund transaction, so the
committee leaf, the two-of-three signatures and the fee were valid on real
Bitcoin. The refund paid 50,000 sats, the miner fee was 554 sats, and the
successor pool held 949,446 sats. Both nodes were run by one person on one
machine, so this says nothing about independent operators.

## Not covered

Outside judges (stages two and three), a second vote, combined refunds, a
top-up, fee bumping, a reorganization, and the daemon's own timers and HTTP
routes.
