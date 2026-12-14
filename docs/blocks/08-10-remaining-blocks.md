# Blocks 8 to 10 — Remaining blocks

**Status: Not started. No code exists for these three blocks.**

Blocks 1 to 7 cover the records, the order flow, the ledger, the paid-order lifecycle, the dispute rules, the case service and the Bitcoin collateral paths. Each has prototype code at a different stage, and none is complete end to end. The three blocks on this page come after them. They are listed so that a reader sees the whole plan and not only the parts that have code.

## Block 8 — Independent verifier, SDK and Node.js integration

**What it is for.** Today one Rust codebase both writes and checks every record. A second implementation, written separately from the written specifications, must reproduce the same bytes and the same accept/reject decisions before the formats can be called interoperable. This block also provides the software kit that payers and providers would use to connect.

**Planned parts.**

- An independent TypeScript verifier written from the schemas and test vectors, without calling or copying the Rust code.
- An ABSL SDK for payers and providers: request an order, verify the accepted package and the fiat offer, submit appeals, and show clear order states.
- A Node.js layer for application-facing transport only. Record construction, signing, capacity decisions and database commits stay in Rust, and Node does not hold protocol keys.

**Depends on.** Record formats and API contracts that have stopped changing (Blocks 1 and 2).

## Block 9 — Security and operations

**What it is for.** The prototype services have no login, no encrypted transport and no operating procedures. This block makes them safe to expose.

**Planned parts.** Authentication and authorization for every public route, TLS, rate and abuse limits, key custody and rotation, backup and restore, database integrity checks, audit logs, privacy and access controls, monitoring and alerts, sequencer outage and fork recovery, incident response and upgrade procedures. It includes a threat model covering a malicious provider, payer, committee member, sequencer operator, relay, Lightning backend and network attacker.

**Gate.** An independent security review closes its critical findings, and operators demonstrate recovery and key-compromise procedures.

## Block 10 — End-to-end testnet and pilot decision

**What it is for.** To run the whole lifecycle on test networks and decide, on evidence, whether a narrowly capped pilot is safe.

**Planned parts.** Complete flows on local fixtures, then on Bitcoin Signet and Lightning test environments: registration, capacity admission, invoice relay, the fiat offer, payment evidence, the appeal timer, a dispute, a payout or refund transaction, confirmations, expiry, sequencer restart and recovery. The tests include concurrent requests, replays, crashes at each storage boundary, fee spikes, chain reorganizations and conflicting records.

**Gate.** Blocks 1 to 9 pass their gates first. A passing test suite is not an audit and does not by itself justify real funds.

## Boundary

Nothing on this page exists yet. Until these blocks are done, ABSL has one implementation, no production security, and no end-to-end test on a live network. It is not ready for real customer funds.
