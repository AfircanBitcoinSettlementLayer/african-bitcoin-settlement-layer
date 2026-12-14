# Security policy

ABSL is an unaudited prototype. It must not be used with real funds, on Bitcoin mainnet, or as a public service. The documentation already lists known gaps; see the [security work order](docs/ABSL_RUST_NODE_SECURITY_DECISIONS.md) and the [build plan](docs/ABSL_OPEN_LEDGER_BLOCK_PLAN.md).

## Reporting a flaw

If you find a flaw that is not already listed there, please report it privately first:

1. Open the **Security** tab of this repository.
2. Choose **Report a vulnerability**.
3. Describe what you found, how to reproduce it, and which file or record format it affects.

Please do not open a public issue for a flaw that would let someone take collateral, forge a record, bypass a capacity check, or expose private order data.

## What to expect

This is a small project without a dedicated security team, so there is no guaranteed response time and no bounty. Reports are read, and a fix or a documented limitation follows where the report holds up. Credit is given in the fix unless you ask otherwise.

## Out of scope

- Gaps the documentation already describes as open or unimplemented.
- The fixed private keys in tests and test vectors. They are public test data by design.
- Missing authentication or TLS on the prototype services. These are known, and the services refuse to bind to a non-local address unless explicitly overridden.
