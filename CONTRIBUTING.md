# Contributing

ABSL is at an early stage. The most useful contributions right now are review and criticism of the rules and record formats, not new features.

## Ways to help

- **Read and question the design.** Start with [What is ABSL?](docs/01-what-is-absl.md) and the [block pages](docs/blocks/README.md). If a rule is unclear, contradicts another, or cannot be enforced the way the text says, open an issue.
- **Check the record formats.** The schemas are in [`spec/schemas/`](spec/schemas/README.md) with test vectors in `spec/vectors/`. An independent implementation that reproduces the vectors, in any language, is one of the project's stated needs.
- **Report a security flaw** privately, as described in [SECURITY.md](SECURITY.md).

## Before proposing a code change

1. Read the [build plan](docs/ABSL_OPEN_LEDGER_BLOCK_PLAN.md) and the [implemented-rules map](spec/ABSL_IMPLEMENTED_RULEBOOK.md). The plan sets the order of work and what each block depends on.
2. Open an issue describing the change first. Record formats and rules are still drafts, and a change to one usually affects several others.
3. Keep protocol byte layouts in `crates/absl-protocol` only. Services must not invent their own record formats.

## Pull requests

- Run `cargo fmt --all` and `cargo test --workspace`. Both must pass.
- Add tests for new behaviour, including the cases that must be rejected.
- Update the documentation that describes what you changed. A status line that says more than the code does is treated as a bug.
- State plainly what your change does not do. Every page in this project separates what exists from what is intended, and contributions should keep to that.

## Licence

By contributing you agree that your contribution is licensed under the [Apache License 2.0](LICENSE), the same licence as the project.
