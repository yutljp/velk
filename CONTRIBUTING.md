# Contributing

Issues and pull requests are welcome. For a wrong or unreadable decompilation, an issue with the
input file, or how to build it, and the function's address is the most useful report.

Before sending a change:

```bash
cargo fmt --all
cargo clippy --workspace --all-targets --features validate -- -D warnings
cargo test --workspace
```

[docs/TESTING.md](docs/TESTING.md) describes the test suite, the fixtures and how to regenerate
them, and [docs/SMT_RULES.md](docs/SMT_RULES.md) the solver checks of the rewrites.
