## What and why

<!-- What does this change do, and which problem or issue does it address? Link the issue: "Fixes #123". -->

## How it was tested

<!-- Commands you ran and their results; new or changed tests; for Kubernetes changes, the smoke or conformance runs. -->

## Checklist

- [ ] `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` and `cargo test --workspace --all-features --locked` pass
- [ ] Bug fixes include a regression test that fails without the fix
- [ ] Configuration or behavior changes update `docs/configuration.md`, the book (`docs/book`) and an example if relevant
- [ ] New dependencies pass `cargo deny --all-features check` and are justified below
- [ ] User-visible changes are listed under "Unreleased" in `CHANGELOG.md`
