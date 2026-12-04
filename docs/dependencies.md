# Dependency policy

- Declare shared direct dependencies under `[workspace.dependencies]` and opt in from each crate. Enable only the features each crate needs.
- Track the root `Cargo.lock` in Git. Use `--locked` in CI and release builds. Review the lockfile diff when adding or updating a dependency, including changes to transitive crates.
- Review advisories, licenses, enabled features and supported build targets for new dependencies. Once external crates are introduced, run `cargo audit` against the lockfile as part of dependency review and triage findings before release. Block release on unresolved critical findings and parser CVEs.
- Keep Pingora pinned to a reviewed release. Record the release, TLS backend, build targets, protocol matrix and advisory review in the [F-002 spike report](spikes/F-002-pingora.md). Check the host OpenSSL package alongside Rust dependencies.
- Generate an SBOM and sign published images once the release pipeline builds OCI images.
