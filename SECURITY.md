# Security policy

Ferrum Gateway sits on the network edge: it terminates TLS, authenticates requests and forwards traffic to internal services. We take vulnerabilities seriously and appreciate responsible disclosure.

## Supported versions

Ferrum Gateway has not tagged a release yet. Security fixes are made on the `main` branch. Once releases exist, this table will list the supported release lines.

| Version | Supported |
|---|---|
| `main` (0.1.x development) | Yes |

## Reporting a vulnerability

**Do not open a public issue, pull request or discussion for a security problem.**

Report it privately through GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. The report is visible only to the maintainers.

Please include:

- The affected component (`ferrum` data plane, `ferrum-controller`, Helm chart, admin API, multi-tenancy, build or release tooling) and the commit you tested.
- A description of the issue and its impact (for example: authentication bypass, tenant isolation break, request smuggling, SSRF, denial of service).
- Steps to reproduce: a minimal configuration, the requests or manifests involved, and the observed and expected behavior.
- Any known mitigation or workaround.

## What to expect

1. A maintainer acknowledges the report and confirms whether it is in scope.
2. We investigate, agree on a severity with you, and prepare a fix and a regression test in a private fork.
3. We publish the fix and a GitHub security advisory, credit you unless you prefer otherwise, and request a CVE where appropriate.

We ask that you give us reasonable time to release a fix before any public disclosure, and that you avoid privacy violations, data destruction and service disruption while testing. Test only against deployments you own.

## Scope

In scope: the code in this repository: the `ferrum` binary and its crates, `ferrum-controller`, the Helm chart, the container build files and the CI/release workflows.

Out of scope: vulnerabilities in dependencies that are already publicly known (report those upstream; we track advisories with `cargo audit` and `cargo deny`), and findings that require a malicious operator with full control of the configuration or the host. Multi-tenancy is logical isolation inside one shared process; behavior documented as a known residual in the [multi-tenancy design](docs/v0.4-multitenancy-design.md) is not a vulnerability by itself, but a way around a documented guarantee is.

## Hardening guidance

See the [security hardening](docs/book/src/operations/security.md) chapter of the documentation and the [security review](docs/security-review.md) for the threat model, the request-path budgets and the recommended deployment settings.
