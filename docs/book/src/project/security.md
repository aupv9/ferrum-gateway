# Security policy

Ferrum Gateway runs on the network edge, so vulnerabilities are handled privately. The authoritative policy is [SECURITY.md](https://github.com/aupv9/ferrum-gateway/blob/main/SECURITY.md).

## Reporting a vulnerability

Do not open a public issue. Use GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Include the affected component, the commit you tested, the impact, and minimal steps to reproduce.

A maintainer acknowledges the report, agrees on a severity with you, prepares a fix and a regression test privately, and then publishes the fix with a GitHub security advisory and credit.

## Supported versions

Fixes land on `main` and are published in the next release. Before 1.0 only the newest release line (0.1.x) is supported.

## Related

- [Security hardening](../operations/security.md): deployment guidance, request budgets, admin API protection and multi-tenancy residuals.
- [Security review](https://github.com/aupv9/ferrum-gateway/blob/main/docs/security-review.md) and the [multi-tenancy design](https://github.com/aupv9/ferrum-gateway/blob/main/docs/v0.4-multitenancy-design.md) for the threat model.
