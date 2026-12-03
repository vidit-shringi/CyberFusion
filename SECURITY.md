# Security Policy

## Intended use

CyberFusion is an academic defensive-security research and educational prototype. Run it only with synthetic data or systems and data that you own or are explicitly authorized to monitor. The platform recommends analyst actions; it does not perform automated containment.

## Supported versions

Security fixes are currently intended for the latest version on the default branch. No formal long-term-support release policy is defined.

## Reporting a vulnerability

Please do not publish exploitable details, credentials, personal data, or live target information in a public issue. Contact the project maintainers through a private channel and include:

- A concise description and potential impact.
- The affected commit or version.
- Reproduction steps using a local or synthetic environment.
- Any suggested mitigation.

Do not include real organization logs, private keys, access tokens, or third-party target data in a report.

## Deployment security notes

- Set a unique production `SECRET_KEY` and private `DEMO_PASSWORD`.
- Store secrets in the hosting provider's secret manager; never commit `.env`.
- Use HTTPS and restrict database/network access.
- Change the seeded administrator password after initial setup.
- Keep dependencies and the host operating system updated.
- Treat synthetic/anomaly scores as triage signals, not authoritative incident conclusions.
