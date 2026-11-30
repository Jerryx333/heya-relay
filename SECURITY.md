# Security policy

Security fixes target the latest release. Check the latest release before
submitting a report.

## Reporting a vulnerability

Open the repository's **Security** tab on GitHub and select **Report a
vulnerability** to submit a private report. Include the affected version,
deployment setup, steps to reproduce and expected impact. Use synthetic data
where possible and keep credentials, pairing records and vulnerability details
out of public issues.

The maintainers will review the report and coordinate any fix and disclosure
with you.

## Security boundaries

The relay listens on loopback by default. Use a TLS reverse proxy for public
connections. The relay can see connection metadata and authenticates clients
and hosts. The tunnel payload is encrypted between Heya and the host. Protect
endpoint keys, pairing records and any credentials used to run the service.
See the [self-hosting guide](docs/self-hosting.md) and [protocol](docs/protocol.md).
