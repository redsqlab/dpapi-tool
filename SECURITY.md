# Security Policy

## Authorized use only

This project is intended for authorized security assessments of systems you
own or have written permission to test. Do not use it against third-party
systems.

The collector reads credential stores (`Credentials`, `Protect`,
`SYSTEM Protect`, PowerShell history). Such access is credential dumping and
may be logged by Windows auditing and EDR. Only run it within the agreed scope.

## Reporting a vulnerability in this tool

Please do **not** open a public issue containing:

- real passwords or NTLM hashes;
- `.pvk` files or DPAPI master keys;
- `SYSTEM` / `SECURITY` hives;
- collected loot, logs or result files;
- internal hostnames, IP addresses or usernames.

Use GitHub Security Advisories ("Report a vulnerability") or contact the
maintainer privately.

## Data handling

Loot and result files contain secrets in plaintext. Store them on an encrypted
volume with `0600` permissions, and delete them after the assessment.
