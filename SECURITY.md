# Security policy

## Supported versions

| Version | Supported |
|---------|-----------|
| main (pre-release) | yes |

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security-sensitive reports.

Report it privately via GitHub Private Vulnerability Reporting: <https://github.com/jfriend/zncp/security/advisories/new>, including:

- Description of the issue
- Steps to reproduce
- Impact assessment (especially exposure of Trust Center / network key material)

We aim to acknowledge within a few business days.

## Sensitive data

- Never commit `ncp-backup.json`, install codes, or live captures containing network keys.
- The CLI must not log backup blobs or Trust Center material.
- File permissions: data-dir **0700**, secret files **0600**.
