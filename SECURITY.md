# Security Policy

## Supported versions

| Version | Supported until |
|---|---|
| 1.0.x | 31 December 2031 (at least 5 years from the 1.0.0 release) |

Only supported versions receive security fixes.

## Reporting a vulnerability

Please do not open a public issue.

Report it privately through GitHub: Security > Report a vulnerability
https://github.com/ejmartinez0-lab/reportaudit-lab/security/advisories/new

Include the affected version, steps to reproduce, the impact you observed and, if you have one, a suggested fix.

## What to expect

- We acknowledge your report within 5 working days.
- We confirm or reject the vulnerability within 15 working days.
- We prepare a fix privately and publish it in a new release.
- We disclose the vulnerability publicly, with credit to the reporter, within 90 days of the report, or earlier once a fixed version is available.

## Safe harbour

We will not take legal action against researchers who act in good faith, report privately, avoid accessing data that is not theirs and give us reasonable time to fix the issue.

## Verifying our releases

Each release includes a CycloneDX SBOM, SHA-256 checksums and Sigstore attestations. To verify a downloaded package:

    sha256sum -c SHA256SUMS
    gh attestation verify reportaudit-1.0.0.tar.gz --repo ejmartinez0-lab/reportaudit-lab
