# Code Signing Policy

This document describes the code signing policy for **AegisTUN** (`https://github.com/zhangxfxrb/AegisTUN`).

## Code Signing Attribution

SignPath Foundation application is pending. Proposed attribution after approval: Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

## Build Provenance & Security

- All official Windows release binaries (`AegisTUN.exe`, `AegisTUN-Setup.exe`, and `AegisTUN-Portable.zip`) are built exclusively from this public open-source repository via **GitHub Actions** (`.github/workflows/release.yml`).
- No local or closed-source binaries are submitted for signing.
- Third-party driver components (`wintun.dll`, WireGuard Wintun 0.14.1) are downloaded directly from the official `wintun.net` release during CI, verified against their published SHA-256 checksum, and retain their original upstream Microsoft/WireGuard signature.
- Every release publishes a `SHA256SUMS.txt` file for independent verification.

## Team Roles

- **Committers and Reviewers**: Repository maintainers (`@zhangxfxrb`).
- **Approvers**: Repository maintainers (`@zhangxfxrb`) who review and approve release tags and signing requests.

## Privacy Policy

- AegisTUN is a local Windows VPN client licensed under **GNU General Public License v3.0 (GPL-3.0)**.
- This software does **not** collect, transmit, or sell any user telemetry, analytics, or personal data.
- All configuration profiles, logs, and routing rules are stored strictly on the user's local machine (`%APPDATA%\AegisTUN\`).
- Network connections are made only to user-configured proxy/subscription endpoints and optional public rule-set mirrors explicitly triggered by the user.
