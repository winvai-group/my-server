# Security Policy

## Supported Versions
Security updates are provided for the following versions:

| Version | Supported          |
| ------- | ------------------ |
| 2.x     | :white_check_mark: |
| 1.x     | :x:                |

## Reporting a Vulnerability
Security is paramount to this project. If you discover a vulnerability or security bypass:
1. **Do NOT open a public issue or pull request.**
2. Report privately via **GitHub Private Vulnerability Reporting** (`Security` tab -> `Advisories` -> `Report a vulnerability` on this repository: `https://github.com/winvai-group/my-server/security/advisories/new`).
   - If a fork or private copy does not have Private Vulnerability Reporting enabled, contact the repository maintainer (`@winvai-group`) privately rather than filing a public issue.
3. Include a detailed description, affected version/commit, reproduction steps, and suggested remediation.
4. Maintainers will acknowledge receipt within **48 hours**, provide an initial triage assessment within **5 business days**, and coordinate a verified patch and release advisory (target remediation: **14 days** for Critical/High, **30 days** for Medium).
5. Coordinated public disclosure follows patch release (default grace window: **30 days** after fix publication, or earlier by mutual agreement).

## Verifying Release Integrity
Releases are protected by GPG-signed annotated tags (`v*`), GitHub Immutable Releases, `SHA256SUMS`, reproducible CycloneDX SBOMs, and Sigstore/GitHub Artifact Attestations (available on public repositories):

```bash
git verify-tag v<VERSION>
sha256sum -c SHA256SUMS
gh attestation verify linux-hardening-setup-<VERSION>.tar.gz -R winvai-group/my-server
gh attestation verify linux-hardening-setup-<VERSION>.tar.gz -R winvai-group/my-server --predicate-type https://cyclonedx.org/bom
```

> **Offline Verification Note:** Releases do not currently publish a detached `SHA256SUMS.asc` file; verification of build provenance and SBOM attestations requires `gh attestation verify` against GitHub's transparency log ([GitHub Docs](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)).

