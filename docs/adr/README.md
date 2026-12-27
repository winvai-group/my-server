# Architecture Decision Records (ADRs)

This directory records key architectural and DevOps decisions for `linux-hardening-setup`.

## Index

| ID | Title | Status |
| :--- | :--- | :--- |
| [0001](0001-dual-branch-and-os-matrix-gatekeeper.md) | Dual-Branch Strategy & Ubuntu LTS Dual-Tier Matrix Gatekeeper | Accepted |
| [0002](0002-ci-cd-tiered-architecture.md) | Tiered CI/CD & Supply-Chain Architecture (Tier 2 + Selective Tier 3) | Accepted |
| [0003](0003-multiprofile-verification-matrix.md) | Multi-Profile Verification Matrix (`2 Ubuntu LTS × 4 Profiles`) | Accepted |
| [0004](0004-cryptographic-matrix-attestation.md) | Cryptographic Matrix State Attestation (`os-matrix-state.json.asc`) | Accepted |

## Template

```markdown
# NNNN. Decision Title

- **Status**: Proposed | Accepted | Superseded
- **Date**: YYYY-MM-DD

## Context
Describe the engineering problem, constraints, and forces.

## Decision
Describe the chosen architecture or tooling decision.

## Consequences
Describe positive outcomes, trade-offs, and maintenance obligations.
```
