# q-harness

[![Release](https://img.shields.io/github/v/release/NS-Vandana/Q-Harness?color=D946EF&label=Release)](https://github.com/NS-Vandana/Q-Harness/releases)
[![CI](https://github.com/NS-Vandana/Q-Harness/actions/workflows/ci.yml/badge.svg)](https://github.com/NS-Vandana/Q-Harness/actions/workflows/ci.yml)
![Algorithms](https://img.shields.io/badge/Implements-ML--DSA--65%20%2B%20Ed25519-10B981)
![License](https://img.shields.io/badge/License-MIT-F59E0B)

**Post-Quantum Crypto-Agility AST Scanner & Hybrid-Signed CycloneDX 1.6 CBOM Audit Ledger**

> **Research Prototype Notice:** `q-harness` implements NIST FIPS 204 (`ML-DSA-65`) algorithms in Python (`dilithium-py`) alongside classical `Ed25519` (`cryptography`) for architectural testing and CBOM manifest signing. Pure-Python PQC implementations are **not constant-time**, **not security-audited**, and **not FIPS 140-3 validated**. See [`SECURITY.md`](SECURITY.md) and [`THREAT_MODEL.md`](THREAT_MODEL.md) before any production evaluation.

`q-harness` addresses **Harvest Now, Decrypt Later (HNDL)** exposure and CI/CD compliance integrity through a two-stage pipeline:
1. **Static AST Crypto-Agility Scanner:** Scans Python repositories for quantum-vulnerable asymmetric primitives (`RSA`, `ECDSA`, `ECDH`, `DSA`) and broken hashes (`SHA-1`, `MD5`), assigns migration priority, and exports a **CycloneDX 1.6 CBOM** JSON report.
2. **Hybrid-Signed Hash-Chained Audit Ledger:** Signs each CBOM snapshot with `Ed25519 + ML-DSA-65` and appends it to a SHA-256 hash-chained DuckDB ledger so historical cryptographic inventories cannot be altered silently.

![q-harness Live Telemetry Console](screenshots/dashboard.png)

## Architecture

```mermaid
flowchart LR
    A[Target Python Codebase] -->|Stage 1: AST Scan| B[Crypto-Agility Analyzer]
    B -->|RSA / ECDSA / ECDH / SHA-1 / MD5| C[CycloneDX 1.6 CBOM + Risk Tier]
    C -->|Stage 2: Dual Sign| D[Hybrid Signer: Ed25519 + ML-DSA-65]
    D --> E[DuckDB SHA-256 Hash-Chained Ledger]
    E --> F[CLI / API Verification & Benchmarks]