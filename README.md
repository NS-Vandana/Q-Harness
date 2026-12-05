# q-harness

**NIST FIPS 203 / 204 Hybrid Post-Quantum AI Agent Governance & CBOM Runtime**

`q-harness` is a local-first Python execution harness that secures autonomous AI agents and MCP tool workflows against runtime privilege abuse and "Harvest Now, Decrypt Later" quantum threats.

![q-harness Live Telemetry Console](screenshots/dashboard.png)

## Core Capabilities
- **Hybrid Cryptographic Vault (`core/pqc_vault.py`):** Classical `X25519 + ML-KEM-768` (FIPS 203) key encapsulation and `Ed25519 + ML-DSA-65` (FIPS 204) dual signatures.
- **Zero-Trust PreToolUse Gate (`harness/pre_tool_gate.py`):** Enforces short-lived, PQC-signed capability tokens alongside deterministic SQL and path-traversal policy rules before tool execution.
- **AST Quantum-Readiness CBOM Scanner (`harness/post_tool_gate.py`):** Statically scans Python ASTs for legacy `RSA`, `ECDSA`, `ECDH`, `DSA`, `SHA-1`, and `MD5` primitives and exports **CycloneDX 1.6 CBOM** JSON reports.
- **Tamper-Evident PQC Merkle Audit Chain (`core/receipt_chain.py`):** Logs every agent decision into local DuckDB chained via SHA-256 and signed with `Ed25519 + ML-DSA-65`.
- **Quantum-Safe Memory Enclave (`harness/state_enclave.py`):** Encrypts `.qstate` memory checkpoints at rest using `X25519 + ML-KEM-768 + AES-256-GCM`.
- **Self-Healing Pre-Flight Guardian (`harness/self_healer.py` & `run.py`):** Validates directory structure, quarantines and rebuilds corrupted DuckDB files, sanitizes fenced AST inputs, runs `pytest`, and automatically selects an available port on startup.

## Architecture

```mermaid
flowchart LR
    A[AI Agent / MCP Client] -->|Signed PQC Capability Token| B[PreToolUse Gate]
    B -->|Policy + SQL/Path Check| C{Authorized?}
    C -->|No| D[Block & Sign Rejection Receipt]
    C -->|Yes| E[Execute Tool]
    E --> F[PostToolUse AST CBOM Gate]
    F -->|CycloneDX 1.6 JSON| G[DuckDB PQC Merkle Receipt Chain]
    D --> G
    E <-->|ML-KEM-768 + AES-256-GCM| H[.qstate Encrypted Memory Enclave]

    [![Release](https://img.shields.io/github/v/release/NS-Vandana/Q-Harness?color=D946EF&label=Release)](https://github.com/NS-Vandana/Q-Harness/releases)
[![CI](https://github.com/NS-Vandana/Q-Harness/actions/workflows/ci.yml/badge.svg)](https://github.com/NS-Vandana/Q-Harness/actions/workflows/ci.yml)
![NIST PQC](https://img.shields.io/badge/NIST-FIPS%20203%20%2F%20204-10B981)
![License](https://img.shields.io/badge/License-MIT-F59E0B)