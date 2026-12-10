# Threat Model — Q-Harness (v1.1.0)

## 1. Protected Assets & Security Objectives
1. **Cryptographic Bill of Materials (CBOM) Accuracy:** Identifying direct usages of quantum-vulnerable asymmetric algorithms (RSA, ECDSA, ECDH, DSA) and deprecated hashes (MD5, SHA-1) in Python source trees prior to post-quantum migration.
2. **Audit Log Integrity & Non-Repudiation:** Ensuring generated CycloneDX 1.6 CBOM manifests and build receipts cannot be retroactively modified or forged by an adversary possessing either classical compute or a future cryptographically relevant quantum computer (CRQC).

## 2. Adversary Capabilities in Scope
* **Harvest Now, Decrypt Later (HNDL) Collector:** Captures encrypted traffic or signed artifacts today to break classical RSA/ECDSA/Ed25519 assumptions once fault-tolerant quantum computers mature.
* **Post-Build Artifact Tamperer:** Attempts to alter a stored CBOM JSON record or delete an intermediate ledger entry in DuckDB without detection.

## 3. Explicit Out-of-Scope Threats & Known Limitations
* **Side-Channel & Timing Attacks:** Pure-Python polynomial arithmetic (dilithium-py) does not execute in constant time and does not zeroize sensitive key material in CPython heap memory. Local adversaries with memory/cache access are out of scope.
* **Dynamic & Obfuscated Python Imports:** Static AST parsing detects explicit imports and attribute calls (cryptography.hazmat.primitives.asymmetric.rsa, hashlib.md5, etc.). It **does not** catch runtime string imports (importlib.import_module), eval/exec payloads, or compiled C/Rust extension binaries.
* **Host OS / Root Compromise:** If an attacker controls the local DuckDB host and private signing keys simultaneously, they can re-sign an entirely new chain from genesis. Production deployments require external HSM/KMS key custody and remote append-only log anchoring.
* **Algorithm Standard vs. Module Validation:** Implementing the FIPS 204 specification does not confer FIPS 140-3 CMVP module certification.
