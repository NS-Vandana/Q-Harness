@"
# Security Policy

## Supported Versions
| Version | Status | Notes |
| :--- | :--- | :--- |
| v1.1.x | Active (Research Prototype) | Hybrid `Ed25519 + ML-DSA-65` CBOM signing & AST scanner |
| v1.0.x | Deprecated | Superseded by v1.1.0 narrow pipeline |

## Cryptographic Implementation Boundaries
* **Prototype Status:** `q-harness` uses `dilithium-py` for pure-Python ML-DSA-65 (FIPS 204) operations alongside `cryptography` (`Ed25519`). Pure-Python PQC libraries are **not constant-time** and **not FIPS 140-3 validated**.
* **Production Guidance:** Before deploying hybrid PQC signing in regulated environments, replace pure-Python PQC bindings with vetted native C/Rust implementations (such as Open Quantum Safe `liboqs` / `oqs-python`) backed by an HSM or KMS.

## Vulnerability Reporting
Please report security issues privately via **GitHub Security Advisories** on `NS-Vandana/Q-Harness` rather than opening a public issue.
"@ | Set-Content -Path "SECURITY.md" -Encoding UTF8