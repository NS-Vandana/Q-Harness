import argparse
import ast
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

# (severity, migration_priority, cyclonedx_primitive, recommendation)
CRYPTO_RULES: Dict[str, Tuple[str, int, str, str]] = {
    "rsa": ("CRITICAL", 1, "pke", "Migrate asymmetric encryption/signatures to ML-KEM-768 / ML-DSA-65"),
    "ecdsa": ("CRITICAL", 1, "signature", "Migrate digital signatures to Hybrid Ed25519 + ML-DSA-65 (FIPS 204)"),
    "ecdh": ("CRITICAL", 1, "keyagree", "Migrate key agreement to Hybrid X25519 + ML-KEM-768 (FIPS 203)"),
    "dsa": ("CRITICAL", 1, "signature", "Replace legacy DSA with ML-DSA-65 (FIPS 204)"),
    "rc4": ("CRITICAL", 1, "streamcipher", "Replace broken RC4 stream cipher with AES-256-GCM or ChaCha20-Poly1305"),
    "3des": ("HIGH", 2, "blockcipher", "Replace 3DES block cipher with AES-256-GCM"),
    "des": ("HIGH", 2, "blockcipher", "Replace broken DES block cipher with AES-256-GCM"),
    "md5": ("HIGH", 2, "hash", "Replace broken MD5 digest with SHA-256 (or Argon2id for passwords)"),
    "sha1": ("HIGH", 2, "hash", "Replace deprecated SHA-1 digest with SHA-256 or SHA-384"),
    "pkcs1v15": ("HIGH", 2, "pke", "Replace RSA PKCS#1 v1.5 padding with OAEP or ML-KEM-768"),
    "pbkdf2": (
        "MEDIUM",
        3,
        "kdf",
        "Prefer Argon2id (min 19 MiB, t=2, p=1) or verify >=600,000 PBKDF2-HMAC-SHA256 iterations per OWASP",
    ),
}

CRYPTO_HASH_NAMES = {"md5", "sha1"}


class CryptoAgilityScanner:
    @staticmethod
    def scan_python_source(source_code: str, filename: str = "target.py") -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        seen = set()
        tree = ast.parse(source_code, filename=filename)

        for node in ast.walk(tree):
            candidates: List[str] = []
            if isinstance(node, ast.Import):
                for alias in node.names:
                    candidates.extend(alias.name.lower().split("."))
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    candidates.extend(node.module.lower().split("."))
                for alias in node.names:
                    candidates.append(alias.name.lower())
            elif isinstance(node, ast.Attribute):
                candidates.append(node.attr.lower())
            elif isinstance(node, ast.Name):
                candidates.append(node.id.lower())
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "new"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                val = node.args[0].value.lower().replace("-", "")
                if val in CRYPTO_HASH_NAMES:
                    candidates.append(val)

            line_no = getattr(node, "lineno", 1)
            for token in candidates:
                if token in CRYPTO_RULES:
                    key = (filename, line_no, token.upper())
                    if key in seen:
                        continue
                    seen.add(key)
                    severity, priority, cdx_primitive, recommendation = CRYPTO_RULES[token]
                    findings.append(
                        {
                            "file": filename,
                            "line": line_no,
                            "primitive": token.upper(),
                            "cdx_primitive": cdx_primitive,
                            "quantum_vulnerable": cdx_primitive in {"pke", "signature", "keyagree"},
                            "severity": severity,
                            "migration_priority": priority,
                            "recommendation": recommendation,
                        }
                    )

        findings.sort(key=lambda item: (item["migration_priority"], item["file"], item["line"]))
        return findings

    @classmethod
    def scan_directory(cls, root_dir: Path) -> List[Dict[str, Any]]:
        all_findings: List[Dict[str, Any]] = []
        for py_file in sorted(root_dir.rglob("*.py")):
            if any(part in {".venv", ".git", "__pycache__"} for part in py_file.parts):
                continue
            source = py_file.read_text(encoding="utf-8", errors="ignore")
            rel_name = str(py_file.relative_to(root_dir))
            all_findings.extend(cls.scan_python_source(source, filename=rel_name))
        return all_findings

    @staticmethod
    def export_cyclonedx_cbom(findings: List[Dict[str, Any]], target_name: str = "scanned-repo") -> Dict[str, Any]:
        components = []
        for idx, item in enumerate(findings, start=1):
            cdx_prim = item.get("cdx_primitive", "hash")
            components.append(
                {
                    "bom-ref": f"crypto-asset-{idx}",
                    "type": "cryptographic-asset",
                    "name": item["primitive"],
                    "cryptoProperties": {
                        "assetType": "algorithm",
                        "algorithmProperties": {
                            "primitive": cdx_prim,
                            "classicalSecurityLevel": 0 if item["primitive"] in ("MD5", "SHA1", "DES", "RC4") else 112,
                            "nistQuantumSecurityLevel": 0,
                        },
                    },
                    "properties": [
                        {"name": "q-harness:severity", "value": item["severity"]},
                        {"name": "q-harness:migration-priority", "value": str(item["migration_priority"])},
                        {"name": "q-harness:recommendation", "value": item["recommendation"]},
                    ],
                    "evidence": {
                        "occurrences": [{"location": item["file"], "line": item["line"]}]
                    },
                }
            )

        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "component": {"type": "application", "name": target_name},
                "tools": [{"name": "q-harness-cbom-scanner", "version": "1.1.1"}],
            },
            "components": components,
        }


PostToolCBOMGate = CryptoAgilityScanner


def main() -> int:
    parser = argparse.ArgumentParser(description="q-harness Static AST Crypto-Agility CBOM Scanner")
    parser.add_argument("target", type=Path, help="Python file or repository directory to scan")
    parser.add_argument("--out", type=Path, default=None, help="Optional output path for CycloneDX 1.6 CBOM JSON")
    parser.add_argument("--fail-on-critical", action="store_true", help="Exit 1 if CRITICAL findings exist")
    args = parser.parse_args()

    if args.target.is_file():
        findings = CryptoAgilityScanner.scan_python_source(
            args.target.read_text(encoding="utf-8", errors="ignore"),
            filename=args.target.name,
        )
    else:
        findings = CryptoAgilityScanner.scan_directory(args.target)

    cbom = CryptoAgilityScanner.export_cyclonedx_cbom(findings, target_name=args.target.name)
    rendered = json.dumps(cbom, indent=2)
    if args.out:
        args.out.write_text(rendered, encoding="utf-8")
        print(f"Wrote CycloneDX 1.6 CBOM ({len(findings)} findings) to {args.out}")
    else:
        print(rendered)

    if args.fail_on_critical and any(f["severity"] == "CRITICAL" for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())