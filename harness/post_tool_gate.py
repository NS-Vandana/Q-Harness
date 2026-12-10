import ast
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

# Exact symbol/module token rules (avoids substring false positives in comments/strings)
CRYPTO_RULES: Dict[str, Tuple[str, int, str]] = {
    "rsa": ("CRITICAL", 1, "Migrate asymmetric encryption/signatures to ML-KEM-768 / ML-DSA-65"),
    "ecdsa": ("CRITICAL", 1, "Migrate digital signatures to Hybrid Ed25519 + ML-DSA-65 (FIPS 204)"),
    "ecdh": ("CRITICAL", 1, "Migrate key agreement to Hybrid X25519 + ML-KEM-768 (FIPS 203)"),
    "dsa": ("CRITICAL", 1, "Replace legacy DSA with ML-DSA-65 (FIPS 204)"),
    "md5": ("HIGH", 2, "Replace broken MD5 digest with SHA-256 or SHA-384"),
    "sha1": ("HIGH", 2, "Replace deprecated SHA-1 digest with SHA-256 or SHA-384"),
    "pkcs1v15": ("HIGH", 2, "Replace RSA PKCS#1 v1.5 padding with OAEP or ML-KEM-768"),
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
                # Catches hashlib.new("md5") / hashlib.new("sha1")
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
                    severity, priority, recommendation = CRYPTO_RULES[token]
                    findings.append(
                        {
                            "file": filename,
                            "line": line_no,
                            "primitive": token.upper(),
                            "quantum_vulnerable": True,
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
            is_hash = item["primitive"] in ("MD5", "SHA1")
            components.append(
                {
                    "bom-ref": f"crypto-asset-{idx}",
                    "type": "cryptographic-asset",
                    "name": item["primitive"],
                    "cryptoProperties": {
                        "assetType": "algorithm",
                        "algorithmProperties": {
                            "primitive": "hash" if is_hash else "pke-or-signature",
                            "classicalSecurityLevel": 0 if is_hash else 112,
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
                "tools": [{"name": "q-harness-cbom-scanner", "version": "1.1.0"}],
            },
            "components": components,
        }


# Backward-compatible alias for existing imports
PostToolCBOMGate = CryptoAgilityScanner