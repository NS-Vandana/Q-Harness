import ast
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List

VULNERABLE_PATTERNS = {
    "RSA": ("High", "Migrate key exchange to ML-KEM-768 (FIPS 203) or signing to ML-DSA-65 (FIPS 204)"),
    "ECDSA": ("High", "Migrate signatures to Hybrid Ed25519 + ML-DSA-65 (FIPS 204)"),
    "ECDH": ("High", "Migrate key agreement to Hybrid X25519 + ML-KEM-768 (FIPS 203)"),
    "DSA": ("Critical", "Replace legacy DSA with ML-DSA-65 (FIPS 204)"),
    "SHA1": ("High", "Replace SHA-1 with SHA-256 or SHA-384"),
    "MD5": ("Critical", "Replace broken MD5 with SHA-256"),
    "PKCS1v15": ("High", "Replace RSA PKCS#1 v1.5 padding with ML-KEM-768 / OAEP"),
}


class PostToolCBOMGate:
    @staticmethod
    def scan_python_source(source_code: str, filename: str = "agent_output.py") -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        tree = ast.parse(source_code, filename=filename)

        for node in ast.walk(tree):
            tokens: List[str] = []
            if isinstance(node, ast.Import):
                tokens = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                tokens = [node.module or ""] + [alias.name for alias in node.names]
            elif isinstance(node, ast.Name):
                tokens = [node.id]
            elif isinstance(node, ast.Attribute):
                tokens = [node.attr]
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                tokens = [node.value]

            upper_joined = " ".join(tokens).upper()
            for primitive, (severity, recommendation) in VULNERABLE_PATTERNS.items():
                if primitive in upper_joined:
                    findings.append(
                        {
                            "file": filename,
                            "line": getattr(node, "lineno", 1),
                            "primitive": primitive,
                            "quantum_vulnerable": True,
                            "severity": severity,
                            "recommendation": recommendation,
                        }
                    )
        return findings

    @staticmethod
    def export_cyclonedx_cbom(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        components = []
        for idx, item in enumerate(findings, start=1):
            components.append(
                {
                    "bom-ref": f"crypto-asset-{idx}",
                    "type": "cryptographic-asset",
                    "name": item["primitive"],
                    "cryptoProperties": {
                        "assetType": "algorithm",
                        "algorithmProperties": {
                            "classicalSecurityLevel": 0 if item["primitive"] in ("MD5", "SHA1") else 112,
                            "nistQuantumSecurityLevel": 0,
                        },
                    },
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
                "tools": [{"name": "q-harness-cbom-scanner", "version": "0.1.0"}],
            },
            "components": components,
        }