import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel

from core.pqc_vault import HybridSigner, HybridSigningKeyPair, run_benchmark
from core.receipt_chain import PQCReceiptChain
from harness.post_tool_gate import CryptoAgilityScanner

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "q_harness_audit.duckdb"
KEY_PATH = BASE_DIR / "q_harness_keys.json"

SAMPLE_VULNERABLE_CODE = """from cryptography.hazmat.primitives.asymmetric import rsa, ec
import hashlib

private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
signing_key = ec.generate_private_key(ec.SECP256R1())
legacy_digest = hashlib.md5(b"session-token").hexdigest()
"""


def _load_or_create_signing_kp() -> HybridSigningKeyPair:
    if KEY_PATH.exists():
        raw = json.loads(KEY_PATH.read_text(encoding="utf-8"))
        ed_sk = ed25519.Ed25519PrivateKey.from_private_bytes(base64.b64decode(raw["ed_sk"]))
        return HybridSigningKeyPair(
            ed25519_sk=ed_sk,
            ed25519_pk_bytes=base64.b64decode(raw["ed_pk"]),
            ml_dsa_pk=base64.b64decode(raw["ml_pk"]),
            ml_dsa_sk=base64.b64decode(raw["ml_sk"]),
        )
    kp = HybridSigner.generate_keypair()
    KEY_PATH.write_text(
        json.dumps(
            {
                "ed_sk": base64.b64encode(
                    kp.ed25519_sk.private_bytes(
                        serialization.Encoding.Raw,
                        serialization.PrivateFormat.Raw,
                        serialization.NoEncryption(),
                    )
                ).decode("ascii"),
                "ed_pk": base64.b64encode(kp.ed25519_pk_bytes).decode("ascii"),
                "ml_pk": base64.b64encode(kp.ml_dsa_pk).decode("ascii"),
                "ml_sk": base64.b64encode(kp.ml_dsa_sk).decode("ascii"),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return kp


app = FastAPI(
    title="q-harness CBOM Scanner & Hybrid PQC Audit Ledger",
    version="1.1.0",
)
SIGNING_KP = _load_or_create_signing_kp()
CHAIN = PQCReceiptChain(str(DB_PATH), SIGNING_KP)

FAVICON_SVG = (
    "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'>"
    "<rect width='64' height='64' rx='14' fill='#070A12'/>"
    "<path d='M32 10L50 18V32C50 43 42 51 32 55C22 51 14 43 14 32V18L32 10Z' "
    "fill='none' stroke='#D946EF' stroke-width='4'/>"
    "</svg>"
)


class ScanRequest(BaseModel):
    filename: str = "service_crypto.py"
    code: str


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return Response(content=FAVICON_SVG, media_type="image/svg+xml")


@app.get("/", response_class=HTMLResponse)
def dashboard():
    return (BASE_DIR / "telemetry" / "dashboard.html").read_text(encoding="utf-8")


@app.get("/api/status")
def status():
    return {
        "version": "1.1.0",
        "prototype_notice": "Research prototype: pure-Python ML-DSA-65 is not constant-time or FIPS 140-3 validated.",
        "benchmark": run_benchmark(iterations=3),
        "chain": CHAIN.verify_all(),
        "recent_receipts": CHAIN.recent(10),
    }


@app.post("/api/scan-cbom")
def scan_cbom(req: ScanRequest):
    try:
        findings = CryptoAgilityScanner.scan_python_source(req.code, req.filename)
    except SyntaxError as exc:
        raise HTTPException(status_code=422, detail=f"Invalid Python syntax: {exc}") from exc

    cbom = CryptoAgilityScanner.export_cyclonedx_cbom(findings, target_name=req.filename)
    cbom_canonical = json.dumps(cbom, sort_keys=True, separators=(",", ":")).encode("utf-8")
    cbom_sha256 = hashlib.sha256(cbom_canonical).hexdigest()

    signature_bundle = HybridSigner.sign_dict(
        SIGNING_KP,
        {"filename": req.filename, "cbom_sha256": cbom_sha256, "findings_count": len(findings)},
    )
    CHAIN.append(
        stage="CBOM_SIGNED",
        agent_id="cbom-scanner-v1.1",
        event_data={
            "filename": req.filename,
            "findings_count": len(findings),
            "primitives": sorted({f["primitive"] for f in findings}),
            "cbom_sha256": cbom_sha256,
        },
    )

    return {
        "findings_count": len(findings),
        "findings": findings,
        "cbom": cbom,
        "signature": signature_bundle,
        "chain": CHAIN.verify_all(),
        "recent_receipts": CHAIN.recent(10),
    }


@app.post("/api/demo-scan")
def demo_scan():
    return scan_cbom(ScanRequest(filename="payments_legacy_rsa.py", code=SAMPLE_VULNERABLE_CODE))