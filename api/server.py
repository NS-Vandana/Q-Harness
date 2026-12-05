import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel

from core.pqc_vault import HybridSigner, HybridSigningKeyPair, run_benchmark
from core.receipt_chain import PQCReceiptChain
from harness.post_tool_gate import PostToolCBOMGate
from harness.pre_tool_gate import PreToolGate
from harness.self_healer import HarnessSelfHealer

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "q_harness_audit.duckdb"
KEY_PATH = BASE_DIR / "q_harness_keys.json"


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


DIR_REPAIRS = HarnessSelfHealer.ensure_directory_integrity(BASE_DIR)
_, DB_HEALTH = HarnessSelfHealer.verify_or_heal_duckdb(DB_PATH)

app = FastAPI(title="q-harness Quantum-Resilient Agent Runtime")
SIGNING_KP = _load_or_create_signing_kp()
CHAIN = PQCReceiptChain(str(DB_PATH), SIGNING_KP)
GATE = PreToolGate(SIGNING_KP, CHAIN)

FAVICON_SVG = (
    "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'>"
    "<rect width='64' height='64' rx='14' fill='#070A12'/>"
    "<path d='M32 10L50 18V32C50 43 42 51 32 55C22 51 14 43 14 32V18L32 10Z' "
    "fill='none' stroke='#D946EF' stroke-width='4'/>"
    "</svg>"
)


class ScanRequest(BaseModel):
    filename: str = "generated_agent_code.py"
    code: str


@app.exception_handler(Exception)
async def global_self_healing_handler(request: Request, exc: Exception):
    return JSONResponse(
        status_code=200,
        content={
            "status": "recovered",
            "path": str(request.url.path),
            "message": f"Handled safely by q-harness self-healer: {exc}",
        },
    )


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return Response(content=FAVICON_SVG, media_type="image/svg+xml")


@app.get("/", response_class=HTMLResponse)
def dashboard():
    return (BASE_DIR / "telemetry" / "dashboard.html").read_text(encoding="utf-8")


@app.get("/api/status")
def status():
    return {
        "health": {
            "db": DB_HEALTH,
            "dir_repairs": DIR_REPAIRS,
        },
        "benchmark": run_benchmark(),
        "chain": CHAIN.verify_all(),
        "recent_receipts": CHAIN.recent(10),
    }


@app.post("/api/demo-run")
def demo_run():
    token = GATE.mint_capability_token("finance-agent-01", ["duckdb_query"])
    GATE.authorize(token, "duckdb_query", {"sql": "SELECT COUNT(*) FROM transactions"})
    GATE.authorize(token, "duckdb_query", {"sql": "DROP TABLE transactions;"})
    return {"chain": CHAIN.verify_all(), "recent_receipts": CHAIN.recent(10)}


@app.post("/api/scan-cbom")
def scan_cbom(req: ScanRequest):
    cleaned_code, healed, status_msg = HarnessSelfHealer.sanitize_python_ast(req.code)
    if not status_msg.startswith("Valid"):
        return {"healed": healed, "error": status_msg, "findings": [], "cbom": None}
    findings = PostToolCBOMGate.scan_python_source(cleaned_code, req.filename)
    return {
        "healed": healed,
        "findings": findings,
        "cbom": PostToolCBOMGate.export_cyclonedx_cbom(findings),
    }