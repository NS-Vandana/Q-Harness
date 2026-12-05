from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from core.pqc_vault import HybridSigner, run_benchmark
from core.receipt_chain import PQCReceiptChain
from harness.post_tool_gate import PostToolCBOMGate
from harness.pre_tool_gate import PreToolGate

BASE_DIR = Path(__file__).resolve().parent.parent
app = FastAPI(title="q-harness Quantum-Resilient Agent Runtime")
SIGNING_KP = HybridSigner.generate_keypair()
CHAIN = PQCReceiptChain(str(BASE_DIR / "q_harness_audit.duckdb"), SIGNING_KP)
GATE = PreToolGate(SIGNING_KP, CHAIN)


class ScanRequest(BaseModel):
    filename: str = "generated_agent_code.py"
    code: str


@app.get("/", response_class=HTMLResponse)
def dashboard():
    return (BASE_DIR / "telemetry" / "dashboard.html").read_text(encoding="utf-8")


@app.get("/api/status")
def status():
    return {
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
    findings = PostToolCBOMGate.scan_python_source(req.code, req.filename)
    return {"findings": findings, "cbom": PostToolCBOMGate.export_cyclonedx_cbom(findings)}