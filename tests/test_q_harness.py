from core.pqc_vault import HybridKEM, HybridSigner
from core.receipt_chain import PQCReceiptChain
from harness.post_tool_gate import PostToolCBOMGate
from harness.pre_tool_gate import PreToolGate
from harness.state_enclave import QuantumStateEnclave


def test_end_to_end_q_harness(tmp_path):
    sig_kp = HybridSigner.generate_keypair()
    kem_kp = HybridKEM.generate_keypair()
    chain = PQCReceiptChain(str(tmp_path / "audit.duckdb"), sig_kp)
    gate = PreToolGate(sig_kp, chain)

    token = gate.mint_capability_token("agent-alpha", ["sql_read"])
    ok = gate.authorize(token, "sql_read", {"sql": "SELECT id FROM users WHERE active = 1"})
    assert ok["allowed"] is True

    blocked_tool = gate.authorize(token, "shell_exec", {"cmd": "whoami"})
    assert blocked_tool["allowed"] is False

    blocked_sql = gate.authorize(token, "sql_read", {"sql": "DROP TABLE users;"})
    assert blocked_sql["allowed"] is False

    assert chain.verify_all() == {"verified": True, "total_receipts": 3}

    legacy_code = "from cryptography.hazmat.primitives.asymmetric import rsa\nh = 'MD5'\n"
    findings = PostToolCBOMGate.scan_python_source(legacy_code, "legacy.py")
    assert any(f["primitive"] == "RSA" for f in findings)
    cbom = PostToolCBOMGate.export_cyclonedx_cbom(findings)
    assert cbom["bomFormat"] == "CycloneDX"

    enclave = QuantumStateEnclave(kem_kp)
    ckpt = tmp_path / "agent.qstate"
    enclave.save_checkpoint(str(ckpt), {"task": "pqc-audit", "step": 4})
    assert enclave.load_checkpoint(str(ckpt)) == {"task": "pqc-audit", "step": 4}
