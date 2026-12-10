from fastapi.testclient import TestClient

from api.server import app
from core.pqc_vault import HybridSigner
from core.receipt_chain import PQCReceiptChain
from harness.post_tool_gate import CryptoAgilityScanner


def test_scanner_precision_and_no_false_positives():
    vulnerable_src = (
        "from cryptography.hazmat.primitives.asymmetric import rsa, ec\n"
        "import hashlib\n"
        "k = rsa.generate_private_key(65537, 2048)\n"
        "h1 = hashlib.md5(b'data')\n"
        "h2 = hashlib.new('sha-1', b'data')\n"
    )
    findings = CryptoAgilityScanner.scan_python_source(vulnerable_src, "legacy.py")
    primitives = {f["primitive"] for f in findings}
    assert {"RSA", "MD5", "SHA1"}.issubset(primitives)

    clean_src = (
        "import hashlib\n"
        "note = 'universal rehearsal of deterministic sha256 digests'\n"
        "digest = hashlib.sha256(note.encode()).hexdigest()\n"
    )
    assert CryptoAgilityScanner.scan_python_source(clean_src, "clean.py") == []


def test_cyclonedx_cbom_and_hybrid_signature_tamper_detection(tmp_path):
    sig_kp = HybridSigner.generate_keypair()
    chain = PQCReceiptChain(str(tmp_path / "audit.duckdb"), sig_kp)

    findings = CryptoAgilityScanner.scan_python_source(
        "from cryptography.hazmat.primitives.asymmetric import dsa\n", "auth.py"
    )
    cbom = CryptoAgilityScanner.export_cyclonedx_cbom(findings, target_name="auth.py")
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert len(cbom["components"]) == 1

    bundle = HybridSigner.sign_dict(sig_kp, cbom)
    assert HybridSigner.verify_dict(sig_kp.ed25519_pk_bytes, sig_kp.ml_dsa_pk, cbom, bundle) is True

    tampered_cbom = dict(cbom, version=99)
    assert HybridSigner.verify_dict(sig_kp.ed25519_pk_bytes, sig_kp.ml_dsa_pk, tampered_cbom, bundle) is False

    chain.append("CBOM_SIGNED", "scanner-test", {"cbom_serial": cbom["serialNumber"], "findings": 1})
    assert chain.verify_all() == {"verified": True, "total_receipts": 1}

    # Simulate direct SQL tampering in DuckDB and confirm chain verification catches it
    chain.conn.execute("UPDATE receipts SET event_json = '{\"findings\":0}' WHERE seq = 1")
    tamper_result = chain.verify_all()
    assert tamper_result["verified"] is False
    assert tamper_result["failed_seq"] == 1


def test_api_endpoints():
    client = TestClient(app)

    status_resp = client.get("/api/status")
    assert status_resp.status_code == 200
    assert status_resp.json()["version"] == "1.1.0"

    scan_resp = client.post(
        "/api/scan-cbom",
        json={"filename": "sample.py", "code": "import hashlib\nx = hashlib.sha1(b'test')\n"},
    )
    assert scan_resp.status_code == 200
    body = scan_resp.json()
    assert body["findings_count"] == 1
    assert body["cbom"]["specVersion"] == "1.6"
    assert body["chain"]["verified"] is True

    bad_resp = client.post("/api/scan-cbom", json={"filename": "bad.py", "code": "def broken(:\n"})
    assert bad_resp.status_code == 422