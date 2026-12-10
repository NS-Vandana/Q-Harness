import hashlib
import json
import statistics
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from dilithium_py.ml_dsa import ML_DSA_65


def run_benchmark(iterations: int = 25) -> dict:
    sample_cbom = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{"name": "legacy-rsa-auth", "algorithm": "RSA-2048", "risk": "CRITICAL"}],
        },
        sort_keys=True,
    ).encode("utf-8")
    digest = hashlib.sha256(sample_cbom).digest()

    ed_sk = Ed25519PrivateKey.generate()
    ed_pk = ed_sk.public_key()
    ed_pk_bytes = ed_pk.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    mldsa_pk, mldsa_sk = ML_DSA_65.keygen()

    ed_sign_ms, ed_verify_ms = [], []
    pq_sign_ms, pq_verify_ms = [], []

    for _ in range(iterations):
        t0 = time.perf_counter()
        ed_sig = ed_sk.sign(digest)
        ed_sign_ms.append((time.perf_counter() - t0) * 1000)

        t0 = time.perf_counter()
        ed_pk.verify(ed_sig, digest)
        ed_verify_ms.append((time.perf_counter() - t0) * 1000)

        t0 = time.perf_counter()
        pq_sig = ML_DSA_65.sign(mldsa_sk, digest)
        pq_sign_ms.append((time.perf_counter() - t0) * 1000)

        t0 = time.perf_counter()
        valid = ML_DSA_65.verify(mldsa_pk, digest, pq_sig)
        pq_verify_ms.append((time.perf_counter() - t0) * 1000)
        assert valid, "ML-DSA-65 signature verification failed"

    tampered = hashlib.sha256(b"tampered-cbom").digest()
    assert not ML_DSA_65.verify(mldsa_pk, tampered, pq_sig), "Tamper check failed"

    return {
        "iterations": iterations,
        "sizes_bytes": {
            "ed25519_pk": len(ed_pk_bytes),
            "ed25519_sig": len(ed_sig),
            "mldsa65_pk": len(mldsa_pk),
            "mldsa65_sig": len(pq_sig),
            "hybrid_sig_total": len(ed_sig) + len(pq_sig),
        },
        "latency_ms": {
            "ed25519_sign_median": round(statistics.median(ed_sign_ms), 3),
            "ed25519_verify_median": round(statistics.median(ed_verify_ms), 3),
            "mldsa65_sign_median": round(statistics.median(pq_sign_ms), 3),
            "mldsa65_verify_median": round(statistics.median(pq_verify_ms), 3),
        },
        "tamper_rejection_verified": True,
    }


if __name__ == "__main__":
    results = run_benchmark()
    print(json.dumps(results, indent=2))
