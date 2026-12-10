import base64
import hashlib
import json
import statistics
import time
from dataclasses import dataclass
from typing import Any, Dict

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from dilithium_py.ml_dsa import ML_DSA_65


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


@dataclass
class HybridSigningKeyPair:
    ed25519_sk: ed25519.Ed25519PrivateKey
    ed25519_pk_bytes: bytes
    ml_dsa_pk: bytes
    ml_dsa_sk: bytes


class HybridSigner:
    """Dual classical Ed25519 + NIST FIPS 204 ML-DSA-65 signature engine."""

    @staticmethod
    def generate_keypair() -> HybridSigningKeyPair:
        ed_sk = ed25519.Ed25519PrivateKey.generate()
        ed_pk = ed_sk.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        ml_pk, ml_sk = ML_DSA_65.keygen()
        return HybridSigningKeyPair(
            ed25519_sk=ed_sk,
            ed25519_pk_bytes=ed_pk,
            ml_dsa_pk=ml_pk,
            ml_dsa_sk=ml_sk,
        )

    @staticmethod
    def sign_dict(keypair: HybridSigningKeyPair, payload: Dict[str, Any]) -> Dict[str, Any]:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(canonical).hexdigest()
        sig_ed = keypair.ed25519_sk.sign(canonical)
        sig_ml = ML_DSA_65.sign(keypair.ml_dsa_sk, canonical)
        return {
            "alg": "Ed25519+ML-DSA-65",
            "sha256": digest,
            "ed25519_sig": _b64e(sig_ed),
            "ml_dsa_sig": _b64e(sig_ml),
        }

    @staticmethod
    def verify_dict(
        ed25519_pk_bytes: bytes,
        ml_dsa_pk: bytes,
        payload: Dict[str, Any],
        signature_bundle: Dict[str, Any],
    ) -> bool:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if hashlib.sha256(canonical).hexdigest() != signature_bundle.get("sha256"):
            return False
        try:
            ed_pub = ed25519.Ed25519PublicKey.from_public_bytes(ed25519_pk_bytes)
            ed_pub.verify(_b64d(signature_bundle["ed25519_sig"]), canonical)
        except Exception:
            return False
        return bool(ML_DSA_65.verify(ml_dsa_pk, canonical, _b64d(signature_bundle["ml_dsa_sig"])))


def run_benchmark(iterations: int = 5) -> Dict[str, Any]:
    t0 = time.perf_counter()
    sig_kp = HybridSigner.generate_keypair()
    t_keygen = (time.perf_counter() - t0) * 1000

    sample = {"bomFormat": "CycloneDX", "specVersion": "1.6", "findings": 2}
    sign_times, verify_times = [], []
    bundle: Dict[str, Any] = {}
    valid = False

    for _ in range(iterations):
        t1 = time.perf_counter()
        bundle = HybridSigner.sign_dict(sig_kp, sample)
        sign_times.append((time.perf_counter() - t1) * 1000)

        t2 = time.perf_counter()
        valid = HybridSigner.verify_dict(sig_kp.ed25519_pk_bytes, sig_kp.ml_dsa_pk, sample, bundle)
        verify_times.append((time.perf_counter() - t2) * 1000)

    return {
        "valid": valid,
        "keygen_ms": round(t_keygen, 2),
        "sign_ms": round(statistics.median(sign_times), 2),
        "verify_ms": round(statistics.median(verify_times), 2),
        "ed25519_sig_bytes": len(_b64d(bundle["ed25519_sig"])),
        "ml_dsa_65_sig_bytes": len(_b64d(bundle["ml_dsa_sig"])),
    }