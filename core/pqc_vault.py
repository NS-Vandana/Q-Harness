import base64
import hashlib
import json
import os
import time
from dataclasses import dataclass
from typing import Any, Dict

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from dilithium_py.ml_dsa import ML_DSA_65
from kyber_py.ml_kem import ML_KEM_768


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


@dataclass
class HybridKEMKeyPair:
    x25519_sk: x25519.X25519PrivateKey
    x25519_pk_bytes: bytes
    ml_kem_ek: bytes
    ml_kem_dk: bytes


@dataclass
class HybridSigningKeyPair:
    ed25519_sk: ed25519.Ed25519PrivateKey
    ed25519_pk_bytes: bytes
    ml_dsa_pk: bytes
    ml_dsa_sk: bytes


class HybridKEM:
    """Combines X25519 ECDH + FIPS 203 ML-KEM-768 via HKDF-SHA256 + AES-256-GCM."""

    @staticmethod
    def generate_keypair() -> HybridKEMKeyPair:
        x_sk = x25519.X25519PrivateKey.generate()
        x_pk = x_sk.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        ek, dk = ML_KEM_768.keygen()
        return HybridKEMKeyPair(x25519_sk=x_sk, x25519_pk_bytes=x_pk, ml_kem_ek=ek, ml_kem_dk=dk)

    @staticmethod
    def _derive_aes_key(ss_classical: bytes, ss_pqc: bytes) -> bytes:
        combined_secret = ss_classical + ss_pqc
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"q-harness-hybrid-kem-v1",
        ).derive(combined_secret)

    @classmethod
    def encrypt_payload(cls, recipient_x_pk: bytes, recipient_ml_ek: bytes, plaintext: bytes) -> Dict[str, str]:
        eph_x_sk = x25519.X25519PrivateKey.generate()
        eph_x_pk = eph_x_sk.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        ss_classical = eph_x_sk.exchange(x25519.X25519PublicKey.from_public_bytes(recipient_x_pk))
        ss_pqc, ml_ct = ML_KEM_768.encaps(recipient_ml_ek)

        aes_key = cls._derive_aes_key(ss_classical, ss_pqc)
        nonce = os.urandom(12)
        ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, None)

        return {
            "alg": "X25519+ML-KEM-768+AES-256-GCM",
            "eph_x25519_pk": _b64e(eph_x_pk),
            "ml_kem_ct": _b64e(ml_ct),
            "nonce": _b64e(nonce),
            "ciphertext": _b64e(ciphertext),
        }

    @classmethod
    def decrypt_payload(cls, keypair: HybridKEMKeyPair, envelope: Dict[str, str]) -> bytes:
        eph_x_pk = x25519.X25519PublicKey.from_public_bytes(_b64d(envelope["eph_x25519_pk"]))
        ss_classical = keypair.x25519_sk.exchange(eph_x_pk)
        ss_pqc = ML_KEM_768.decaps(keypair.ml_kem_dk, _b64d(envelope["ml_kem_ct"]))

        aes_key = cls._derive_aes_key(ss_classical, ss_pqc)
        return AESGCM(aes_key).decrypt(
            _b64d(envelope["nonce"]), _b64d(envelope["ciphertext"]), None
        )


class HybridSigner:
    """Dual classical Ed25519 + FIPS 204 ML-DSA-65 signature engine."""

    @staticmethod
    def generate_keypair() -> HybridSigningKeyPair:
        ed_sk = ed25519.Ed25519PrivateKey.generate()
        ed_pk = ed_sk.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        ml_pk, ml_sk = ML_DSA_65.keygen()
        return HybridSigningKeyPair(
            ed25519_sk=ed_sk, ed25519_pk_bytes=ed_pk, ml_dsa_pk=ml_pk, ml_dsa_sk=ml_sk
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


def run_benchmark() -> Dict[str, Any]:
    t0 = time.perf_counter()
    sig_kp = HybridSigner.generate_keypair()
    t_keygen = (time.perf_counter() - t0) * 1000

    sample = {"action": "query_db", "table": "audit_logs"}
    t1 = time.perf_counter()
    bundle = HybridSigner.sign_dict(sig_kp, sample)
    t_sign = (time.perf_counter() - t1) * 1000

    t2 = time.perf_counter()
    valid = HybridSigner.verify_dict(sig_kp.ed25519_pk_bytes, sig_kp.ml_dsa_pk, sample, bundle)
    t_verify = (time.perf_counter() - t2) * 1000

    return {
        "valid": valid,
        "keygen_ms": round(t_keygen, 2),
        "sign_ms": round(t_sign, 2),
        "verify_ms": round(t_verify, 2),
        "ed25519_sig_bytes": len(_b64d(bundle["ed25519_sig"])),
        "ml_dsa_65_sig_bytes": len(_b64d(bundle["ml_dsa_sig"])),
    }


if __name__ == "__main__":
    print(json.dumps(run_benchmark(), indent=2))