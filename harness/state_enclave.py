import json
from pathlib import Path
from typing import Any, Dict

from core.pqc_vault import HybridKEM, HybridKEMKeyPair


class QuantumStateEnclave:
    def __init__(self, kem_kp: HybridKEMKeyPair):
        self.kem_kp = kem_kp

    def save_checkpoint(self, path: str, state: Dict[str, Any]) -> Dict[str, str]:
        raw = json.dumps(state, sort_keys=True).encode("utf-8")
        envelope = HybridKEM.encrypt_payload(
            self.kem_kp.x25519_pk_bytes, self.kem_kp.ml_kem_ek, raw
        )
        Path(path).write_text(json.dumps(envelope, indent=2), encoding="utf-8")
        return envelope

    def load_checkpoint(self, path: str) -> Dict[str, Any]:
        envelope = json.loads(Path(path).read_text(encoding="utf-8"))
        raw = HybridKEM.decrypt_payload(self.kem_kp, envelope)
        return json.loads(raw.decode("utf-8"))