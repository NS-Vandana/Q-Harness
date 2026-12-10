import hashlib
import json
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List

import duckdb

from core.pqc_vault import HybridSigner, HybridSigningKeyPair


class PQCReceiptChain:
    def __init__(self, db_path: str, signing_kp: HybridSigningKeyPair):
        self.db_path = db_path
        self.signing_kp = signing_kp
        self._lock = threading.Lock()
        self.conn = duckdb.connect(db_path)
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS receipts (
                seq INTEGER PRIMARY KEY,
                timestamp VARCHAR,
                stage VARCHAR,
                agent_id VARCHAR,
                event_json VARCHAR,
                prev_hash VARCHAR,
                receipt_hash VARCHAR,
                signature_json VARCHAR
            )
            """
        )

    def _last_state(self) -> tuple[int, str]:
        row = self.conn.execute(
            "SELECT seq, receipt_hash FROM receipts ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if not row:
            return 0, "0" * 64
        return int(row[0]), str(row[1])

    def append(self, stage: str, agent_id: str, event_data: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            last_seq, prev_hash = self._last_state()
            seq = last_seq + 1
            ts = datetime.now(timezone.utc).isoformat()
            canonical_event = json.dumps(event_data, sort_keys=True, separators=(",", ":"))

            body = {
                "seq": seq,
                "timestamp": ts,
                "stage": stage,
                "agent_id": agent_id,
                "event": event_data,
                "prev_hash": prev_hash,
            }
            receipt_hash = hashlib.sha256(
                json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            sig_bundle = HybridSigner.sign_dict(self.signing_kp, body)

            self.conn.execute(
                "INSERT INTO receipts VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [seq, ts, stage, agent_id, canonical_event, prev_hash, receipt_hash, json.dumps(sig_bundle)],
            )
            return {"seq": seq, "receipt_hash": receipt_hash, "stage": stage}

    def verify_all(self) -> Dict[str, Any]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT seq, timestamp, stage, agent_id, event_json, prev_hash, receipt_hash, signature_json "
                "FROM receipts ORDER BY seq ASC"
            ).fetchall()

        expected_prev = "0" * 64
        for seq, ts, stage, agent_id, event_json, prev_hash, receipt_hash, sig_json in rows:
            if prev_hash != expected_prev:
                return {"verified": False, "failed_seq": seq, "reason": "Broken prev_hash link", "total_receipts": len(rows)}

            body = {
                "seq": seq,
                "timestamp": ts,
                "stage": stage,
                "agent_id": agent_id,
                "event": json.loads(event_json),
                "prev_hash": prev_hash,
            }
            recomputed = hashlib.sha256(
                json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            if recomputed != receipt_hash:
                return {"verified": False, "failed_seq": seq, "reason": "Row hash tampered", "total_receipts": len(rows)}

            sig_ok = HybridSigner.verify_dict(
                self.signing_kp.ed25519_pk_bytes,
                self.signing_kp.ml_dsa_pk,
                body,
                json.loads(sig_json),
            )
            if not sig_ok:
                return {"verified": False, "failed_seq": seq, "reason": "Invalid PQC signature", "total_receipts": len(rows)}

            expected_prev = receipt_hash

        return {"verified": True, "total_receipts": len(rows)}

    def recent(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT seq, timestamp, stage, agent_id, event_json, receipt_hash "
                "FROM receipts ORDER BY seq DESC LIMIT ?",
                [limit],
            ).fetchall()
        return [
            {
                "seq": r[0],
                "timestamp": r[1],
                "stage": r[2],
                "agent_id": r[3],
                "event": json.loads(r[4]),
                "receipt_hash": r[5],
            }
            for r in rows
        ]