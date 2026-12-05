import re
import time
from typing import Any, Dict, List

from core.pqc_vault import HybridSigner, HybridSigningKeyPair
from core.receipt_chain import PQCReceiptChain

DANGEROUS_SQL = re.compile(r"\b(DROP|TRUNCATE|ALTER)\b|\bDELETE\s+FROM\s+\w+\s*(;|$)", re.IGNORECASE)


class PreToolGate:
    def __init__(self, signing_kp: HybridSigningKeyPair, chain: PQCReceiptChain):
        self.signing_kp = signing_kp
        self.chain = chain

    def mint_capability_token(
        self, agent_id: str, allowed_tools: List[str], ttl_seconds: int = 300
    ) -> Dict[str, Any]:
        claims = {
            "agent_id": agent_id,
            "allowed_tools": allowed_tools,
            "expires_at": int(time.time()) + ttl_seconds,
        }
        sig = HybridSigner.sign_dict(self.signing_kp, claims)
        return {"claims": claims, "signature": sig}

    def authorize(
        self, token: Dict[str, Any], tool_name: str, tool_args: Dict[str, Any]
    ) -> Dict[str, Any]:
        claims = token.get("claims", {})
        sig = token.get("signature", {})
        agent_id = claims.get("agent_id", "unknown")

        if not HybridSigner.verify_dict(
            self.signing_kp.ed25519_pk_bytes, self.signing_kp.ml_dsa_pk, claims, sig
        ):
            return self._record(agent_id, tool_name, False, "Invalid PQC capability signature")

        if int(time.time()) > int(claims.get("expires_at", 0)):
            return self._record(agent_id, tool_name, False, "Capability token expired")

        if tool_name not in claims.get("allowed_tools", []):
            return self._record(agent_id, tool_name, False, f"Tool '{tool_name}' not in scope")

        sql = str(tool_args.get("sql", ""))
        if sql and DANGEROUS_SQL.search(sql):
            return self._record(agent_id, tool_name, False, "Blocked destructive SQL statement")

        path = str(tool_args.get("path", ""))
        if ".." in path or path.startswith(("/", "\\")):
            return self._record(agent_id, tool_name, False, "Blocked unsafe path traversal")

        return self._record(agent_id, tool_name, True, "Authorized under PQC capability token")

    def _record(self, agent_id: str, tool_name: str, allowed: bool, reason: str) -> Dict[str, Any]:
        decision = {"allowed": allowed, "tool": tool_name, "reason": reason}
        receipt = self.chain.append("PRE_TOOL_CHECK", agent_id, decision)
        return {**decision, "receipt": receipt}