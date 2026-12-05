import ast
import shutil
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Tuple

import duckdb


class HarnessSelfHealer:
    """Deterministic pre-flight validator and runtime error recovery engine."""

    @staticmethod
    def ensure_directory_integrity(base_dir: Path) -> list[str]:
        repaired = []
        for folder in ("core", "harness", "api", "telemetry", "tests"):
            target = base_dir / folder
            if not target.exists():
                target.mkdir(parents=True, exist_ok=True)
                repaired.append(f"Recreated missing directory: {folder}")
        return repaired

    @staticmethod
    def verify_or_heal_duckdb(db_path: Path) -> Tuple[bool, str]:
        """Checks DuckDB receipt ledger health; quarantines & rebuilds if corrupted."""
        try:
            conn = duckdb.connect(str(db_path))
            conn.execute("SELECT 1").fetchone()
            conn.close()
            return True, "DuckDB ledger healthy"
        except Exception as exc:
            if db_path.exists():
                backup = db_path.with_suffix(
                    f".corrupt_{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}.bak"
                )
                shutil.move(str(db_path), str(backup))
            wal = Path(f"{db_path}.wal")
            if wal.exists():
                wal.unlink(missing_ok=True)
            conn = duckdb.connect(str(db_path))
            conn.execute("SELECT 1").fetchone()
            conn.close()
            return True, f"Healed corrupted DuckDB ({exc}); archived old file"

    @staticmethod
    def sanitize_python_ast(source_code: str) -> Tuple[str, bool, str]:
        """Auto-repairs common agent syntax/Markdown fence artifacts before AST parsing."""
        cleaned = source_code.strip()
        healed = False
        if cleaned.startswith("```"):
            lines = cleaned.splitlines()
            if lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            cleaned = "\n".join(lines).strip()
            healed = True

        try:
            ast.parse(cleaned)
            return cleaned, healed, "Valid Python AST"
        except SyntaxError as err:
            return cleaned, False, f"Unrecoverable syntax error at line {err.lineno}: {err.msg}"

    @staticmethod
    def find_available_port(preferred_port: int = 8000, max_tries: int = 10) -> int:
        """Prevents port-in-use startup crashes by automatically selecting a free port."""
        for offset in range(max_tries):
            port = preferred_port + offset
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                if s.connect_ex(("127.0.0.1", port)) != 0:
                    return port
        return preferred_port

    @staticmethod
    def run_with_recovery(
        fn: Callable[..., Any],
        fallback_fn: Callable[..., Any] | None = None,
        *args: Any,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """Executes a harness step with deterministic fallback recovery."""
        try:
            return {"ok": True, "healed": False, "result": fn(*args, **kwargs)}
        except Exception as primary_err:
            if fallback_fn is not None:
                try:
                    return {
                        "ok": True,
                        "healed": True,
                        "recovery_reason": str(primary_err),
                        "result": fallback_fn(*args, **kwargs),
                    }
                except Exception as fallback_err:
                    return {"ok": False, "healed": False, "error": str(fallback_err)}
            return {"ok": False, "healed": False, "error": str(primary_err)}