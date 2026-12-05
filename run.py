import subprocess
import sys
from pathlib import Path

import uvicorn

from harness.self_healer import HarnessSelfHealer

BASE_DIR = Path(__file__).resolve().parent


def main() -> None:
    HarnessSelfHealer.ensure_directory_integrity(BASE_DIR)
    _, db_status = HarnessSelfHealer.verify_or_heal_duckdb(BASE_DIR / "q_harness_audit.duckdb")
    print(f"[q-harness pre-flight] {db_status}")

    res = subprocess.run([sys.executable, "-m", "pytest", "-q"], cwd=str(BASE_DIR))
    if res.returncode != 0:
        print("[q-harness pre-flight] Test suite flagged an issue; inspect pytest output.")
        sys.exit(res.returncode)

    port = HarnessSelfHealer.find_available_port(8000)
    print(f"[q-harness pre-flight] Starting clean server at [http://127.0.0.1](http://127.0.0.1):{port}")
    uvicorn.run("api.server:app", host="127.0.0.1", port=port, reload=False)


if __name__ == "__main__":
    main()