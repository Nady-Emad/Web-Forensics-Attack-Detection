from __future__ import annotations

import shutil
import subprocess
from pathlib import Path


class GoAccessRunner:
    def __init__(self, binary: str, output_dir: str | Path):
        self.binary = binary
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def run(self, access_log: str | Path) -> dict:
        binary_path = shutil.which(self.binary)
        if not binary_path:
            return {"status": "missing", "message": "GoAccess binary was not found in PATH."}

        access_log = Path(access_log)
        if not access_log.exists():
            return {"status": "missing", "message": f"Access log {access_log} does not exist."}

        output = self.output_dir / "goaccess_report.html"
        command = [
            binary_path,
            str(access_log),
            "--log-format=COMBINED",
            "--no-global-config",
            f"--output={output}",
        ]
        try:
            subprocess.run(command, check=True, capture_output=True, text=True)
            return {"status": "ok", "message": f"GoAccess report generated at {output}.", "path": str(output)}
        except subprocess.CalledProcessError as exc:
            return {"status": "error", "message": exc.stderr or str(exc)}
