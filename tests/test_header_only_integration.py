"""Opt-in end-to-end test; requires the example West workspace and Zephyr SDK."""
import os
from pathlib import Path
import subprocess
import sys

import pytest


@pytest.mark.skipif(os.environ.get("ZEPHYR_SBOM_RUN_ZEPHYR_INTEGRATION") != "1",
                    reason="set ZEPHYR_SBOM_RUN_ZEPHYR_INTEGRATION=1 for the local Zephyr build")
def test_header_only_zephyr_build(tmp_path):
    examples = Path(__file__).resolve().parents[1] / "examples"
    build = tmp_path / "header-only-build"
    commands = [
        [sys.executable, "-m", "west", "build", "-b", "qemu_cortex_m3", "header-only", "-d", str(build)],
        [sys.executable, "-m", "west", "sbom", str(build)],
        [sys.executable, "header-only/verify.py", str(build)],
    ]
    for command in commands:
        subprocess.run(command, cwd=examples, check=True, timeout=180)
