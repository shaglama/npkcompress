#!/usr/bin/env python3
"""Run the WP-01 stream store tests and verify the budget harness with NIKOS."""

from pathlib import Path
import subprocess
import tempfile

source = Path(__file__).resolve().with_suffix(".npk")
scripts = source.parents[1] / "scripts"

with tempfile.TemporaryDirectory() as out:
    prefix = subprocess.check_output(
        [scripts / "build.sh", "-o", out, source], text=True
    ).strip()
    for level in ("O0", "O2"):
        subprocess.run([f"{prefix}.{level}"], check=True)
    subprocess.run([scripts / "verify_nikos.sh", f"{prefix}.ll"], check=True)
print("WP-01 PASS: session tests at -O0 and -O2 and NIKOS budget harness")
