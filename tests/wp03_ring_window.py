#!/usr/bin/env python3
"""Run the WP-03 portion of AT-CMP-04 and verify the history guards with NIKOS."""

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
print("AT-CMP-04 (WP-03) PASS: history bounds and 9,600 match cases per mode at -O0 and -O2")
