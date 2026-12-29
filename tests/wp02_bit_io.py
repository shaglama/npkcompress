#!/usr/bin/env python3
"""Run the WP-02 portion of AT-CMP-04 and the fixed NIKOS harness."""

from pathlib import Path
import re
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

    # A typed pointer cast can appear to work on x86 while promising LLVM
    # an invalid alignment. Check the actual optimized helpers at the pin.
    ir = Path(f"{prefix}.O2.ll").read_text(encoding="utf-8")
    for name, operation in (
        ("load_le64", r"load i64, ptr [^,]+, align 1\b"),
        ("store_le64", r"store i64 [^,]+, ptr [^,]+, align 1\b"),
        ("load_le32", r"load i32, ptr [^,]+, align 1\b"),
        ("copy_run", r"call void @llvm\.memcpy\."),
    ):
        body = re.search(rf"^define [^\n]*@npk\.bit_io\.{name}\(.*?^\}}", ir, re.M | re.S)
        if not body or not re.search(operation, body[0]):
            raise SystemExit(f"unexpected optimized IR for {name}")
    subprocess.run([scripts / "verify_nikos.sh", f"{prefix}.ll"], check=True)
print("AT-CMP-04 (WP-02) PASS: byte helpers, forward and backward bit I/O at -O0 and -O2")
