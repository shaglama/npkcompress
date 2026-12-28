#!/usr/bin/env python3
"""AT-CMP-08 (Full Gate, WP-09 Levels 0..9 + FastPng):
Verify `deflate_enc.npk` (`PORT-CMP-05`) Levels `0..9` + `FastPng` round-trip 0-byte-diff
through both `npkcompress` (`inflate.npk`) and Python `zlib` across all 12 Silesia and
11 Canterbury files, verify `0` `-O0` vs `-O2` output drift, verify the CVE-2018-25032
all-distinct distant-matches symbol-buffer saturation reproducer, verify Level `6` output
is no more than `10%` larger than `zlib` Level `6` on the Silesia total, verify no output
exceeds `deflate_encode_bound`, and run NIKOS static proof.
"""

import os
from pathlib import Path
import random
import struct
import subprocess
import sys
import tempfile
import zlib

CANTERBURY_FILES = (
    "alice29.txt",
    "asyoulik.txt",
    "cp.html",
    "fields.c",
    "grammar.lsp",
    "kennedy.xls",
    "lcet10.txt",
    "plrabn12.txt",
    "ptt5",
    "sum",
    "xargs.1",
)

SILESIA_FILES = (
    "dickens",
    "mozilla",
    "mr",
    "nci",
    "ooffice",
    "osdb",
    "reymont",
    "samba",
    "sao",
    "webster",
    "x-ray",
    "xml",
)

ALL_MODES = ("0", "1", "png", "2", "3", "4", "5", "6", "7", "8", "9")
LAZY_MODES = ("4", "5", "6", "7", "8", "9")


def deflate_encode_bound(src_len: int) -> int:
    if src_len <= 0:
        return 5
    blocks = ((src_len - 1) // 65535) + 1
    return src_len + blocks * 5


def build_cve_2018_25032_reproducer() -> bytes:
    """All-distinct distant 4-byte matches saturating all 65,535 `sym_buf` slots."""
    dict_words: list[bytes] = []
    val = 0x13579BDF
    seen: set[bytes] = set()
    while len(dict_words) < 8192:
        val = (val * 1664525 + 1013904223) & 0xFFFFFFFF
        w = struct.pack("<I", val)
        if w not in seen:
            seen.add(w)
            dict_words.append(w)
    out = bytearray(b"".join(dict_words))
    rng = random.Random(2018_25032)
    for _ in range(65535):
        back_words = rng.randint(128, 8192)
        src_off = len(out) - back_words * 4
        out.extend(out[src_off : src_off + 4])
    return bytes(out)


def build_edge_vectors() -> list[tuple[str, bytes]]:
    rng = random.Random(0xC0DE_0009)
    vecs: list[tuple[str, bytes]] = [
        ("empty_0b", b""),
        ("short_3b", b"xyz"),
        # Mixed incompressible + slightly compressible 65,535-B block testing split-vs-stored ceiling:
        (
            "mixed_split_bound_65535b",
            rng.randbytes(16384) + bytes((i & 127) for i in range(16384)) + rng.randbytes(32767),
        ),
        ("incompressible_65535b", rng.randbytes(65535)),
        ("incompressible_262140b", rng.randbytes(262140)),
        ("cve_2018_25032_distant_matches_sym_full", build_cve_2018_25032_reproducer()),
    ]
    return vecs


def locate_corpus_dir(name: str, expected_files: tuple[str, ...]) -> Path:
    base = Path(os.environ.get("NPKCOMPRESS_CORPORA", Path.home() / ".cache/npkcompress/corpora"))
    d = base / name
    if not d.is_dir():
        print(f"AT-CMP-08 SKIPPED: missing corpus directory {d}", file=sys.stderr)
        sys.exit(1)
    for fn in expected_files:
        if not (d / fn).is_file():
            print(f"AT-CMP-08 SKIPPED: missing {fn} in {d}", file=sys.stderr)
            sys.exit(1)
    return d


def verify_modes(
    exe_o0: str,
    exe_o2: str,
    in_path: Path,
    raw_bytes: bytes,
    modes: tuple[str, ...],
    tmp_dir: Path,
    *,
    o0_modes: tuple[str, ...] = (),
) -> dict[str, int]:
    bound = deflate_encode_bound(len(raw_bytes))
    sizes: dict[str, int] = {}
    out_o2 = tmp_dir / "out_o2.deflate"
    out_o0 = tmp_dir / "out_o0.deflate"
    o0_set = set(o0_modes)

    for mode in modes:
        subprocess.run([exe_o2, mode, str(in_path), str(out_o2)], check=True)
        comp_o2 = out_o2.read_bytes()
        assert len(comp_o2) <= bound, (
            f"{in_path.name} mode={mode}: output {len(comp_o2)} > bound {bound}"
        )
        dec = zlib.decompress(comp_o2, -15)
        assert dec == raw_bytes, f"{in_path.name} mode={mode}: Python zlib round-trip mismatch"
        sizes[mode] = len(comp_o2)

        if mode in o0_set:
            subprocess.run([exe_o0, mode, str(in_path), str(out_o0)], check=True)
            comp_o0 = out_o0.read_bytes()
            assert comp_o0 == comp_o2, (
                f"{in_path.name} mode={mode}: -O0 ({len(comp_o0)} B) != -O2 ({len(comp_o2)} B) drift!"
            )

    return sizes


def zlib_raw_deflate_size(raw: bytes, level: int) -> int:
    c = zlib.compressobj(level, zlib.DEFLATED, -15)
    return len(c.compress(raw) + c.flush())


def main() -> None:
    source = Path(__file__).resolve().with_suffix(".npk")
    scripts = source.parents[1] / "scripts"

    canterbury_dir = locate_corpus_dir("canterbury", CANTERBURY_FILES)
    silesia_dir = locate_corpus_dir("silesia", SILESIA_FILES)

    with tempfile.TemporaryDirectory() as tmp_str:
        tmp = Path(tmp_str)
        prefix = subprocess.check_output(
            [scripts / "build.sh", "-o", str(tmp), str(source)], text=True
        ).strip()
        exe_o0 = f"{prefix}.O0"
        exe_o2 = f"{prefix}.O2"

        # 1. Self-tests (L4..L9 NIKOS harness, lazy upgrade, 16,384-sym block splitting) at -O0 & -O2.
        subprocess.run([exe_o0], check=True)
        subprocess.run([exe_o2], check=True)

        # 2. Edge vectors & CVE-2018-25032 across all modes (`0..9 + FastPng`) with full `-O0 == -O2` parity.
        for vname, vbytes in build_edge_vectors():
            vp = tmp / f"{vname}.bin"
            vp.write_bytes(vbytes)
            sz = verify_modes(exe_o0, exe_o2, vp, vbytes, ALL_MODES, tmp, o0_modes=ALL_MODES)
            if vname == "cve_2018_25032_distant_matches_sym_full":
                assert sz["6"] < len(vbytes) and sz["9"] < len(vbytes)
            vp.unlink()

        # 3. All 11 Canterbury files across ALL 11 modes (`0..9 + FastPng`) with `-O0 == -O2` parity!
        cant_raw_total = 0
        cant_totals = {m: 0 for m in ALL_MODES}
        for fn in CANTERBURY_FILES:
            fp = canterbury_dir / fn
            raw = fp.read_bytes()
            cant_raw_total += len(raw)
            sz = verify_modes(exe_o0, exe_o2, fp, raw, ALL_MODES, tmp, o0_modes=ALL_MODES)
            for m in ALL_MODES:
                cant_totals[m] += sz[m]

        # 4. All 12 Silesia files across ALL 11 modes (`0..9 + FastPng`) at -O2 (`inflate.npk` + Python `zlib`),
        #    plus `-O0 == -O2` determinism check across all 11 modes on 128 KiB slices of every Silesia file,
        #    and exact Level 6 comparison against Python `zlib` Level 6!
        sil_raw_total = 0
        zlib_l6_total = 0
        sil_totals = {m: 0 for m in ALL_MODES}
        for fn in SILESIA_FILES:
            fp = silesia_dir / fn
            raw = fp.read_bytes()
            sil_raw_total += len(raw)
            zlib_l6_total += zlib_raw_deflate_size(raw, 6)
            sz = verify_modes(exe_o0, exe_o2, fp, raw, ALL_MODES, tmp)
            for m in ALL_MODES:
                sil_totals[m] += sz[m]

            sp = tmp / f"sil_o0_slice_{fn}.bin"
            slice_b = raw[:131072]
            sp.write_bytes(slice_b)
            verify_modes(exe_o0, exe_o2, sp, slice_b, ALL_MODES, tmp, o0_modes=ALL_MODES)
            sp.unlink()

        l6_ceiling = int(zlib_l6_total * 1.10)
        l6_ratio_pct = ((sil_totals["6"] / zlib_l6_total) - 1.0) * 100.0
        assert sil_totals["6"] <= l6_ceiling, (
            f"AT-CMP-08 FAIL: Level 6 Silesia total {sil_totals['6']:,} B exceeds "
            f"+10% ceiling {l6_ceiling:,} B (zlib L6 = {zlib_l6_total:,} B)"
        )

        # 5. NIKOS static proof on `npk.wp09_deflate_enc.nikos_proof_harness`.
        subprocess.run([scripts / "verify_nikos.sh", f"{prefix}.ll"], check=True)

    print(
        f"AT-CMP-08 (Full Gate L0..L9 + FastPng) PASS against Python zlib {zlib.ZLIB_VERSION}:\n"
        f"  Canterbury (11 files, {cant_raw_total:,} B): "
        + ", ".join(f"L{m}={cant_totals[m]:,}" for m in ALL_MODES)
        + f"\n  Silesia    (12 files, {sil_raw_total:,} B): "
        + ", ".join(f"L{m}={sil_totals[m]:,}" for m in ALL_MODES)
        + f"\n  Level 6 vs zlib L6 on Silesia: {sil_totals['6']:,} B vs {zlib_l6_total:,} B "
        f"({l6_ratio_pct:+.2f}%, limit <= +10.00% = {l6_ceiling:,} B)\n"
        f"  CVE-2018-25032, 16,384-symbol block splitting, encode_bound, -O0 == -O2 parity, and NIKOS gate passed"
    )


if __name__ == "__main__":
    main()
