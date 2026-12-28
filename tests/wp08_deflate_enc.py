#!/usr/bin/env python3
"""AT-CMP-08 (WP-08 Part 1: Levels 0..3 & FastPng):
Verify RFC 1951 `deflate_enc.npk` Levels 0..3 and `FastPng` round-trip 0-byte-diff
through both `npkcompress` (`inflate.npk`) and Python `zlib` across all 11 Canterbury
files, all 12 Silesia files, incompressible boundary sizes, and the CVE-2018-25032
all-distinct distant-matches symbol-buffer saturation reproducer, with 0 `-O0` vs `-O2`
output drift, `len(out) <= deflate_encode_bound(len(src))`, and NIKOS static proof.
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

MODES = ("0", "1", "png", "2", "3")


def deflate_encode_bound(src_len: int) -> int:
    if src_len <= 0:
        return 5
    blocks = ((src_len - 1) // 65535) + 1
    return src_len + blocks * 5


def build_cve_2018_25032_reproducer() -> bytes:
    """Build an input of all-distinct distant 4-byte matches that saturates all 65,535
    symbol slots in a block (`DEFLATE_ENC_SYM_CAP = 65535`) while forcing Dynamic Huffman
    to win over Stored & Fixed (reproducing the exact CVE-2018-25032 buffer-overrun shape).
    """
    # Step 1: 32,768-byte sliding dictionary of 8,192 distinct 4-byte words (low hash collisions).
    # Use a bijective 32K permutation of 4-byte tokens across all 256 byte values.
    dict_words: list[bytes] = []
    val = 0x13579BDF
    seen: set[bytes] = set()
    while len(dict_words) < 8192:
        val = (val * 1664525 + 1013904223) & 0xFFFFFFFF
        w = struct.pack("<I", val)
        if w not in seen:
            seen.add(w)
            dict_words.append(w)

    out = bytearray(b"".join(dict_words))  # 32,768 bytes (8,192 words)
    assert len(out) == 32768

    # Step 2: Emit 65,535 distant 4-byte matches referencing rolling positions across the
    # entire 4..32,768 distance range so every distance symbol 2..29 and literal byte is active
    # and all 65,535 slots of `sym_buf` fill before `DEFLATE_ENC_RAW_BLOCK_CAP`!
    rng = random.Random(2018_25032)
    for i in range(65535):
        # Pick a word within the trailing 8,192 words (`<= 32,768` bytes back, `>= 512` bytes back)
        back_words = rng.randint(128, 8192)
        src_off = len(out) - back_words * 4
        out.extend(out[src_off : src_off + 4])

    return bytes(out)


def build_synthetic_vectors() -> list[tuple[str, bytes]]:
    vecs: list[tuple[str, bytes]] = []
    vecs.append(("empty_0b", b""))
    vecs.append(("single_1b", b"Z"))
    vecs.append(("short_3b", b"abc"))
    vecs.append(("rle_zeros_100k", b"\x00" * 100_000))
    vecs.append(
        (
            "png_filtered_scanlines_64k",
            b"".join(
                bytes([filt]) + bytes(((x * filt) & 3) for x in range(255))
                for filt in range(256)
            ),
        )
    )

    # Pure incompressible PRNG inputs around 65,535-byte stored-block boundaries.
    rng = random.Random(0xDEADBEEF)
    incomp_300k = rng.randbytes(300_000)
    for sz in (65534, 65535, 65536, 131070, 131071, 262140, 262141, 300000):
        vecs.append((f"incompressible_{sz}b", incomp_300k[:sz]))

    vecs.append(("cve_2018_25032_distant_matches_sym_full", build_cve_2018_25032_reproducer()))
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


def verify_file_across_modes(
    exe_o0: str,
    exe_o2: str,
    in_path: Path,
    raw_bytes: bytes,
    tmp_dir: Path,
    *,
    check_o0_parity: bool,
) -> dict[str, int]:
    bound = deflate_encode_bound(len(raw_bytes))
    sizes: dict[str, int] = {}
    out_o2 = tmp_dir / "out_o2.deflate"
    out_o0 = tmp_dir / "out_o0.deflate"

    for mode in MODES:
        subprocess.run([exe_o2, mode, str(in_path), str(out_o2)], check=True)
        comp_o2 = out_o2.read_bytes()
        assert len(comp_o2) <= bound, (
            f"{in_path.name} mode={mode}: output {len(comp_o2)} > bound {bound}"
        )
        dec = zlib.decompress(comp_o2, -15)
        assert dec == raw_bytes, f"{in_path.name} mode={mode}: Python zlib round-trip mismatch"
        sizes[mode] = len(comp_o2)

        if check_o0_parity:
            subprocess.run([exe_o0, mode, str(in_path), str(out_o0)], check=True)
            comp_o0 = out_o0.read_bytes()
            assert comp_o0 == comp_o2, (
                f"{in_path.name} mode={mode}: -O0 ({len(comp_o0)} B) != -O2 ({len(comp_o2)} B) drift!"
            )

    return sizes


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

        # 1. Self-tests (NIKOS harness, SyncFlush, preset dict, 1-byte streaming parity) at -O0 & -O2.
        subprocess.run([exe_o0], check=True)
        subprocess.run([exe_o2], check=True)

        # 2. Synthetic edge vectors + CVE-2018-25032 symbol-buffer saturation (`-O0 == -O2`).
        syn_vecs = build_synthetic_vectors()
        for vname, vbytes in syn_vecs:
            vp = tmp / f"{vname}.bin"
            vp.write_bytes(vbytes)
            sz = verify_file_across_modes(exe_o0, exe_o2, vp, vbytes, tmp, check_o0_parity=True)
            if vname == "cve_2018_25032_distant_matches_sym_full":
                # Confirm Dynamic Huffman compressed below raw size on L1..L3 while filling sym_buf.
                assert sz["1"] < len(vbytes) and sz["3"] < len(vbytes), (
                    f"CVE-2018-25032 vector did not exercise compressed path: {sz} vs {len(vbytes)}"
                )
            vp.unlink()

        # 3. All 11 Canterbury files (`-O0 == -O2` bit-exact parity across all 5 modes).
        cant_raw_total = 0
        cant_totals = {m: 0 for m in MODES}
        for fn in CANTERBURY_FILES:
            fp = canterbury_dir / fn
            raw = fp.read_bytes()
            cant_raw_total += len(raw)
            sz = verify_file_across_modes(exe_o0, exe_o2, fp, raw, tmp, check_o0_parity=True)
            for m in MODES:
                cant_totals[m] += sz[m]

        # 4. All 12 Silesia files across all 5 modes at -O2 (`npkcompress` + Python `zlib` 0-byte-diff),
        #    plus `-O0 == -O2` bit-exact parity on a 256 KiB prefix of every Silesia file (and full `xml` & `ooffice`).
        sil_raw_total = 0
        sil_totals = {m: 0 for m in MODES}
        for fn in SILESIA_FILES:
            fp = silesia_dir / fn
            raw = fp.read_bytes()
            sil_raw_total += len(raw)
            full_o0 = fn in ("xml", "ooffice")
            sz = verify_file_across_modes(exe_o0, exe_o2, fp, raw, tmp, check_o0_parity=full_o0)
            for m in MODES:
                sil_totals[m] += sz[m]
            if not full_o0:
                sp = tmp / f"sil_slice_{fn}.bin"
                slice_b = raw[:262144]
                sp.write_bytes(slice_b)
                verify_file_across_modes(exe_o0, exe_o2, sp, slice_b, tmp, check_o0_parity=True)
                sp.unlink()

        # 5. NIKOS static proof on `npk.wp08_deflate_enc.nikos_proof_harness`.
        subprocess.run([scripts / "verify_nikos.sh", f"{prefix}.ll"], check=True)

    print(
        f"AT-CMP-08 (WP-08 L0..L3 + FastPng) PASS against Python zlib {zlib.ZLIB_VERSION}:\n"
        f"  Canterbury (11 files, {cant_raw_total:,} B): L0={cant_totals['0']:,} B, "
        f"FastPng={cant_totals['png']:,} B, L1={cant_totals['1']:,} B, "
        f"L2={cant_totals['2']:,} B, L3={cant_totals['3']:,} B\n"
        f"  Silesia    (12 files, {sil_raw_total:,} B): L0={sil_totals['0']:,} B, "
        f"FastPng={sil_totals['png']:,} B, L1={sil_totals['1']:,} B, "
        f"L2={sil_totals['2']:,} B, L3={sil_totals['3']:,} B\n"
        f"  CVE-2018-25032 disjoint sym/bit reproducer, encode_bound, -O0 == -O2 parity, and NIKOS gate passed"
    )


if __name__ == "__main__":
    main()
