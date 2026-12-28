#!/usr/bin/env python3
"""Run the WP-05 portion of AT-CMP-05 against reference xxHash across 0 B..10 MiB and verify with NIKOS."""

import ctypes
from pathlib import Path
import re
import struct
import subprocess
import tempfile

PRIME_BLK = 65_537
TOTAL_CAP = 10_485_776  # 10 MiB + 16 B
SIZES = (
    0, 1, 2, 3, 4, 7, 8, 9,
    15, 16, 17, 31, 32, 33, 63, 64, 65,
    255, 256, 511, 1024, 4096,
    5551, 5552, 5553, 11103, 11104, 11105,
    65535, 65536, 65537,
    262144, 1048576, 4194304, 10485760,
)
STREAM_STEPS = (13, 31, 4096, 65537)
ALT_SEED32 = 0x9E3779B1
ALT_SEED64 = 0x9E3779B185EBCA87


def load_xxhash_oracle():
    """Prefer python-xxhash when installed; otherwise bind C libxxhash directly via ctypes."""
    try:
        import xxhash as py_xxh  # type: ignore[import-not-found]

        version = f"python-xxhash {py_xxh.VERSION} (libxxhash {py_xxh.XXHASH_VERSION})"
        return (
            version,
            lambda buf, off, sz, seed: py_xxh.xxh32_intdigest(buf[off : off + sz], seed=seed),
            lambda buf, off, sz, seed: py_xxh.xxh64_intdigest(buf[off : off + sz], seed=seed),
        )
    except ModuleNotFoundError:
        pass

    for soname in ("libxxhash.so.0", "libxxhash.so"):
        try:
            lib = ctypes.CDLL(soname)
            break
        except OSError:
            continue
    else:
        raise SystemExit("SKIPPED: xxhash (neither python-xxhash nor libxxhash.so.0 is installed)")

    lib.XXH_versionNumber.restype = ctypes.c_uint
    lib.XXH32.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
    lib.XXH32.restype = ctypes.c_uint32
    lib.XXH64.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint64]
    lib.XXH64.restype = ctypes.c_uint64
    v = lib.XXH_versionNumber()
    version = f"libxxhash {v // 10000}.{(v // 100) % 100}.{v % 100}"

    def ref_xxh32(raw_buf: bytearray, off: int, sz: int, seed: int) -> int:
        base = ctypes.addressof(ctypes.c_char.from_buffer(raw_buf))
        return int(lib.XXH32(ctypes.c_void_p(base + off), sz, seed))

    def ref_xxh64(raw_buf: bytearray, off: int, sz: int, seed: int) -> int:
        base = ctypes.addressof(ctypes.c_char.from_buffer(raw_buf))
        return int(lib.XXH64(ctypes.c_void_p(base + off), sz, seed))

    return version, ref_xxh32, ref_xxh64


def build_reference_corpus() -> bytearray:
    buf = bytearray(TOTAL_CAP)
    seed = 0x1E3779B97F4A7C15
    mask = (1 << 64) - 1
    for i in range(PRIME_BLK):
        seed = (seed ^ ((seed << 13) & mask)) & mask
        seed ^= seed >> 7
        seed = (seed ^ ((seed << 17) & mask)) & mask
        buf[i] = seed & 0xFF
    filled = PRIME_BLK
    chunk_idx = 1
    while filled < TOTAL_CAP:
        take = min(filled, TOTAL_CAP - filled)
        buf[filled : filled + take] = buf[0:take]
        buf[filled] ^= (chunk_idx * 73) & 0xFF
        filled += take
        chunk_idx += 1
    return buf


def compute_reference_records(corpus: bytearray, ref_xxh32, ref_xxh64) -> list[tuple[int, int, int, str]]:
    expected: list[tuple[int, int, int, str]] = []
    for sz in SIZES:
        for off in range(16):
            h32 = ref_xxh32(corpus, off, sz, 0)
            h64 = ref_xxh64(corpus, off, sz, 0)
            aux = (h64 & 0xFFFFFFFF) ^ ((h32 >> 8) & 0xFF)
            expected.append((h32, aux, h64, f"seed=0 size={sz} off={off}"))

    for si, sz in enumerate(SIZES):
        off = si % 16
        h32 = ref_xxh32(corpus, off, sz, ALT_SEED32)
        h64 = ref_xxh64(corpus, off, sz, ALT_SEED64)
        expected.append((h32, h64 & 0xFFFFFFFF, h64, f"alt_seed size={sz} off={off}"))

    h32_10m = ref_xxh32(corpus, 9, 10_485_760, ALT_SEED32)
    h64_10m = ref_xxh64(corpus, 9, 10_485_760, ALT_SEED64)
    for step in STREAM_STEPS:
        expected.append((h32_10m, h64_10m & 0xFFFFFFFF, h64_10m, f"stream_10MiB_off9_step={step}"))
    return expected


def main() -> None:
    version, ref_xxh32, ref_xxh64 = load_xxhash_oracle()
    source = Path(__file__).resolve().with_suffix(".npk")
    scripts = source.parents[1] / "scripts"
    corpus = build_reference_corpus()
    expected = compute_reference_records(corpus, ref_xxh32, ref_xxh64)

    with tempfile.TemporaryDirectory() as out:
        prefix = subprocess.check_output(
            [scripts / "build.sh", "-o", out, source], text=True
        ).strip()

        # Verify LLVM -O2 folds ranged-view byte assembly into unaligned word loads with 0 floats.
        ir = Path(f"{prefix}.O2.ll").read_text(encoding="utf-8")
        for fn, load_pat in (
            ("xxh32", r"load i32, ptr [^,]+, align 1\b"),
            ("xxh64", r"load i64, ptr [^,]+, align 1\b"),
        ):
            m = re.search(rf'^define [^\n]*@"?npk\.xxhash\.{fn}"?\(.*?^\}}', ir, re.M | re.S)
            if not m or not re.search(load_pat, m[0]):
                raise SystemExit(f"AT-CMP-05 (WP-05) FAIL: unexpected optimized IR for {fn}")
            if re.search(r"\b(fadd|fsub|fmul|fdiv|float|double)\b", m[0]):
                raise SystemExit(f"AT-CMP-05 (WP-05) FAIL: floating-point instruction in {fn}")

        for level in ("O0", "O2"):
            digest_file = Path(out) / f"xxhash_{level}.bin"
            subprocess.run([f"{prefix}.{level}", str(digest_file)], check=True)
            raw = digest_file.read_bytes()
            if len(raw) != len(expected) * 16:
                raise SystemExit(
                    f"AT-CMP-05 (WP-05) FAIL ({level}): expected {len(expected) * 16} bytes, got {len(raw)}"
                )
            for idx, (exp32, exp_aux, exp64, label) in enumerate(expected):
                got32, got_aux, got64 = struct.unpack_from("<IIQ", raw, idx * 16)
                if got32 != exp32 or got_aux != exp_aux or got64 != exp64:
                    raise SystemExit(
                        f"AT-CMP-05 (WP-05) FAIL ({level}, {label}): "
                        f"xxh32 got=0x{got32:08x} exp=0x{exp32:08x}, "
                        f"aux got=0x{got_aux:08x} exp=0x{exp_aux:08x}, "
                        f"xxh64 got=0x{got64:016x} exp=0x{exp64:016x}"
                    )
        subprocess.run([scripts / "verify_nikos.sh", f"{prefix}.ll"], check=True)

    print(
        f"AT-CMP-05 (WP-05) PASS: XXH32 and XXH64 (one-shot and streaming) match {version} "
        f"across 0 B..10 MiB (0..15 offsets) at -O0 and -O2"
    )


if __name__ == "__main__":
    main()
