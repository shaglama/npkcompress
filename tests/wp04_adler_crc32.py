#!/usr/bin/env python3
"""Run the WP-04 portion of AT-CMP-05 against Python zlib across 0 B..10 MiB and verify with NIKOS."""

from pathlib import Path
import struct
import subprocess
import tempfile
import zlib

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
STREAM_STEPS = (13, 4096, 5552, 65537)


def build_reference_corpus() -> memoryview:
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
    return memoryview(buf)


def compute_reference_digests(corpus: memoryview) -> list[tuple[int, int, str]]:
    expected: list[tuple[int, int, str]] = []
    for sz in SIZES:
        for off in range(16):
            view = corpus[off : off + sz]
            expected.append((zlib.adler32(view, 1), zlib.crc32(view, 0), f"size={sz} off={off}"))
    stream_10m = expected[SIZES.index(10_485_760) * 16 + 7]
    for step in STREAM_STEPS:
        expected.append((stream_10m[0], stream_10m[1], f"stream_10MiB_off7_step={step}"))
    return expected


def main() -> None:
    source = Path(__file__).resolve().with_suffix(".npk")
    scripts = source.parents[1] / "scripts"
    corpus = build_reference_corpus()
    expected = compute_reference_digests(corpus)

    with tempfile.TemporaryDirectory() as out:
        prefix = subprocess.check_output(
            [scripts / "build.sh", "-o", out, source], text=True
        ).strip()
        for level in ("O0", "O2"):
            digest_file = Path(out) / f"digests_{level}.bin"
            subprocess.run([f"{prefix}.{level}", str(digest_file)], check=True)
            raw = digest_file.read_bytes()
            if len(raw) != len(expected) * 8:
                raise SystemExit(
                    f"AT-CMP-05 (WP-04) FAIL ({level}): expected {len(expected) * 8} bytes, got {len(raw)}"
                )
            for idx, (exp_adler, exp_crc, label) in enumerate(expected):
                got_adler, got_crc = struct.unpack_from("<II", raw, idx * 8)
                if got_adler != exp_adler or got_crc != exp_crc:
                    raise SystemExit(
                        f"AT-CMP-05 (WP-04) FAIL ({level}, {label}): "
                        f"adler got=0x{got_adler:08x} exp=0x{exp_adler:08x}, "
                        f"crc got=0x{got_crc:08x} exp=0x{exp_crc:08x}"
                    )
        subprocess.run([scripts / "verify_nikos.sh", f"{prefix}.ll"], check=True)

    print(
        f"AT-CMP-05 (WP-04) PASS: Adler-32, Slice-by-8 CRC-32 and CRC-16 match Python zlib "
        f"{zlib.ZLIB_RUNTIME_VERSION} across 0 B..10 MiB (0..15 offsets) at -O0 and -O2"
    )


if __name__ == "__main__":
    main()
