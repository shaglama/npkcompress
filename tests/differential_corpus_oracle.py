#!/usr/bin/env python3
"""WP-25: whole corpora through every codec in both directions, then the tests of every work package.

Silesia (12 files, 202 MB) goes through the command line, which streams: what this library writes at
each level, the reference has to read back, and what the reference writes at settings that
make different streams, this library has to. Canterbury goes through the facade in the same way, at -O0 and
-O2, in pieces and in one shot, also as LZ4 blocks and GIF images. PngSuite, the fonts, the
upstream test streams of Brotli and Zstandard and the CVE vectors belong to the drivers tests/wpNN_*.py. This
script runs all of them, with the seed, the controls of the NIKOS gate and the check of the plan.

A test that skips something fails here, and so does a corpus that is missing or differs from tests/corpora.lock."""

import argparse
import compression.zstd as zstd
from concurrent.futures import ThreadPoolExecutor
from functools import partial
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import zlib

from PIL import Image

from corpora import CORPORA, missing
from cve_zipbomb_fuzzer import NAMES, build, versions
from wp11_lzw import extract_gif_lzw_payload
from wp23_lz4_frame import CONTENT_SUM, INDEPENDENT, LINKED, SIZE
from wp24_api import (BOUND, BROTLI, GIF, GZIP, KIB, LARGE, LEVELS, LZ4_BLOCK, LZ4_FRAME, PIECES, RAW, WBITS, ZLIB, ZSTD, Script, Want, brotli,
                      call, good, lz4, pack, unpack)

ROOT = Path(__file__).resolve().parents[1]
CODECS = {RAW: "deflate", ZLIB: "zlib", GZIP: "gzip", ZSTD: "zstd", LZ4_FRAME: "lz4", BROTLI: "brotli"}
# The longest first, so that nothing long is left for the end.
LONG = ("wp09", "wp16", "wp21", "wp20", "wp08", "wp10", "wp24", "nikos_gate")


def theirs(large: bool) -> list[tuple[int, str, object]]:
    """(kind, setting, how the reference encodes): what a stream looks like depends on more than the level."""
    def deflate(kind: int, level: int, strategy: int, memory: int, data: bytes) -> bytes:
        z = zlib.compressobj(level, zlib.DEFLATED, WBITS[kind], memory, strategy)
        return z.compress(data) + z.flush()

    ways = [(RAW, f"level {n}", partial(deflate, RAW, n, zlib.Z_DEFAULT_STRATEGY, 8)) for n in ((1, 6, 9) if large else range(10))]
    ways += [(RAW, name, partial(deflate, RAW, 6, way, 9)) for name, way in (
        ("Huffman only", zlib.Z_HUFFMAN_ONLY), ("run lengths", zlib.Z_RLE), ("fixed codes", zlib.Z_FIXED), ("filtered", zlib.Z_FILTERED))]
    ways += [(kind, "memory level 1", partial(deflate, kind, 5, zlib.Z_DEFAULT_STRATEGY, 1)) for kind in (ZLIB, GZIP)]
    ways += [(ZSTD, f"level {n}", partial(zstd.compress, level=n)) for n in ((-5, 1, 3, 9, 18) if large else (-50, -5, *range(1, 23)))]
    ways.append((ZSTD, "a window of 128 MiB and a checksum", partial(zstd.compress, options={
        zstd.CompressionParameter.window_log: 27, zstd.CompressionParameter.enable_long_distance_matching: 1, zstd.CompressionParameter.checksum_flag: 1})))
    ways += [(BROTLI, f"quality {q}, window 2^{w}", lambda data, q=q, w=w: brotli().encode([data], {1: q, 2: w}))
             for q, w in (((1, 22), (5, 24), (9, 18)) if large else [(q, 10 + (q * 5) % 15) for q in range(12)])]
    ways += [(LZ4_FRAME, f"blocks of kind {size}, {'linked' if flags & LINKED else 'independent'}", lambda data, size=size, flags=flags: lz4().frame(data, size, flags))
             for size, flags in ((4, LINKED), (5, INDEPENDENT | SIZE), (6, LINKED | CONTENT_SUM), (7, INDEPENDENT | CONTENT_SUM))]
    return ways


# ---- Silesia ----

def silesia(jobs: ThreadPoolExecutor, cli: str, folder: Path) -> tuple[int, int]:
    """Returns how many streams there were, and the bytes in them before they were compressed."""
    def forth(path: Path, kind: int, level: int) -> int:
        out = folder / f"{path.name}.{kind}.{level}"
        call(cli, "encode", CODECS[kind], level, path, out)
        stream, data = out.read_bytes(), path.read_bytes()
        out.unlink()
        assert unpack(kind, stream, len(data)) == data, f"{path.name}, {NAMES[kind]} level {level}: the reference reads something else"
        return len(data)

    def back(path: Path, index: int, kind: int, setting: str, encode) -> int:
        source, out = folder / f"{path.name}.{index}", folder / f"{path.name}.{index}.out"
        data = path.read_bytes()
        source.write_bytes(encode(data))
        call(cli, "decode", CODECS[kind], source, out)
        assert out.read_bytes() == data, f"{path.name}, {NAMES[kind]}, {setting}: this library reads something else"
        source.unlink()
        out.unlink()
        return len(data)

    files = sorted((CORPORA / "silesia").iterdir(), key=lambda p: -p.stat().st_size)
    ours = [(kind, level) for kind in CODECS if kind in LEVELS for level in ((1, 6) if kind in (ZLIB, GZIP) else LEVELS[kind])]
    waiting = [jobs.submit(forth, path, *way) for path in files for way in ours]
    waiting += [jobs.submit(back, path, i, *way) for path in files for i, way in enumerate(theirs(True))]
    sizes = [job.result() for job in waiting]
    return len(sizes), sum(sizes)


# ---- Canterbury ----

def gif(data: bytes) -> tuple[bytes, bytes]:
    """The LZW stream that Pillow writes for an image of these bytes, and the bytes that fit into its lines."""
    width = min(1000, len(data))
    data = data[: len(data) // width * width]
    image = Image.frombytes("P", (width, len(data) // width), data)
    image.putpalette(bytes(range(256)) * 3)
    out = io.BytesIO()
    image.save(out, "GIF", interlace=0, optimize=False)
    stream, size, *shape, interlaced = extract_gif_lzw_payload(out.getvalue())
    assert shape == [width, len(data) // width] and not interlaced
    return stream[:size], data


def canterbury_script(path: Path) -> Script:
    s, data = Script(f"canterbury {path.name}"), path.read_bytes()
    pieces = PIECES if len(data) < 30_000 else LARGE
    s.session()
    for kind, levels in LEVELS.items():
        for level in levels:
            def same(out: bytes, kind: int = kind, level: int = level) -> None:
                assert unpack(kind, out, len(data)) == data, f"{path.name}, {NAMES[kind]} level {level}: the reference reads something else"
            s.every_way(f"{NAMES[kind]} level {level}", kind, data, BOUND if kind == LZ4_BLOCK else 2 * len(data) + 1000, Want(then=same), pieces[-2:], level)
    for kind, setting, encode in theirs(False):
        stream = encode(data)
        s.every_way(f"{NAMES[kind]}, {setting}", kind, stream, len(data), good(stream, data), pieces)
    for how in ("default", "high"):
        block = lz4().pack(data, how)
        s.whole(f"LZ4 block, {how}", LZ4_BLOCK, block, len(data), good(block, data))
    stream, shown = gif(data)
    s.every_way("GIF LZW", GIF, stream, len(shown), good(stream, shown), pieces)
    return s


# ---- The tests of the work packages ----

def suites() -> list[list[object]]:
    drivers = sorted(p for p in (ROOT / "tests").glob("wp*.py") if not p.name.startswith("wp25"))
    extra = [ROOT / "tests/check_npkcompress_plan.py"]
    has_nikos = bool(shutil.which(os.environ.get("IKOS_PP", "ikos-pp")) and shutil.which(os.environ.get("IKOS_ANALYZER", "ikos-analyzer")))
    if has_nikos or os.environ.get("NPKCOMPRESS_ALLOW_NO_NIKOS") != "1":
        extra.insert(0, ROOT / "tests/nikos_gate.py")
    else:
        print("  nikos_gate.py: omitted (NPKCOMPRESS_ALLOW_NO_NIKOS=1, no ikos-analyzer)", flush=True)
    found = [[sys.executable, "-B", p] for p in (*drivers, *extra)]
    found.append([ROOT / "scripts/verify_seed.sh"])
    rank = lambda c: next((i for i, name in enumerate(LONG) if c[-1].name.startswith(name)), len(LONG))    # noqa: E731
    return sorted(found, key=rank)


def suite(command: list[object]) -> str:
    start = time.monotonic()
    done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    name, lines = command[-1].name, done.stdout.strip().split("\n")
    skipped = [line for line in lines if "SKIPPED" in line]
    print(f"  {name}: {'FAIL' if done.returncode or skipped else 'pass'} in {time.monotonic() - start:.0f} s", flush=True)
    if done.returncode:
        return f"{name} ended with {done.returncode}:\n    " + "\n    ".join(lines[-12:])
    return f"{name}: {'; '.join(skipped)}" if skipped else ""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--only", choices=("silesia", "canterbury", "suites"))
    parser.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 1), help="for the corpora; half as many drivers run at once")
    args = parser.parse_args()
    wanted = lambda part: args.only in (None, part)     # noqa: E731
    if gone := missing():
        raise SystemExit(f"SKIPPED: {len(gone)} corpora are missing, such as {gone[0]}. tests/corpora.py gets them")
    said = []
    with tempfile.TemporaryDirectory(prefix="npkcompress-wp25-") as tmp, ThreadPoolExecutor(args.jobs) as jobs:
        folder = Path(tmp)
        if wanted("silesia"):
            count, size = silesia(jobs, build("../src/bin/npkcompress_cli.npk", tmp) + ".O2", folder)
            said.append(f"{count} streams of Silesia files, {size / 1e9:.1f} GB, there and back")
        if wanted("canterbury"):
            api = build("wp24_api.npk", tmp)
            scripts = jobs.map(canterbury_script, sorted((CORPORA / "canterbury").iterdir()))
            said.append(f"{sum(jobs.map(lambda s: s.play(api, ('O0', 'O2'), folder), scripts)):,} results for Canterbury, the same at -O0 and -O2")
    if wanted("suites"):
        commands = suites()
        with ThreadPoolExecutor(max(1, args.jobs // 2)) as jobs:
            wrong = [w for w in jobs.map(suite, commands) if w]
        assert not wrong, "\n".join(wrong)
        said.append(f"{len(commands)} test drivers pass and skip nothing")
    print(f"Corpus sweep {'PASS' if args.only is None else 'part'} ({versions()}): " + "; ".join(said))


if __name__ == "__main__":
    main()
