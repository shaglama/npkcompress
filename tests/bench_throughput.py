#!/usr/bin/env python3
"""WP-25: how fast the codecs are next to the C libraries, on this machine and in this run (AT-CMP-23).

Both sides run in one thread, in process, on buffers that are in memory already, and the
best of five times counts. `npkcompress bench` (-O2) times this library, ctypes calls time the others. The
inputs are Silesia as one tar file, the Brotli streams of the .woff2 fonts, and 10,000 terminal
pages for LZ4 blocks. Decoders get the stream that the reference made, except for LZ4 blocks, where each
side decodes its own. Speeds count uncompressed bytes.

A row fails below its floor, which is half of what it reached when it was recorded (README.md has the numbers),
and never less than a quarter. The floor is there to notice a codec that has lost its fast loop. Checksums have
none: a reference may use carry-less multiplication. Nothing else should run at the same time."""

import argparse
import ctypes
from ctypes import byref, c_char_p, c_size_t, c_uint, c_uint64, c_ulong, c_void_p
from pathlib import Path
import subprocess
import tarfile
import tempfile
import time
import zlib

from corpora import CORPORA, lock, missing
from cve_zipbomb_fuzzer import ZStream, build, versions
from wp20_zstd_seq import oracle
from wp22_lz4_block import terminal_pages
from wp23_lz4_frame import INDEPENDENT, SIZE
from wp24_api import BROTLI, brotli, font_streams, lz4

RUNS = 5
FLOORS = {"inflate": 0.42, "deflate level 1": 0.39, "Brotli decode": 0.32, "Zstd decode": 0.25, "Zstd level 3 encode": 0.33,
          "LZ4 Frame decode": 0.25, "LZ4 Block decode": 0.29, "LZ4 Block encode": 0.25}


def best(call) -> int:
    """Nanoseconds of the fastest of five calls. Each call checks its own result."""
    times = []
    for _ in range(RUNS):
        start = time.perf_counter_ns()
        call()
        times.append(time.perf_counter_ns() - start)
    return min(times)


def ours(cli: str, *args: object) -> dict[str, tuple[int, int, int]]:
    """what -> bytes in, bytes out, nanoseconds"""
    done = subprocess.run([cli, "bench", *map(str, args)], check=True, capture_output=True, text=True).stdout
    return {what: tuple(map(int, numbers)) for what, *numbers in map(str.split, done.splitlines())}


# ---- The references ----

def libz() -> ctypes.CDLL:
    lib = ctypes.CDLL("libz.so.1")
    lib.zlibVersion.restype = c_char_p
    lib.crc32.argtypes = lib.adler32.argtypes = [c_ulong, c_char_p, c_uint]
    lib.crc32.restype = lib.adler32.restype = c_ulong
    return lib


def zlib_deflate(data: bytes, level: int, room) -> int:
    lib, z = libz(), ZStream()
    assert lib.deflateInit2_(byref(z), level, 8, -15, 8, 0, lib.zlibVersion(), ctypes.sizeof(z)) == 0
    z.next_in, z.avail_in = ctypes.cast(data, c_void_p), len(data)
    z.next_out, z.avail_out = ctypes.addressof(room), len(room)
    assert lib.deflate(byref(z), 4) == 1
    lib.deflateEnd(byref(z))
    return z.total_out


def zlib_inflate(stream: bytes, room) -> int:
    lib, z = libz(), ZStream()
    assert lib.inflateInit2_(byref(z), -15, lib.zlibVersion(), ctypes.sizeof(z)) == 0
    z.next_in, z.avail_in = ctypes.cast(stream, c_void_p), len(stream)
    z.next_out, z.avail_out = ctypes.addressof(room), len(room)
    assert lib.inflate(byref(z), 4) == 1
    lib.inflateEnd(byref(z))
    return z.total_out


def lz4_unframe(stream: bytes, room) -> None:
    lib, context, wrote, taken = lz4().lib, c_void_p(), c_size_t(len(room)), c_size_t(len(stream))
    assert not lib.LZ4F_createDecompressionContext(byref(context), 100)
    assert lib.LZ4F_decompress(context, room, byref(wrote), stream, byref(taken), None) == 0 and wrote.value == len(room)
    lib.LZ4F_freeDecompressionContext(context)


def xxh64(data: bytes) -> int:
    try:
        lib = ctypes.CDLL("libxxhash.so.0")
    except OSError:
        import xxhash
        return best(lambda: xxhash.xxh64_intdigest(data))
    lib.XXH64.argtypes, lib.XXH64.restype = [c_char_p, c_size_t, c_uint64], c_uint64
    return best(lambda: lib.XXH64(data, len(data), 0))


# ---- Rows ----

def silesia_rows(cli: str, folder: Path) -> list[tuple[str, int, int, int]]:
    """(name, uncompressed bytes, our nanoseconds, theirs)"""
    path = folder / "silesia.tar"
    with tarfile.open(path, "w", format=tarfile.USTAR_FORMAT) as tar:
        for file in sorted((CORPORA / "silesia").iterdir()):
            entry = tarfile.TarInfo(file.name)
            entry.size = file.stat().st_size
            with file.open("rb") as f:
                tar.addfile(entry, f)
    data = path.read_bytes()
    size, out, back = len(data), ctypes.create_string_buffer(len(data) + len(data) // 100 + 4096), ctypes.create_string_buffer(len(data))
    rows = []

    def decode(name: str, codec: str, stream: bytes, call) -> None:
        source = folder / codec
        source.write_bytes(stream)
        theirs = best(call)
        assert back.raw == data, name
        rows.append((name, size, ours(cli, "decode", codec, source, size)["decode"][2], theirs))
        source.unlink()

    def encode(name: str, codec: str, level: int, call) -> None:
        found = ours(cli, "codec", codec, level, path)["encode"]
        rows.append((name, size, found[2], best(call)))
        print(f"  {name}: {size:,} bytes become {found[1]:,}, and {call():,} with the reference")

    zstd = oracle().lib
    zstd.ZSTD_compress.argtypes, zstd.ZSTD_compress.restype = [c_void_p, c_size_t, c_char_p, c_size_t, ctypes.c_int], c_size_t
    zstd.ZSTD_decompress.argtypes, zstd.ZSTD_decompress.restype = [c_void_p, c_size_t, c_char_p, c_size_t], c_size_t
    n = zlib_deflate(data, 6, out)
    stream = out.raw[:n]
    decode("inflate", "deflate", stream, lambda: zlib_inflate(stream, back))
    n = zstd.ZSTD_compress(out, len(out), data, size, 3)
    frame = out.raw[:n]
    decode("Zstd decode", "zstd", frame, lambda: zstd.ZSTD_decompress(back, size, frame, len(frame)))
    lz4f = lz4().frame(data, 7, INDEPENDENT | SIZE)
    decode("LZ4 Frame decode", "lz4", lz4f, lambda: lz4_unframe(lz4f, back))
    encode("deflate level 1", "deflate", 1, lambda: zlib_deflate(data, 1, out))
    encode("Zstd level 3 encode", "zstd", 3, lambda: zstd.ZSTD_compress(out, len(out), data, size, 3))

    lib = libz()
    for name, call in (("crc32", lambda: lib.crc32(0, data, size)), ("adler32", lambda: lib.adler32(1, data, size))):
        rows.append((name, size, ours(cli, "checksum", name, path)[name][2], best(call)))
    rows.append(("xxh64", size, ours(cli, "checksum", "xxh64", path)["xxh64"][2], xxh64(data)))
    return rows


def brotli_row(cli: str, folder: Path) -> tuple[str, int, int, int]:
    lib = brotli().dec
    lib.BrotliDecoderDecompress.argtypes = [c_size_t, c_char_p, ctypes.POINTER(c_size_t), c_void_p]
    size = mine = theirs = 0
    for place in lock():
        if not place.endswith(".woff2"):
            continue
        for kind, stream, length in font_streams((CORPORA / place).read_bytes()):
            assert kind == BROTLI
            out, n = ctypes.create_string_buffer(length), c_size_t(length)
            theirs += best(lambda: lib.BrotliDecoderDecompress(len(stream), stream, byref(n), out))
            assert n.value == length, place
            source = folder / "font"
            source.write_bytes(stream)
            mine += ours(cli, "decode", "brotli", source, length)["decode"][2]
            size += length
    return "Brotli decode", size, mine, theirs


def block_rows(cli: str, folder: Path) -> list[tuple[str, int, int, int]]:
    pages = terminal_pages(10_000)
    piece, data = len(pages[0]), b"".join(pages)
    path = folder / "pages"
    path.write_bytes(data)
    found = ours(cli, "codec", "lz4-block", 0, path, piece)
    path.unlink()
    lib = lz4().lib
    cap, base = lib.LZ4_compressBound(piece), ctypes.cast(data, c_void_p).value
    packed, back = ctypes.create_string_buffer(cap * len(pages)), ctypes.create_string_buffer(len(data))
    at = [(c_void_p(base + i * piece), c_void_p(ctypes.addressof(packed) + i * cap), c_void_p(ctypes.addressof(back) + i * piece))
          for i in range(len(pages))]
    sizes = [0] * len(pages)

    def encode() -> None:
        sizes[:] = [lib.LZ4_compress_default(page, block, piece, cap) for page, block, _ in at]

    theirs = best(encode), best(lambda: [lib.LZ4_decompress_safe(block, page, n, piece) for (_, block, page), n in zip(at, sizes)])
    assert back.raw == data
    print(f"  LZ4 Block: {len(data):,} bytes become {found['encode'][1]:,}, and {sum(sizes):,} with the reference")
    return [(f"LZ4 Block {what}", len(data), found[what][2], ns) for what, ns in zip(("encode", "decode"), theirs)]


def main() -> None:
    argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter).parse_args()
    if gone := missing("silesia", "fonts"):
        raise SystemExit(f"AT-CMP-23 SKIPPED: {len(gone)} corpora are missing, such as {gone[0]}. tests/corpora.py gets them")
    with tempfile.TemporaryDirectory(prefix="npkcompress-wp25-") as tmp:
        cli, folder = build("../src/bin/npkcompress_cli.npk", tmp) + ".O2", Path(tmp)
        rows = [*silesia_rows(cli, folder), brotli_row(cli, folder), *block_rows(cli, folder)]
    slow = []
    print(f"  {'':22}{'here':>10}{'reference':>12}   MB/s")
    for name, size, mine, theirs in rows:
        ratio, floor = theirs / mine, FLOORS.get(name)
        print(f"  {name:22}{size * 1e3 / mine:10,.0f}{size * 1e3 / theirs:12,.0f}   {ratio:.2f}x" + (f", floor {floor:.2f}x" if floor else ""))
        if floor and ratio < floor:
            slow.append(f"{name} reaches {ratio:.2f}x of its reference, less than {floor:.2f}x")
    assert FLOORS.keys() <= {row[0] for row in rows}
    assert not slow, "; ".join(slow)
    print(f"AT-CMP-23 PASS ({versions()}): every codec is above its floor")


if __name__ == "__main__":
    main()
