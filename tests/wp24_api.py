#!/usr/bin/env python3
"""WP-24: the facade, the ustar writer and the command line (AT-CMP-19, 20 and 24).

AT-CMP-19 uses the facade as a PNG reader would, on every PngSuite file, and AT-CMP-20
as a font reader would, on the tables of the WOFF and WOFF2 files in corpora.lock.
Python's zlib and compression.zstd, libbrotlidec and liblz4 say what the bytes are.
Every codec then runs through every entry point, in pieces, after a reset, with the
session's limits, and with up to 64 streams of all kinds open at once. AT-CMP-24
compares archives with GNU tar, zstd and Python's tarfile. The signatures of section
3.3 are compared with the source. All at -O0 and -O2, then the NIKOS gate.

--fetch downloads the files of corpora.lock that are missing, and stops."""

import argparse
import compression.zstd as zstd
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import cache
import hashlib
import io
import os
from pathlib import Path
import random
import re
import struct
import subprocess
import tarfile
import tempfile
import urllib.request
import zlib

from wp11_lzw import build_handwritten_valid_cases, build_pillow_written_cases
from wp16_brotli_dec import reference as brotli, woff2_stream
from wp23_lz4_frame import CONTENT_SUM, INDEPENDENT, LINKED, SIZE, Lz4Frame, run

SEED = 0x46414341
ROOT = Path(__file__).resolve().parents[1]
CORPORA = Path.home() / ".cache/npkcompress/corpora"
KIB, MIB = 1 << 10, 1 << 20

RAW, ZLIB, GZIP, GIF, TIFF, BROTLI, ZSTD, LZ4_BLOCK, LZ4_FRAME = KINDS = range(9)
WBITS = {RAW: -15, ZLIB: 15, GZIP: 31}
LEVELS = {k: range(10) for k in WBITS} | {ZSTD: range(1, 10), LZ4_BLOCK: range(1), LZ4_FRAME: range(1)}
STREAMED = [k for k in KINDS if k not in (TIFF, LZ4_BLOCK)]
WITH_DICT = (RAW, ZLIB, ZSTD)
DONE, FAILED, MORE_INPUT, MORE_OUTPUT = range(4)
ERRORS = re.findall(r"^\s*(\w+)\s*;", (ROOT / "src/contracts/errors.npk").read_text().split("enum:CmpStatus")[1].split("}")[0], re.M)
PIECES = ((1, 1), (1, 64 * KIB), (64 * KIB, 1), (3, 7), (257, 4096), (64 * KIB, 64 * KIB))
LARGE = ((257, 4096), (64 * KIB, 64 * KIB))
RULES = ("", "counts more bytes than it was given", "the totals are not the sums", "status and error do not agree",
         "two calls in a row do nothing", "an error does not stay", "Finish ends in NeedsMoreInput", "the calls do not end",
         "the counts of a one-shot call are not its totals")
BOUND = 0xFFFFFFFF      # as the room of a one-shot call: what cmp_encode_bound says


# ---- References ----

@cache
def lz4() -> Lz4Frame:
    return Lz4Frame()


def pack(kind: int, data: bytes, level: int = 6, words: bytes = b"") -> bytes:
    """A stream of another implementation."""
    if kind in WBITS:
        z = zlib.compressobj(level, zlib.DEFLATED, WBITS[kind], **{"zdict": words} if words else {})
        return z.compress(data) + z.flush()
    if kind == BROTLI:
        return brotli().encode([data], {1: level, 2: 18})
    if kind == ZSTD:
        return zstd.compress(data, level, zstd_dict=zstd.ZstdDict(words, is_raw=True) if words else None)
    if kind == LZ4_BLOCK:
        return lz4().pack(data)
    return lz4().frame(data, 4 + level % 4, (LINKED if level & 1 else INDEPENDENT) | SIZE | CONTENT_SUM)


def unpack(kind: int, stream: bytes, size: int, words: bytes = b"") -> bytes | None:
    """What another implementation reads. None unless the stream is complete and nothing follows it."""
    if kind in WBITS:
        z = zlib.decompressobj(WBITS[kind], **{"zdict": words} if words else {})
        out = z.decompress(stream)
        return out if z.eof and not z.unused_data else None
    if kind == BROTLI:
        return brotli().decode(stream, size)
    if kind == ZSTD:
        z = zstd.ZstdDecompressor(zstd_dict=zstd.ZstdDict(words, is_raw=True) if words else None)
        out = z.decompress(stream)
        return out if z.eof and not z.unused_data else None
    return lz4().unpack(stream, size) if kind == LZ4_BLOCK else lz4().unframe(stream, size)


# ---- Scripts ----

@dataclass
class Want:
    """What a result has to be. None: anything."""
    status: int | None = DONE
    err: str = "Ok"
    read: int | None = None
    wrote: int | None = None
    out: bytes | None = None
    then: object = None     # called with the output


def good(stream: bytes, data: bytes) -> Want:
    return Want(read=len(stream), wrote=len(data), out=data)


def bad(err: str, **kw) -> Want:
    return Want(FAILED, err, **kw)


class Script:
    """Records for tests/wp24_api.npk, with what each result has to be."""

    def __init__(self, name: str) -> None:
        self.name, self.records, self.wants = name, bytearray(), []
        self.used = self.peak = self.most = self.dicts = 0
        self.rooms: dict[int, int] = {}
        self.made: list[tuple[str, int, bytes, bytes, bytes]] = []     # what encoders gave: name, kind, stream, data, dictionary

    def put(self, op: int, *args: int, data: bytes = b"") -> None:
        self.records += struct.pack("<10I", op, *args, *[0] * (8 - len(args)), len(data)) + data

    def want(self, name: str, want: Want, room: int) -> None:
        self.wants.append((name, want))
        self.most += 16 + room

    def session(self, cap: int | None = None, window: int = 1 << 27, ratio: int = 0, members: int = 1000, ticks: int = 0) -> None:
        self.put(0, 0 if cap is None else cap + 1, window, ratio, members, ticks)
        self.used = self.dicts = 0
        self.rooms = {}

    def words(self, kind: int, data: bytes) -> int:
        self.put(1, kind, data=data)
        self.dicts += 1
        return self.dicts

    def open(self, kind: int, data: bytes, room: int, level: int | None = None, words: int = 0, handle: int | None = None) -> int:
        handle = len(self.rooms) if handle is None else handle
        self.put(2, handle, kind, 0 if level is None else level + 1, words, room, data=data)
        self.rooms[handle] = room
        self.used += room
        self.peak = max(self.peak, self.used)
        return handle

    def steps(self, handle: int, count: int, piece: tuple[int, int], last: bool = True) -> None:
        self.put(3, handle, count, *piece, last)

    def run(self, name: str, handle: int, piece: tuple[int, int], want: Want, sync: int = 0, last: bool = True) -> None:
        self.put(4, handle, *piece, sync, last)
        self.want(f"{name}, pieces {piece}", want, self.rooms[handle])

    def reset(self, handle: int) -> None:
        self.put(5, handle)

    def close(self, handle: int) -> None:
        self.put(6, handle)

    def whole(self, name: str, kind: int, data: bytes, room: int, want: Want, level: int | None = None, words: int = 0) -> None:
        self.put(7, kind, 0 if level is None else level + 1, words, room, data=data)
        room = 2 * len(data) + 1000 if room == BOUND else room
        self.peak = max(self.peak, self.used + room)
        self.want(f"{name}, one shot", want, room)

    def reserved(self, name: str, want: Want) -> None:
        self.put(9)
        self.want(f"{name}, reserved bytes", want, 0)

    def every_way(self, name: str, kind: int, data: bytes, room: int, want: Want, pieces=PIECES, level: int | None = None,
                  words: int = 0) -> None:
        """Streamed in pieces, each time after a reset, and in one shot."""
        if kind != LZ4_BLOCK:
            h = self.open(kind, data, room, level, words)
            for piece in pieces:
                self.run(name, h, piece, want)
                self.reset(h)
            self.close(h)
        self.whole(name, kind, data, room, want, level, words)

    def play(self, prefix: str, opts: tuple[str, ...], folder: Path) -> int:
        script = struct.pack("<2I", self.most + 1, self.peak + 1) + self.records
        results = [run(prefix, opt, folder, self.name.replace(" ", "_"), script) for opt in opts]
        assert all(r == results[0] for r in results), f"{self.name}: -O0 and -O2 differ"
        raw, at, wrong = results[0], 0, []
        self.reads = []
        for name, want in self.wants:
            status, err, broken, _, read, wrote, n = struct.unpack_from("<4B3I", raw, at)
            out = raw[at + 16 : at + 16 + n]
            at += 16 + n
            self.reads.append(read)
            why = []
            if broken:
                why.append(RULES[broken])
            if want.status not in (None, status) or ERRORS[err] != want.err:
                why.append(f"want {want.status}, {want.err}")
            if want.read not in (None, read) or want.wrote not in (None, wrote):
                why.append(f"want {want.read} read, {want.wrote} written")
            if want.out not in (None, out):
                why.append("other bytes than the reference")
            if why:
                wrong.append(f"{name}: status {status}, {ERRORS[err]}, {read} read, {wrote} written: {'; '.join(why)}")
            elif want.then:
                want.then(out)
        assert not wrong, f"{self.name}: {len(wrong)} of {len(self.wants)} results are wrong:\n  " + "\n  ".join(wrong[:8])
        assert at == len(raw), f"{self.name}: {len(raw) - at} bytes of results are left"
        return len(self.wants)


# ---- AT-CMP-19: PNG ----

ADAM7 = ((0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4), (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2))
CHANNELS = {0: (1, (1, 2, 4, 8, 16)), 2: (3, (8, 16)), 3: (1, (1, 2, 4, 8)), 4: (2, (8, 16)), 6: (4, (8, 16))}
# No reader can size or inflate these: chunks torn by added line feeds, impossible colour types and depths, no IDAT.
NO_IMAGE = {"xlfn0g04", "xc1n0g08", "xc9n2c08", "xd0n2c08", "xd3n2c08", "xd9n2c08", "xdtn0g01"}


def png_image(png: bytes) -> tuple[int, bytes] | None:
    """The filtered size that IHDR implies, and the IDAT stream. Signature and chunk CRCs are not looked at."""
    at, header, idat = 8, b"", b""
    while at + 12 <= len(png):
        n, kind = struct.unpack_from(">I4s", png, at)
        if at + 12 + n > len(png):
            return None
        body = png[at + 8 : at + 8 + n]
        header = body if kind == b"IHDR" else header
        idat += body if kind == b"IDAT" else b""
        at += 12 + n
    if len(header) != 13 or not idat:
        return None
    width, height, depth, colour, method, filters, interlace = struct.unpack(">2I5B", header)
    if not (width and height and method == filters == 0 and interlace < 2 and depth in CHANNELS.get(colour, (0, ()))[1]):
        return None
    size = 0
    for x, y, dx, dy in ADAM7 if interlace else ((0, 0, 1, 1),):
        columns, rows = (width - x + dx - 1) // dx, (height - y + dy - 1) // dy
        size += rows * (1 + (columns * depth * CHANNELS[colour][0] + 7) // 8) if columns else 0
    return size, idat


def png_scripts(archive: Path) -> tuple[Script, Script, int, int]:
    decode, encode, refused, count = Script("png decode"), Script("png encode"), set(), 0
    with tarfile.open(archive) as tar:
        files = {Path(m.name).stem: tar.extractfile(m).read() for m in tar if m.name.endswith(".png")}
    for index, (name, png) in enumerate(sorted(files.items())):
        image = png_image(png)
        if image is None:
            refused.add(name)
            continue
        size, idat = image
        data = zlib.decompress(idat)
        assert len(data) == size, f"{name}: IHDR says {size}, the stream holds {len(data)}"
        count += 1
        s = decode
        # As npkimg would: the declared size is the limit, and one window is all it pays for.
        s.session(cap=size, window=32 * KIB)
        s.every_way(name, ZLIB, idat, size, good(idat, data))
        # One byte less fails. One byte more ends with fewer bytes than declared.
        s.session(cap=size - 1, window=32 * KIB)
        s.every_way(f"{name}, declared too small", ZLIB, idat, size + 9, bad("ErrOutputLimitExceeded"))
        s.whole(f"{name}, short buffer", ZLIB, idat, size - 1, bad("ErrOutputLimitExceeded"))
        s.session(cap=size + 1, window=32 * KIB)
        s.every_way(f"{name}, declared too large", ZLIB, idat, size + 1, good(idat, data), pieces=((64 * KIB, 64 * KIB),))

        encode.session(window=32 * KIB)
        for level in (index % 10, (index + 5) % 10):
            keep = lambda out, name=name, level=level, data=data: encode.made.append((f"{name}, level {level}", ZLIB, out, data, b""))
            encode.every_way(f"{name}, level {level}", ZLIB, data, 2 * size + 1000, Want(read=size, then=keep), level=level,
                             pieces=((64 * KIB, 64 * KIB), (257, 4096), (1, 1)))
    assert refused == NO_IMAGE, f"files without an image: {sorted(refused)}"
    return decode, encode, count, len(refused)


# ---- AT-CMP-20: fonts ----

def font_streams(font: bytes) -> list[tuple[int, bytes, int]]:
    """The compressed streams of a WOFF or WOFF2 file, with the lengths it declares."""
    if font[:4] == b"wOF2":
        stream, total = woff2_stream(font)
        return [(BROTLI, stream, total)]
    assert font[:4] == b"wOFF"
    streams = []
    for i in range(struct.unpack_from(">H", font, 12)[0]):
        _, at, packed, size, _ = struct.unpack_from(">4s4I", font, 44 + 20 * i)
        if packed < size:       # as large as the original means stored
            streams.append((ZLIB, font[at : at + packed], size))
    return streams


def font_script(name: str, font: bytes) -> tuple[Script, int]:
    s, streams = Script(name), font_streams(font)
    assert streams, name
    largest = max(streams, key=lambda t: t[2])
    for i, (kind, stream, size) in enumerate(streams):
        data = unpack(kind, stream, size)
        assert data is not None and len(data) == size, f"{name}: stream {i} does not have the declared length"
        s.session(cap=size, window=16 * MIB)
        s.whole(f"stream {i}", kind, stream, size, good(stream, data))
        s.whole(f"stream {i}, short buffer", kind, stream, size - 1, bad("ErrOutputLimitExceeded"))
        if (kind, stream, size) == largest:
            h = s.open(kind, stream, size)
            s.run(f"stream {i}", h, (4096, 64 * KIB), good(stream, data))
    return s, len(streams)


# ---- Every codec through every entry point ----

def samples(rng: random.Random) -> list[tuple[str, bytes]]:
    text = (ROOT / "src/deflate/inflate.npk").read_bytes()
    mixed = b"".join(rng.choice((text[a : a + 900], rng.randbytes(300), bytes([rng.randrange(256)]) * 700))
                     for a in (rng.randrange(len(text) - 900) for _ in range(300)))
    return [("empty", b""), ("one byte", b"x"), ("text", text[:3000]), ("random", rng.randbytes(2500)), ("zeros", bytes(4000)),
            ("long text", text[:120_000]), ("mixed", mixed)]


@cache
def gif_streams() -> list[tuple[str, bytes, bytes]]:
    made = [(name, stream[:n], data) for name, stream, data, n, *_ in (*build_pillow_written_cases(), *build_handwritten_valid_cases())]
    return [m for m in made if len(m[2]) < 100_000]


def pool(rng: random.Random) -> list[tuple[str, int, bytes, bytes, bytes]]:
    """(name, kind, stream, data, dictionary) for every kind that has a decoder."""
    cases = [(name, GIF, stream, data, b"") for name, stream, data in gif_streams()]
    words = (ROOT / "src/deflate/inflate.npk").read_bytes()[1000:6000]
    for kind in LEVELS.keys() | {BROTLI}:
        for i, (name, data) in enumerate(samples(rng)):
            if kind == LZ4_BLOCK and not data:
                continue
            cases.append((name, kind, pack(kind, data, 1 + i % 9), data, b""))
        if kind in WITH_DICT:
            data = words[700:4000] + rng.randbytes(40)
            cases.append(("dictionary", kind, pack(kind, data, 6, words), data, words))
    # Members and frames one after the other are one stream. The later Zstd frames need larger windows.
    cases += [("two members", kind, pack(kind, b"one") + pack(kind, b"and two"), b"oneand two", b"") for kind in (GZIP, LZ4_FRAME)]
    grown = [words[:n] for n in (10, 0, 1500, 5000)]
    cases.append(("frames that grow", ZSTD, b"".join(pack(ZSTD, g) + b"\x50\x2a\x4d\x18\3\0\0\0abc" for g in grown), b"".join(grown), b""))
    return sorted(cases, key=lambda c: (c[1], c[0]))


# Not another member: the start of its magic number, and then the end or something else.
TAILS = {GZIP: (b"\x1f", b"\x1f?"), LZ4_FRAME: (b"\x04\x22\x4d", b"\x04\x22\x4d?"),
         ZSTD: (b"\x28\xb5\x2f", b"\x28\xb5\x2f?", b"\x50\x2a\x4d?")}


def decode_script(cases: list) -> Script:
    s = Script("decode")
    for name, kind, stream, data, words in cases:
        name = f"kind {kind}, {name}"
        s.session()
        d = s.words(kind, words) if words else 0
        s.every_way(name, kind, stream, len(data), good(stream, data), PIECES if len(data) < 5000 else LARGE, words=d)
        # A reset in the middle, then the whole stream.
        if kind != LZ4_BLOCK:
            h = s.open(kind, stream, len(data) + 1, words=d)
            s.steps(h, 3, (max(len(stream) // 5, 1), max(len(data) // 4, 1)))
            s.reset(h)
            s.run(f"{name}, after a reset in the middle", h, (4096, 4096), good(stream, data))
        for tail in (b"?" * 20, *TAILS.get(kind, ())) if kind != LZ4_BLOCK else ():
            s.every_way(f"{name}, then {tail!r}", kind, stream + tail, len(data) + 1, good(stream, data),
                        ((1, 64 * KIB), (64 * KIB, 64 * KIB)), words=d)
        if len(stream) > 3:
            s.every_way(f"{name}, cut", kind, stream[:-2], len(data) + 9, bad("ErrTruncatedInput"), LARGE, words=d)
            if kind != LZ4_BLOCK:
                h = s.open(kind, stream[:-2], len(data) + 9, words=d)
                s.run(f"{name}, more may come", h, (64 * KIB, 64 * KIB), Want(MORE_INPUT), last=False)
        if data:
            s.every_way(f"{name}, short buffer", kind, stream, len(data) - 1,
                        bad("ErrOutputLimitExceeded"), pieces=(), words=d)
            s.session(cap=len(data) - 1)
            d = s.words(kind, words) if words else 0
            s.every_way(f"{name}, limit", kind, stream, len(data) + 9, bad("ErrOutputLimitExceeded"), LARGE, words=d)
        # One shot reserves no window. A limit that is not 0 still judges the window that a stream declares.
        s.session(window=32 * KIB if words else 0)
        d = s.words(kind, words) if words else 0
        s.whole(f"{name}, no window", kind, stream, len(data), good(stream, data), words=d)
    return s


def limits_script() -> Script:
    s = Script("limits")
    zeros = bytes(300_000)
    for kind in (RAW, ZLIB, GZIP, BROTLI, ZSTD, LZ4_BLOCK, LZ4_FRAME):
        stream = pack(kind, zeros)
        s.session(ratio=20)
        s.every_way(f"kind {kind}, ratio", kind, stream, len(zeros), bad("ErrCompressionBombDetected"), LARGE)
        s.session(ticks=1)
        s.every_way(f"kind {kind}, one tick", kind, stream, len(zeros), bad("ErrTickBudgetExceeded"), LARGE)
        s.session(ticks=1000)
        s.whole(f"kind {kind}, ticks", kind, stream, len(zeros), bad("ErrTickBudgetExceeded"))
        if kind != LZ4_BLOCK:
            h = s.open(kind, stream, len(zeros))
            s.run(f"kind {kind}, ticks", h, (64 * KIB, 64 * KIB), bad("ErrTickBudgetExceeded"))
            # The budget is for one call, so small calls get through.
            s.reset(h)
            s.run(f"kind {kind}, small calls", h, (100, 100), good(stream, zeros))
    for kind in (GZIP, LZ4_FRAME, ZSTD):
        stream = pack(kind, b"one") + pack(kind, b"two")
        s.session(members=1)
        s.every_way(f"kind {kind}, members", kind, stream, 99, bad("ErrMemberLimitExceeded"), LARGE)
    # A preset dictionary that the stream names and the caller does not give.
    s.session()
    s.every_way("no dictionary", ZLIB, pack(ZLIB, b"abcdef", 6, b"abcdef"), 99, bad("ErrDictionaryRequired"), LARGE)
    return s


def encode_scripts(rng: random.Random) -> list[Script]:
    scripts = []
    words = (ROOT / "src/deflate/inflate.npk").read_bytes()[1000:6000]
    for kind, levels in LEVELS.items():
        for level in levels:
            s = Script(f"encode {kind} {level}")
            scripts.append(s)
            s.session()
            d = s.words(kind, words) if kind in WITH_DICT else 0
            for name, data in samples(rng):
                name = f"kind {kind}, level {level}, {name}"
                room = 2 * len(data) + 1000

                def keep(out: bytes, kind=kind, data=data, name=name, words=b"") -> None:
                    s.made.append((name, kind, out, data, words))

                s.every_way(name, kind, data, room, Want(read=len(data), then=keep), level=level,
                            pieces=((64 * KIB, 64 * KIB), (701, 97)) if len(data) > 5000 else ((64 * KIB, 64 * KIB), (1, 1)))
                if kind != LZ4_BLOCK:
                    h = s.open(kind, data, room, level)
                    s.steps(h, 2, (500, 10))
                    s.reset(h)
                    s.run(f"{name}, flushed", h, (4096, 4096), Want(read=len(data), then=keep), sync=max(len(data) // 5, 1))
                if len(data) == 2500:       # random, so it does not shrink
                    s.whole(f"{name}, short buffer", kind, data, 1000, bad("ErrOutputLimitExceeded"), level)
                    if kind != LZ4_BLOCK:
                        h = s.open(kind, data, 1000, level)
                        s.run(f"{name}, short buffer", h, (64 * KIB, 64 * KIB), Want(MORE_OUTPUT, wrote=1000))
                if d:
                    own = lambda out, keep=keep: keep(out, words=words)
                    s.every_way(f"{name}, dictionary", kind, data, room, Want(read=len(data), then=own), LARGE[1:], level, d)
    return scripts


def encode_limits_script(rng: random.Random) -> Script:
    s, data = Script("encode limits"), rng.randbytes(2500)
    for kind, levels in LEVELS.items():
        for level in levels:
            s.session(cap=1000)
            s.every_way(f"kind {kind}, level {level}, limit", kind, data, 5000, bad("ErrOutputLimitExceeded"), LARGE, level)
            s.session(ticks=1)
            s.every_way(f"kind {kind}, level {level}, one tick", kind, data, 5000, bad("ErrTickBudgetExceeded"), LARGE, level)
    return s


def back_script(maker: Script) -> Script:
    """What our encoders made, read by the reference and by our decoders."""
    s = Script(f"{maker.name} back")
    for name, kind, stream, data, words in maker.made:
        assert unpack(kind, stream, len(data) + 1, words) == data, f"{name}: the reference reads other bytes"
        s.session(cap=len(data))
        d = s.words(kind, words) if words else 0
        s.every_way(name, kind, stream, len(data), good(stream, data), LARGE[1:], words=d)
    return s


def window_script(cases: list) -> Script:
    """What each kind of stream reserves: nothing before its first step, and nothing after it is closed."""
    s = Script("windows")
    s.sizes = []
    chosen = {c[1]: c for c in cases if c[0] == "mixed" or c[1] == GIF}
    for kind in STREAMED:
        name, _, stream, data, _ = case = chosen[kind]
        s.session()
        h = s.open(kind, stream, len(data))
        s.reserved(f"kind {kind}, open", Want(read=0))
        s.run(f"kind {kind}, {name}", h, (64 * KIB, 64 * KIB), good(stream, data))
        s.sizes.append((case, len(s.wants)))
        s.reserved(f"kind {kind}, in use", Want())
        s.close(h)
        s.reserved(f"kind {kind}, closed", Want(read=0))
    return s


def quota_script(windows: Script) -> Script:
    """The same streams with a quota of just what they reserved, and with one byte less."""
    s = Script("quota")
    for (_, kind, stream, data, _), index in windows.sizes:
        size = windows.reads[index]
        assert (size == 0) == (kind == GIF) and size <= 16 * MIB, (kind, size)
        s.session(window=size)
        s.every_way(f"kind {kind}, {size} bytes", kind, stream, len(data), good(stream, data), LARGE)
        if size:
            s.session(window=size - 1)
            h = s.open(kind, stream, len(data))
            s.run(f"kind {kind}, under {size} bytes", h, (64 * KIB, 64 * KIB), bad("ErrWindowLimitExceeded", wrote=0))
            s.reserved(f"kind {kind}, refused", Want(read=0))
    return s


def crowd_script(index: int, cases: list) -> Script:
    """Up to 64 streams of all kinds, stepped, reset, finished and closed in any order."""
    s, rng = Script(f"crowd {index}"), random.Random(SEED + index)
    small = [c for c in cases if c[1] != LZ4_BLOCK and not c[4] and len(c[3]) < 20_000]
    s.session()
    live: dict[int, tuple] = {}
    free: list[int] = []
    opened = s.deepest = 0

    def finish(h: int) -> None:
        name, kind, level, given, want = live[h]
        s.run(f"stream {h}, kind {kind}, level {level}, {name}", h, (rng.choice((50, 999, 9999)), rng.choice((60, 999, 9999))), want)

    def close(h: int) -> None:
        s.close(h)
        del live[h]
        free.append(h)

    for turn in range(900):
        act = rng.random()
        if len(live) < 64 and act < (0.6 if turn < 400 else 0.15):
            name, kind, stream, data, _ = rng.choice(small)
            level = rng.choice(LEVELS[kind]) if kind in LEVELS and rng.random() < 0.5 else None
            if level is not None and kind == ZSTD:
                level = 1 + level % 3
            h = free.pop(rng.randrange(len(free))) if free else opened
            opened += h == opened
            if level is None:
                s.open(kind, stream, len(data) + 1, handle=h)
                live[h] = (name, kind, level, stream, good(stream, data))
            else:
                keep = lambda out, name=name, kind=kind, data=data: s.made.append((name, kind, out, data, b""))
                s.open(kind, data, 2 * len(data) + 1000, level, handle=h)
                live[h] = (name, kind, level, data, Want(read=len(data), then=keep))
        elif live and act < 0.85:
            s.deepest = max(s.deepest, len(live))
            s.steps(rng.choice(list(live)), rng.randrange(1, 4), (rng.randrange(1, 900), rng.randrange(1, 900)))
        elif live:
            h = rng.choice(list(live))
            if rng.random() < 0.4:
                s.reset(h)
            else:
                if rng.random() < 0.7:
                    finish(h)
                close(h)
    for h in rng.sample(list(live), len(live)):
        finish(h)
        close(h)
    s.reserved("all closed", Want(read=0))
    return s


def helper_script(rng: random.Random, made: list) -> Script:
    s = Script("helpers")
    # cmp_sniff: the marks, and the header check of RFC 1950 for every pair of bytes.
    heads = {0: [b"", b"\x78", b"\x1f\x8b", b"\x1f\x8b\x07", b"\x28\xb5\x2f", b"\x28\xb5\x2f\xfe", b"\x04\x22\x4d", b"PK\3\4"],
             1: [], 2: [b"\x1f\x8b\x08", b"\x1f\x8b\x08\0"], 3: [b"\x28\xb5\x2f\xfd"], 4: [b"\x04\x22\x4d\x18"]}
    for a in range(256):
        for b in range(256):
            heads[a & 15 == 8 and a >> 4 <= 7 and (a << 8 | b) % 31 == 0].append(bytes((a, b)))
    for _, kind, stream, _, _ in made:
        if kind in (ZLIB, GZIP, ZSTD, LZ4_FRAME):
            heads[{ZLIB: 1, GZIP: 2, ZSTD: 3, LZ4_FRAME: 4}[kind]].append(stream[:16])
    for answer, group in heads.items():
        for head in group:
            s.put(11, data=head)
            s.want(f"sniff {head.hex()}", Want(answer), 0)
    # cmp_encode_bound: room enough for data that cannot be compressed.
    for kind in LEVELS:
        for n in (0, 1, 2, 255, 5000, 65535, 65536, 65537, 200_000):
            for level in LEVELS[kind]:
                if n < 60_000 or level in (0, 1, 9):
                    s.session()
                    name = f"kind {kind}, level {level}, {n} random bytes"
                    s.whole(name, kind, rng.randbytes(n), BOUND, Want(read=n), level)
                    if kind in WITH_DICT:
                        s.whole(f"{name}, dictionary", kind, rng.randbytes(n), BOUND, Want(read=n), level, s.words(kind, rng.randbytes(500)))
    # tar_write_header against tarfile, for paths, links and numbers of every length.
    for i in range(3000):
        kind = rng.choice((0, 0, 1, 2))
        parts = [bytes(rng.choices(b"abcXYZ._- 09\xc3\xa9", k=min(rng.choice((1, 3, 12, 60, 99, 100, 101, 155, 156)), 200)))
                 for _ in range(rng.randrange(1, 6))]
        path = b"/".join(parts) + b"/" * (kind == 1)
        link = bytes(rng.choices(b"abc/.", k=rng.choice((1, 50, 99, 100, 101)))) if kind == 2 else b""
        size = rng.choice((0, 1, 511, 512, 5 * MIB, (1 << 33) - 1, 1 << 33)) if kind == 0 else 0
        mode, mtime = rng.choice((0o644, 0o755, 0, 0o7777)), rng.choice((0, 1, 1_000_000_000, (1 << 33) - 1, 1 << 33))
        add_header(s, kind, mode, mtime, size, path, link)
    for path in (b"a" * 100, b"a" * 101, b"a" * 155 + b"/" + b"b" * 100, b"a" * 156 + b"/" + b"b" * 99, b"a" * 155 + b"/" + b"b" * 101,
                 b"a/" + b"b" * 101, b"a" * 150 + b"/" + b"b" * 50 + b"/" + b"c" * 49):
        add_header(s, 0, 0o644, 7, 3, path, b"")
    # What tarfile would store as something else.
    for kind, size, path, link in ((0, 0, b"", b""), (0, 0, b"a\0b", b""), (2, 0, b"a", b""), (2, 0, b"a", b"b\0"), (0, 0, b"a", b"b"),
                                   (1, 1, b"a/", b""), (2, 1, b"a", b"b"), (0, 0, b"/" + b"a" * 100, b""), (0, 0, b"a" * 150 + b"/", b"")):
        s.put(10, kind, 0o644, 0, 0, size, 0, len(path), data=path + link)
        s.want(f"header for {kind} {path[:20]!r} {link!r} {size}", Want(read=0, out=b""), 0)
    return s


def add_header(s: Script, kind: int, mode: int, mtime: int, size: int, path: bytes, link: bytes) -> None:
    t = tarfile.TarInfo(path.decode("utf-8", "surrogateescape"))
    t.type, t.mode, t.mtime, t.size = (tarfile.REGTYPE, tarfile.DIRTYPE, tarfile.SYMTYPE)[kind], mode, mtime, size
    t.linkname = link.decode()
    try:
        header = t.tobuf(tarfile.USTAR_FORMAT, "utf-8", "surrogateescape")
    except ValueError:
        header = b""
    if header[:1] == b"\0":     # tarfile puts "long/" into the prefix whole and leaves the name empty; GNU tar and we do not
        header = b""
    s.put(10, kind, mode, mtime & 0xFFFFFFFF, mtime >> 32, size & 0xFFFFFFFF, size >> 32, len(path), data=path + link)
    s.want(f"header for {kind} {path!r} {link!r} {size} {mtime}", Want(read=len(header), wrote=-size % 512, out=header), 512)


# ---- The frozen signatures ----

def check_names(folder: Path) -> int:
    """Section 3.3 of the blueprint is what the source has, and all of it can be had from the facade."""
    text = (ROOT / "research/NPKCOMPRESS-MASTER-BLUEPRINT.md").read_text()
    text = "\n".join(re.findall(r"```nitpick\n(.*?)```", text.split("### 3.3 ", 1)[1].split("\n### ", 1)[0], re.S))
    text = re.sub(r"//.*", "", text)
    squeeze = lambda t: re.sub(r"\s+", " ", t.replace(" pure never", " never")).strip()
    signature = re.compile(r"pub func:(\w+)\s*=\s*([^;{]*?never fails)")
    source = {n: squeeze(t) for f in (ROOT / "src").rglob("*.npk") for n, t in signature.findall(f.read_text())}
    promised = {n: squeeze(t) for n, t in signature.findall(text)}
    assert len(promised) > 40
    for name, want in promised.items():
        assert source.get(name) == want, f"{name}: the blueprint has {want!r}, the source {source.get(name)!r}"
    names = set(promised) | {n for n in re.findall(r"\b[A-Z][A-Za-z0-9_]{3,}\b", " ".join(promised.values())) if n != "NIL"}
    names |= {"CmpStatus", "StepStatus", "CodecSniff", "TarKind", "NO_DICT", "NO_STREAM", "TAR_BLOCK_BYTES", "LZ4_DEC_WINDOW_BYTES",
              "LZ4_ENC_BLOCK_BYTES", "LZ4_ENC_STAGE_BYTES"}

    facade = f'"{ROOT}/src/api/npkcompress_api.npk"'
    failsafe = "func:failsafe" + (ROOT / "tests/wp24_api.npk").read_text().split("func:failsafe", 1)[1]

    def compiles(name: str, body: str) -> bool:
        page = folder / f"{name}.npk"
        page.write_text(f"mod:{name};\n{body}\nfunc:main = int32(cstring[]:argv) {{ exit 0i32; }};\n{failsafe}")
        return subprocess.run([ROOT / "scripts/build.sh", "-o", folder / name, "--ir-only", page], capture_output=True).returncode == 0

    wanted = lambda which: f"use {facade}.{{{', '.join(sorted(which))}}};"
    assert compiles("names", wanted(names)), "the facade does not have every name of section 3.3"
    assert not compiles("hidden", wanted(names | {"store_new"})), "the compiler accepts a name that the facade does not have"
    example = (ROOT / "README.md").read_text().split("```nitpick\n", 1)[1].split("```", 1)[0]
    example, n = re.subn(r'"[^"]*/npkcompress_api\.npk"', lambda _: facade, example)
    assert n == 1 and compiles("example", example), "the example in README.md does not compile"
    return len(promised)


# ---- The command line ----

def call(cli: str, *args: object, rc: int = 0, stdin: Path | None = None) -> subprocess.CompletedProcess:
    if stdin:   # through a pipe, so that a read gives less than was asked for
        feed = subprocess.Popen(["dd", f"if={stdin}", "bs=5000", "status=none"], stdout=subprocess.PIPE)
    p = subprocess.run([cli, *map(str, args)], capture_output=True, text=True, stdin=feed.stdout if stdin else subprocess.DEVNULL)
    assert p.returncode == rc, f"{Path(cli).name} {' '.join(map(str, args))[:200]}: exit {p.returncode}: {p.stderr}"
    assert (rc == 0) == (p.stderr == ""), p.stderr
    return p


CODECS = {"deflate": RAW, "zlib": ZLIB, "gzip": GZIP, "lzw-gif": GIF, "brotli": BROTLI, "zstd": ZSTD, "lz4": LZ4_FRAME}


def check_commands(cli: str, folder: Path) -> None:
    rng = random.Random(SEED)
    out, source, packed = folder / "out", folder / "source", folder / "packed"
    big = b"".join(data for _, data in samples(rng)) * 4       # more than one read
    for size, data in (("empty", b""), ("big", big)):
        source.write_bytes(data)
        for codec, kind in CODECS.items():
            stream = gif_streams()[3][1] if kind == GIF else pack(kind, data)
            text = gif_streams()[3][2] if kind == GIF else data
            packed.write_bytes(stream)
            call(cli, "decode", codec, packed, out)
            assert out.read_bytes() == text, f"decode {codec}, {size}"
            out.unlink()
            # Bytes after the end, a missing end, and nothing at all: an error, and no file.
            for broken in (stream + b"?", stream[:-1], b""):
                packed.write_bytes(broken)
                call(cli, "decode", codec, packed, out, rc=1)
                assert not out.exists(), f"decode {codec} leaves a file after an error"
            for level in LEVELS.get(kind, ()):
                call(cli, "encode", codec, level, source, out)
                assert unpack(kind, out.read_bytes(), len(data) + 1) == data, f"encode {codec} {level}, {size}"
                out.unlink()
        for codec, level in (("brotli", 1), ("lzw-gif", 1), ("zstd", 0), ("zstd", 10), ("zlib", 10), ("zlib", -1), ("zlib", "x"),
                             ("lz4", 1), ("no", 1)):
            call(cli, "encode", codec, level, source, out, rc=1)
            assert not out.exists()
    # A stream that ends with the first read, and what follows it in the next one.
    chunk = 256 * KIB
    data = rng.randbytes(chunk)
    stream = next(p for n in range(chunk - 100, chunk) if len(p := pack(RAW, data[:n], 0)) == chunk)
    packed.write_bytes(stream)
    call(cli, "decode", "deflate", packed, out)
    assert out.read_bytes() == zlib.decompress(stream, -15)
    out.unlink()
    packed.write_bytes(stream + b"?")
    call(cli, "decode", "deflate", packed, out, rc=1)
    assert not out.exists()

    call(cli, "encode", "gzip", 1, "/dev/stdin", out, stdin=source)
    assert unpack(GZIP, out.read_bytes(), len(big)) == big, "encode from a pipe"
    out.unlink()

    out.write_bytes(b"mine")
    call(cli, "encode", "zlib", 1, source, out, rc=1)
    call(cli, "tar-zst", 1, 0, folder, out, rc=1)
    assert out.read_bytes() == b"mine", "an output that exists has been touched"
    out.unlink()
    call(cli, "encode", "zlib", 1, folder / "missing", out, rc=1)
    call(cli, "encode", "zlib", 1, folder, out, rc=1)
    call(cli, "decode", "zlib", source, rc=1)
    call(cli, rc=1)
    assert not out.exists()

    packed.write_bytes(zlib.compress(big))
    size = str(len(big))
    row = call(cli, "bench", "codec", "zstd", 1, source).stdout.split("\n")
    assert [r.split()[0] for r in row if r] == ["encode", "decode"] and row[0].split()[1] == row[1].split()[2] == size, row
    row = call(cli, "bench", "decode", "zlib", packed, size).stdout.split()
    assert row[:3] == ["decode", str(packed.stat().st_size), size] and int(row[3]) > 0, row
    call(cli, "bench", "decode", "zlib", packed, len(big) + 1, rc=1)
    for name, value in (("crc32", zlib.crc32(big)), ("adler32", zlib.adler32(big))):
        row = call(cli, "bench", "checksum", name, source).stdout.split()
        assert row[1] == size and int(row[2]) == value, (row, value)


# ---- AT-CMP-24: archives ----

MTIME = 1_700_000_000


def make_tree(root: Path) -> Path:
    rng = random.Random(SEED)
    root.mkdir()
    long = root / ("d" * 70) / ("e" * 60)
    for folder in (root / "dir", root / "dir.d", long):
        folder.mkdir(parents=True)
    for name, size in (("empty", 0), ("one", 1), ("511", 511), ("512", 512), ("dir/five", 5 * MIB), ("dir/run.sh", 30), ("dir-x", 9),
                       ("Zeta", 5), ("\u00e9t\u00e9", 5), (".x", 1), ("...", 1), (".hidden", 1), ("x", 1),
                       ("run-u", 1), ("run-g", 1), ("run-o", 1)):
        (root / name).write_bytes(rng.randbytes(size) if size < MIB else (rng.randbytes(4000) + bytes(96)) * (size // 4096))
    (long / ("f" * 18)).write_bytes(b"a path of 150 bytes")
    assert len(str((long / ("f" * 18)).relative_to(root))) == 150
    (root / "link").symlink_to("dir/five")
    (root / "nowhere").symlink_to("not here")
    # Modes and times of the disk do not reach the archive, except whether a file can be run.
    (root / "dir/run.sh").chmod(0o711)
    for name, mode in (("run-u", 0o700), ("run-g", 0o610), ("run-o", 0o601)):
        (root / name).chmod(mode)
    (root / "one").chmod(0o600)
    (root / "dir").chmod(0o700)
    os.utime(root / "one", (5, 5))
    return root


def check_archives(clis: list[str], folder: Path) -> int:
    tree = make_tree(folder / "tree")
    archives = []
    for turn, cli in enumerate(clis * 2):
        path = folder / f"{turn}.tar.zst"
        call(cli, "tar-zst", 3, MTIME, tree, path)
        archives.append(path.read_bytes())
    assert len(set(archives)) == 1, "the archives differ between runs or builds"
    plain = folder / "a.tar"
    plain.write_bytes(subprocess.run(["zstd", "-dqc", folder / "0.tar.zst"], capture_output=True, check=True).stdout)

    want = {}
    for path in tree.rglob("*"):
        name = str(path.relative_to(tree))
        if path.is_symlink():
            want[name] = ("l", 0o755, 0, os.readlink(path))
        elif path.is_dir():
            want[name] = ("d", 0o755, 0, "")
        else:
            want[name] = ("-", 0o755 if path.stat().st_mode & 0o111 else 0o644, path.stat().st_size, "")

    # Python's reader, and the bytes that its writer would have made.
    with tarfile.open(plain) as tar:
        members = tar.getmembers()
        got = {m.name: ("l" if m.issym() else "d" if m.isdir() else "-", m.mode, m.size, m.linkname) for m in members}
        assert got == want and len(members) == len(want), "tarfile lists something else"
        assert all((m.mtime, m.uid, m.gid, m.uname, m.gname) == (MTIME, 0, 0, "", "") for m in members)
        stored = [m.name for m in members]
        assert stored == sorted(stored, key=os.fsencode), "the entries are not in the order of their bytes"
        again = io.BytesIO()
        with tarfile.open(fileobj=again, mode="w", format=tarfile.USTAR_FORMAT) as other:
            for m in members:
                other.addfile(m, tar.extractfile(m) if m.isfile() else None)
                if m.isfile():
                    assert tar.extractfile(m).read() == (tree / m.name).read_bytes(), m.name
    ours, theirs = plain.read_bytes(), again.getvalue()
    size = min(len(ours), len(theirs))
    assert ours[:size] == theirs[:size] and not any(ours[size:]) and not any(theirs[size:]), "not the bytes that tarfile writes"
    assert len(ours) % 512 == 0 and ours[-1024:] == bytes(1024), "the archive does not end with two empty blocks"

    # GNU tar.
    env = os.environ | {"TZ": "UTC", "LC_ALL": "C.UTF-8"}
    listing = subprocess.run(["tar", "--quoting-style=literal", "-tvf", plain], capture_output=True, text=True, check=True, env=env)
    assert listing.stderr == "", listing.stderr
    seen = {}
    for line in listing.stdout.splitlines():
        mode, owner, size, day, clock, name = line.split(None, 5)
        assert (owner, day, clock) == ("0/0", "2023-11-14", "22:13"), line
        name, _, link = name.partition(" -> ")
        bits = sum(1 << 8 - i for i, c in enumerate(mode[1:]) if c != "-")
        seen[name.rstrip("/")] = (mode[0], bits, int(size), link)
    assert seen == want, "tar lists something else"
    there = folder / "there"
    there.mkdir()
    subprocess.run(["tar", "-xf", plain, "-C", there], check=True)
    for path in tree.rglob("*"):
        copy = there / path.relative_to(tree)
        assert copy.is_symlink() == path.is_symlink() and copy.is_dir() == path.is_dir()
        assert not path.is_file() or copy.read_bytes() == path.read_bytes(), path

    # What cannot be stored: no archive at all.
    for i, spoil in enumerate((lambda t: (t / ("n" * 101)).write_bytes(b""), lambda t: os.mkfifo(t / "pipe"),
                               lambda t: (t / "l").symlink_to("x" * 101))):
        odd = folder / f"odd{i}"
        odd.mkdir()
        spoil(odd)
        call(clis[-1], "tar-zst", 3, MTIME, odd, folder / "odd.tar.zst", rc=1)
        assert not (folder / "odd.tar.zst").exists()
    bare = folder / "bare"
    bare.mkdir()
    call(clis[-1], "tar-zst", 3, MTIME, bare, folder / "bare.tar.zst")
    assert zstd.decompress((folder / "bare.tar.zst").read_bytes()) == bytes(1024)
    return len(want)


# ---- Corpora ----

def lock() -> list[tuple[str, str, Path]]:
    rows = [line.split() for line in (ROOT / "tests/corpora.lock").read_text().splitlines() if line and line[0] != "#"]
    return [(digest, url, CORPORA / place) for digest, url, place in rows]


def is_good(path: Path, digest: str) -> bool:
    return path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == digest


def fetch() -> None:
    def one(row: tuple[str, str, Path]) -> bool:
        digest, url, path = row
        if is_good(path, digest):
            return False
        with urllib.request.urlopen(url, timeout=60) as answer:
            data = answer.read()
        assert hashlib.sha256(data).hexdigest() == digest, f"{url}: other bytes than corpora.lock names"
        path.parent.mkdir(parents=True, exist_ok=True)
        part = path.with_name(path.name + ".part")
        part.write_bytes(data)
        os.replace(part, path)
        return True

    with ThreadPoolExecutor(6) as jobs:
        got = list(jobs.map(one, lock()))
    print(f"{sum(got)} files fetched, {len(got) - sum(got)} were there")


# ---- Main ----

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fetch", action="store_true", help="download what is missing from the corpora, and stop")
    if parser.parse_args().fetch:
        fetch()
        return
    build = ROOT / "scripts/build.sh"
    missing = {path for digest, _, path in lock() if not is_good(path, digest)}
    pngs = [p for _, _, p in lock() if p.parent.name == "pngsuite" and p not in missing]
    fonts = [p for _, _, p in lock() if p.parent.name == "fonts" and p not in missing]
    skipped = []
    if not pngs:
        skipped.append("AT-CMP-19 SKIPPED: PngSuite is not in the cache (--fetch gets it)")
    if len(fonts) < 50:
        skipped.append(f"AT-CMP-20 SKIPPED: only {len(fonts)} of the fonts are in the cache (--fetch gets them)")

    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(6) as jobs, ThreadPoolExecutor(1) as aside:
        folder = Path(tmp)
        for name in ("commands", "archives"):
            (folder / name).mkdir()
        api, cli = jobs.map(lambda f: subprocess.check_output([build, "-o", folder / f.stem, f], text=True).strip(),
                            (ROOT / "tests/wp24_api.npk", ROOT / "src/bin/npkcompress_cli.npk"))
        opts = ("O0", "O2")
        play = lambda s: s.play(api, opts, folder)
        nikos = aside.submit(subprocess.run, [ROOT / "scripts/verify_nikos.sh", f"{api}.ll"], check=True)
        units = [jobs.submit(subprocess.run, [f"{api}.{opt}"], check=True) for opt in opts]
        names = jobs.submit(check_names, folder)
        archives = jobs.submit(check_archives, [f"{cli}.{opt}" for opt in opts], folder / "archives")
        commands = jobs.submit(check_commands, f"{cli}.O2", folder / "commands")

        rng = random.Random(SEED)
        cases = pool(rng)
        crowds = [crowd_script(i, cases) for i in range(12)]
        encoders = encode_scripts(rng)
        makers = [*crowds, *encoders]
        windows = window_script(cases)
        plain = [decode_script(cases), limits_script(), encode_limits_script(rng)]
        if pngs:
            decode_png, encode_png, images, without = png_scripts(pngs[0])
            plain.append(decode_png)
            makers.append(encode_png)
        there_and_back = lambda s: play(s) + play(back_script(s))
        waiting = [jobs.submit(there_and_back, s) for s in makers] + [jobs.submit(play, s) for s in plain]
        waiting.append(jobs.submit(lambda: play(windows) + play(quota_script(windows))))
        typed = [font_script(p.name, p.read_bytes()) for p in fonts]
        waiting += [jobs.submit(play, s) for s, _ in typed]
        streams = sum(n for _, n in typed)
        results = sum(job.result() for job in waiting)
        results += play(helper_script(rng, [m for s in encoders for m in s.made]))
        for job in units:
            job.result()
        deepest = max(s.deepest for s in crowds)
        assert deepest == 64, f"at most {deepest} streams were open at once"
        signatures, entries = names.result(), archives.result()
        commands.result()
        nikos.result()

    for line in skipped:
        print(line)
    done = [g for g, ok in (("AT-CMP-19", pngs), ("AT-CMP-20", len(fonts) >= 50), ("AT-CMP-24", True)) if ok]
    print(f"{', '.join(done)} (WP-24) PASS: {results:,} results, the same at -O0 and -O2; "
          + (f"{images} PngSuite images, and {without} files that hold none; " if pngs else "")
          + f"{streams} streams of {len(fonts)} fonts; every codec in pieces, after a reset, at each limit, and among {deepest} open "
          f"streams; an archive of {entries} entries as tarfile writes it; {signatures} signatures of section 3.3; NIKOS gate passed. "
          f"References: zlib {zlib.ZLIB_RUNTIME_VERSION}, zstd {zstd.zstd_version}, brotli {brotli().version}, lz4 {lz4().version}")


if __name__ == "__main__":
    main()
