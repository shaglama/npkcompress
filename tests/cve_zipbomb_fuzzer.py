#!/usr/bin/env python3
"""WP-25: bombs, the reproducers of section 4 and mutated streams (AT-CMP-21).

Everything goes through the facade, with tests/wp25_fuzz.npk, whose every step checks
the rules in RULES. The mutated streams (100,000 per codec, from a fixed seed) are fed
one byte at a time and then in one shot, and zlib, libbrotlidec, libzstd and liblz4 say
which of them are valid and what they hold. The bombs are written here, their input is
a unit that repeats, and nothing holds their output. A trap would end the runner with
the exit code of its failsafe, and a block of wild memory that is left with code 83.

Each reproducer also goes to the reference, which must refuse it (or, for the encoder
class, get it right): an unfixed reference would make the comparisons worthless."""

import argparse
import compression.zstd as zstd
from concurrent.futures import ProcessPoolExecutor
import ctypes
from dataclasses import dataclass, field, replace
from functools import cache
import os
from pathlib import Path
import random
import resource
import struct
import subprocess
import tempfile
import zlib

import wp16_brotli_dec as wp16
import wp20_zstd_seq as wp20
import wp22_lz4_block as wp22
import wp23_lz4_frame as wp23
from wp07_inflate import BitPacker, build_edge_vectors
from wp08_deflate_enc import build_cve_2018_25032_reproducer
from wp11_lzw import build_error_cases
from wp19_zstd_dec import frame, raw_block, rle_block, skippable
from wp24_api import (BOUND, BROTLI, DONE, ERRORS, FAILED, GIF, GZIP, KIB, LZ4_BLOCK, LZ4_FRAME, MIB, RAW, WBITS, ZLIB, ZSTD,
                      Script, Want, brotli, gif_streams, lz4, pack, unpack)

SEED = 0x57503235
ROOT = Path(__file__).resolve().parents[1]
GIB = 1 << 30
NAMES = {RAW: "deflate", ZLIB: "zlib", GZIP: "gzip", GIF: "GIF LZW", BROTLI: "Brotli", ZSTD: "Zstd", LZ4_BLOCK: "LZ4 block",
         LZ4_FRAME: "LZ4 frame"}
RULES = ("", "counts more bytes than it was given", "the totals are not the sums", "status and error do not agree",
         "more output than max_output_bytes", "more reserved than max_window_bytes", "a step that does nothing",
         "the steps do not end", "the error does not stay", "a byte behind the output buffer has changed", "other bytes than the bomb holds")
CODES = {zlib.crc32(name.encode()): name for name in ERRORS}
assert len(CODES) == len(ERRORS)
NO_CAP = 1 << 62
ROOM = 64 * KIB             # max_output_bytes of the mutated streams
STEP_TICKS = 64 * KIB       # of one step: a byte in, 4 KiB out and the largest tables of a codec
OUTCOME = struct.Struct("<BBIqqI")


@dataclass
class Limits:
    out: int = ROOM
    window: int = 16 * MIB
    ratio: int = 0
    members: int = 1000
    header: int = 64 * KIB
    ticks: int = STEP_TICKS

    def pack(self) -> bytes:
        return struct.pack("<6q", self.out, self.window, self.ratio, self.members, self.header, self.ticks)


@dataclass(frozen=True)
class Outcome:
    status: int
    rule: int
    err: str
    read: int
    wrote: int
    crc: int

    def __str__(self) -> str:
        return f"status {self.status}, {self.err}, {self.read} read, {self.wrote} written, CRC {self.crc:08x}"


def outcome(raw: bytes, at: int) -> Outcome:
    status, rule, err, read, wrote, crc = OUTCOME.unpack_from(raw, at)
    return Outcome(status, rule, CODES[err], read, wrote, crc)


def play(exe: str, mode: str, cases: bytes, results: int, most: int, folder: Path, name: str, memory: int = 1 << 30) -> bytes:
    """Runs the cases in an address space of `memory` bytes and returns the results."""
    source, target = folder / f"{name}.in", folder / f"{name}.out"
    source.write_bytes(struct.pack("<2q", results + 1, most) + cases)
    code = subprocess.run([exe, mode, source, target], preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_AS, (memory, memory))).returncode
    assert code == 0, f"{name}: {exe} ended with {code}" + {83: ", wild memory is left", 92: f", {memory >> 20} MiB are not enough"}.get(code, "")
    raw = target.read_bytes()
    source.unlink()
    target.unlink()
    return raw


# ---- Mutated streams ----

@cache
def seeds(kind: int) -> list[bytes]:
    """Small valid streams with every feature of the format, most of them below 400 bytes."""
    rng = random.Random(SEED + kind)
    text = (ROOT / "src/deflate/inflate.npk").read_bytes()
    data = [b"", b"x", b"abcabcabcabcabcab" * 4, bytes(1000), text[:120], text[2000:2400], text[5000:6200], rng.randbytes(90),
            bytes(rng.choice(b"ab") for _ in range(500)), bytes(range(256)), b"".join(bytes([i]) * (i % 40) for i in range(60)),
            text[9000:9100] + bytes(300) + text[9000:9100]]
    made = [pack(kind, d, level) for d in data for level in (1, 5, 9) if d or kind != LZ4_BLOCK] if kind != GIF else []
    if kind == RAW:
        made += [stream for _, stream in build_edge_vectors() if len(stream) < 600]
    elif kind in WBITS:
        made += [pack(kind, a) + pack(kind, b) for a, b in zip(data, data[1:])]
    if kind == GZIP:
        for flags, extra in ((4, b"\x05\0extra"), (8, b"name\0"), (16, b"a comment\0"), (28, b"\x03\0abcn\0c\0")):
            head = struct.pack("<4BI2B", 31, 139, 8, flags, 0, 0, 255) + extra
            check = struct.pack("<4BI2B", 31, 139, 8, flags | 2, 0, 0, 255) + extra
            tail = pack(GZIP, data[4])[10:]
            made += [head + tail, check + struct.pack("<H", zlib.crc32(check) & 0xFFFF) + tail]
    elif kind == GIF:
        made = [stream for _, stream, pixels in gif_streams() if len(stream) < 1500] + [stream for _, stream, _ in build_error_cases()
                                                                                       if len(stream) < 1500]
    elif kind == BROTLI:
        made += [wp16.random_stream(rng, 0.0) for _ in range(300)]
    elif kind == ZSTD:
        made += [wp20.random_frame(rng, b"", 0.0) for _ in range(200)]
        made += [pack(ZSTD, data[3]) + skippable(b"abc") + pack(ZSTD, data[4])]
    elif kind == LZ4_FRAME:
        b = wp23.Builder(lz4())
        made += [stream for _, stream, _ in wp23.hand_made(b) if len(stream) < 1500]
        made += [lz4().stream(d, 4, flags, 100) for d in data for flags in range(0, 64, 4) if not flags & wp23.SIZE]
    return [m for m in made if m]


def mutate(rng: random.Random, kind: int) -> bytes:
    pool = seeds(kind)
    stream = rng.choice(pool)
    while len(stream) > 400 and rng.random() < 0.8:
        stream = rng.choice(pool)
    way = rng.random()
    if way < 0.05:
        stream = stream[: rng.randrange(len(stream) + 1)]
    elif way < 0.1:
        other = rng.choice(pool)
        stream = stream[: rng.randrange(len(stream) + 1)] + other[rng.randrange(len(other)):][:600]
    elif way < 0.13 and len(stream) > 4:
        a, n = rng.randrange(len(stream)), rng.randrange(1, 9)
        stream = stream[:a] + stream[a : a + n] * rng.choice((2, 3, 40)) + stream[a + n:]
    stream = wp16.damage(rng, stream)
    if kind == LZ4_FRAME and rng.random() < 0.6 and len(stream) > 7 and stream[:4] == b"\x04\x22\x4d\x18":
        # Otherwise most of them would fail at the checksum of the header.
        end = 6 + (8 if stream[4] & wp23.SIZE else 0) + (4 if stream[4] & wp23.DICT_ID else 0)
        if len(stream) > end:
            stream = stream[:end] + bytes([lz4().xxh32(stream[4:end]) >> 8 & 255]) + stream[end + 1:]
    return stream


def gif_model(stream: bytes, cap: int) -> tuple[str, int, bytes]:
    """GIF LZW after its specification, with this library's names for what is wrong: error, bytes read, output."""
    out = bytearray()
    if not stream:
        return "ErrTruncatedInput", 0, b""
    size = stream[0]
    if not 1 <= size <= 11:
        return "ErrInvalidHeader", 0, b""
    clear, at, acc, bits = 1 << size, 1, 0, 0
    left, seen = 0, False                   # bytes of this sub-block, any code
    table: list[bytes] = []
    width, before = size + 1, None

    def reset() -> None:
        nonlocal table, width, before
        table = [bytes([i & 255]) for i in range(clear)] + [b"", b""]
        width, before = size + 1, None

    reset()
    while True:
        while bits < width:
            if left == 0:
                if at == len(stream):
                    return "ErrTruncatedInput", at, bytes(out)
                left = stream[at]
                at += 1
                if left == 0:               # an end without the end code, unless a byte or everything is missing
                    return "Ok" if seen and bits < 8 else "ErrTruncatedInput", at, bytes(out)
                continue
            if at == len(stream):
                return "ErrTruncatedInput", at, bytes(out)
            acc |= stream[at] << bits
            bits, at, left = bits + 8, at + 1, left - 1
        code = acc & (1 << width) - 1
        acc, bits, seen = acc >> width, bits - width, True
        if code == clear:
            reset()
            continue
        if code == clear + 1:
            while True:                     # what follows in the sub-blocks is skipped
                if left > len(stream) - at:
                    return "ErrTruncatedInput", len(stream), bytes(out)
                at += left
                if at == len(stream):
                    return "ErrTruncatedInput", at, bytes(out)
                left = stream[at]
                at += 1
                if left == 0:
                    return "Ok", at, bytes(out)
        if before is None:
            if code >= clear:
                return "ErrLzwCodeOutOfRange", at, bytes(out)
            text = table[code]
        else:
            if code > len(table) or (code == len(table) and len(table) == 4096):
                return "ErrLzwCodeOutOfRange", at, bytes(out)
            text = table[code] if code < len(table) else before + before[:1]
            if len(table) < 4096:
                table.append(before + text[:1])
                if len(table) == 1 << width and width < 12:
                    width += 1
        if len(out) + len(text) > cap:
            return "ErrOutputLimitExceeded", at, bytes(out)
        out += text
        before = text


def zlib_says(kind: int, stream: bytes) -> tuple[int, bytes] | None:
    """Bytes read and output, None on an error or a cut. Gzip members one after the other are one stream."""
    out, at = b"", 0
    while True:
        z = zlib.decompressobj(WBITS[kind])
        try:
            out += z.decompress(stream[at:], ROOM + 1 - len(out)) if len(out) <= ROOM else b""
        except zlib.error:
            return None
        if len(out) > ROOM:
            return at, out
        if not z.eof:
            return None
        at = len(stream) - len(z.unused_data)
        if kind != GZIP or stream[at : at + 2] != b"\x1f\x8b":
            return at, out


def check(kind: int, stream: bytes, got: Outcome) -> str:
    """Compares a verdict on a mutated stream with the reference's. Returns what is wrong."""
    err, done = got.err, got.status == DONE
    if kind == GIF:
        want, read, out = gif_model(stream, ROOM)
        if (want, len(out), zlib.crc32(out)) != (err, got.wrote, got.crc) or (done and read != got.read):
            return f"the model says {want}, {read} read, {len(out)} written"
        return ""
    if kind in WBITS:
        theirs = zlib_says(kind, stream)
        if err in OUR_LIMITS:
            return "" if theirs is None or len(theirs[1]) > ROOM else "zlib stays within the limits"
        if done:
            return "" if theirs and theirs[0] == got.read and (len(theirs[1]), zlib.crc32(theirs[1])) == (got.wrote, got.crc) else "zlib differs"
        return "" if theirs is None else "zlib accepts"
    if done:
        head = stream[: got.read]
        if kind == BROTLI:
            views = [brotli().decode(head, ROOM)]
        elif kind == ZSTD:
            views = [wp20.oracle().one_shot(head, 1 << 18), wp20.oracle().streaming(head, 1 << 18)]
        else:
            views = [lz4().unpack(head, got.wrote + 64) if kind == LZ4_BLOCK else lz4().unframe(head, ROOM + (5 << 20))]
        if any(v is not None and (len(v), zlib.crc32(v)) == (got.wrote, got.crc) for v in views):
            return ""
    else:
        if kind == BROTLI:
            views = [brotli().decode(stream, 1 << 20)]
        elif kind == ZSTD:
            views = [wp20.oracle().one_shot(stream, 1 << 18), wp20.oracle().streaming(stream, 1 << 18)]
        else:
            views = [lz4().unpack(stream, ROOM) if kind == LZ4_BLOCK else lz4().unframe(stream, ROOM + (5 << 20))]
        if None in views:
            return ""
    # The references are more lenient, or stricter, in a few cases that the models of the other suites know.
    if kind == ZSTD:
        m = wp20.Model(stream, ROOM)
        good = (not m.codes and m.edge) if done else err in names(wp20, m.codes) and (m.lenient or err in OUR_LIMITS)
    elif kind == LZ4_FRAME:
        m = wp23.Model(stream, lz4().xxh32, ROOM, 1000)
        good = names(wp23, [m.error]) == {err} and (m.liblz4_refuses if done else m.liblz4_accepts or err in OUR_LIMITS)
    elif kind == LZ4_BLOCK:
        m = wp22.Model(stream, ROOM)
        good = names(wp22, [m.error]) == {err} and (not m.follows_end_rules if done else m.zero_offset or err in OUR_LIMITS)
    else:
        m = wp16.Model(stream, ROOM)
        good = not done and err == "ErrOutputLimitExceeded" and wp16.OUTPUT in m.codes
    return "" if good and (not done or (len(m.out), zlib.crc32(m.out)) == (got.wrote, got.crc)) else "the reference and the model differ"


def names(module, codes) -> set[str]:
    """The models of the other suites have numbers of their own for the errors."""
    return {name for constant, name in MODEL_ERRORS.items() if getattr(module, constant, None) in codes}


MODEL_ERRORS = {
    "OK": "Ok", "TRUNCATED": "ErrTruncatedInput", "OUTPUT": "ErrOutputLimitExceeded", "OFFSET": "ErrInvalidLz4Offset", "HEADER": "ErrInvalidHeader",
    "WINDOW": "ErrWindowLimitExceeded", "BLOCK_TYPE": "ErrInvalidBlockType", "BLOCK_SIZE": "ErrBlockSizeExceeded",
    "CONTENT_SIZE": "ErrContentSizeMismatch", "DICTIONARY": "ErrDictionaryRequired", "CHECKSUM": "ErrChecksumMismatch",
    "MEMBERS": "ErrMemberLimitExceeded", "BACKWARD": "ErrCorruptedBackwardBitstream", "OVERSUBSCRIBED": "ErrOversubscribedTree",
    "FSE_TABLE": "ErrInvalidFseTable", "UNSUPPORTED": "ErrUnsupportedCodec", "BEFORE_START": "ErrDistanceBeforeWindowStart",
    "REP_ZERO": "ErrZeroZstdRepeatOffset"}
OUR_LIMITS = {"ErrOutputLimitExceeded", "ErrWindowLimitExceeded", "ErrMemberLimitExceeded"}
LIMIT_ERRORS = {"out": "ErrOutputLimitExceeded", "window": "ErrWindowLimitExceeded", "ratio": "ErrCompressionBombDetected",
                "members": "ErrMemberLimitExceeded", "header": "ErrHeaderLimitExceeded", "ticks": "ErrTickBudgetExceeded"}


def tighter(rng: random.Random) -> tuple[str, Limits]:
    which = rng.choice(list(LIMIT_ERRORS))
    values = {"out": (0, 1, rng.randrange(2000)), "window": (0, 1, 1023, 1024, 32767, 32768, 65536), "ratio": (1, 3, 20),
              "members": (1, 2), "header": (0, 1, rng.randrange(30)), "ticks": (1, 2, 7, rng.randrange(3, 3000))}
    return which, Limits(**{which: rng.choice(values[which])})


def fuzz_codec(kind: int, part: int, count: int, prefix: str, folder: str) -> tuple[int, dict[str, int]]:
    """Streams one byte at a time under wide limits, and every fifth again under one tight limit, half of these in one piece."""
    rng = random.Random(f"{SEED} {kind} {part}")
    streams = [mutate(rng, kind) for _ in range(count)]
    per_stream = 1 if kind == LZ4_BLOCK else 2
    groups = [("", Limits(), range(i, min(i + 100, count))) for i in range(0, count, 100)]
    groups += [(*tighter(rng), range(i, min(i + 100, count), 5)) for i in range(0, count, 100)]
    cases, slow, slow_n, total = [], [], 0, 0
    for g, (which, lim, members) in enumerate(groups):
        body = [struct.pack("<2I", kind, len(members)), lim.pack(), struct.pack("<q", lim.ticks if lim.ticks != STEP_TICKS else 1 << 24)]
        for i in members:
            feed = 1 << 20 if which and i % 2 else 1
            body += (struct.pack("<3I", len(streams[i]), feed, (4096, 4096, 7, 1)[i % 4 if len(streams[i]) < 200 else 0]), streams[i])
        cases += body
        total += len(members)
        if g % 20 == 0:                 # -O0 is slow and only has to agree
            slow += body
            slow_n += len(members)
    where, name = Path(folder), f"{kind}.{part}"
    size = OUTCOME.size * per_stream
    raw = play(f"{prefix}.O2", "streams", b"".join(cases), total * size, ROOM + 1, where, f"{name}.O2")
    assert len(raw) == total * size, f"{NAMES[kind]}: {len(raw)} bytes of results for {total} streams: a closed stream keeps memory"
    small = play(f"{prefix}.O0", "streams", b"".join(slow), slow_n * size, ROOM + 1, where, f"{name}.O0")

    at, wrong, first, seen, small_at = 0, [], {}, {}, 0
    for g, (which, lim, members) in enumerate(groups):
        if g % 20 == 0:
            n = len(members) * size
            if raw[at : at + n] != small[small_at : small_at + n]:
                wrong.append(f"group {g}: -O0 and -O2 differ")
            small_at += n
        for i in members:
            views = [outcome(raw, at + OUTCOME.size * v) for v in range(per_stream)]
            at += size
            stream, one = streams[i], views[-1]
            why = [RULES[v.rule] for v in views if v.rule]
            if not which:
                first[i] = views
                seen[one.err] = seen.get(one.err, 0) + 1
                if per_stream == 2 and (views[0].status, views[0].err, views[0].wrote, views[0].crc) != (one.status, one.err, one.wrote, one.crc):
                    why.append(f"streamed: {views[0]}")
                elif per_stream == 2 and one.status == DONE and views[0].read != one.read:
                    why.append(f"streamed: {views[0]}")
                why.append(check(kind, stream, one))
            else:
                for v, wide in zip(views, first[i]):
                    # The limit may stop the stream earlier. Otherwise it changes nothing but how much of a bad stream is counted.
                    if v.err == LIMIT_ERRORS[which] and v.wrote <= wide.wrote:
                        seen[f"stopped by {which}"] = seen.get(f"stopped by {which}", 0) + 1
                    elif lim.window == 0 and wide.err == LIMIT_ERRORS["window"]:
                        pass        # for a one-shot call, which needs no window, 0 is no limit
                    elif v != (replace(wide, read=v.read) if v.status == FAILED else wide):
                        why.append(f"with {lim}: {v}, without: {wide}")
            why = [w for w in why if w]
            if why:
                wrong.append(f"stream {i} {stream.hex()[:400]}: {one}: {'; '.join(why)}")
    assert not wrong, f"{NAMES[kind]}, part {part}: {len(wrong)} streams are wrong:\n  " + "\n  ".join(wrong[:6])
    return total, seen


# ---- Bombs ----

@dataclass
class Bomb:
    name: str
    kind: int
    head: bytes
    size: int                       # of the whole output
    unit: bytes = b""
    times: int = 0
    tail: bytes = b""
    one_shot: bool = False
    window: int = 16 * MIB
    status: int = DONE
    err: str = "Ok"
    limits: dict = field(default_factory=dict)
    in_piece: int = 64 * KIB
    out_piece: int = 256 * KIB
    fill: int = 0
    needs: int = 64 * KIB           # its window

    def pack(self) -> bytes:
        lim = Limits(**{"out": NO_CAP, "window": self.window, "members": 1 << 40, "ticks": 0} | self.limits)
        return (struct.pack("<2I", self.kind, self.one_shot) + lim.pack()
                + struct.pack("<2qIq3I", self.in_piece, self.out_piece, self.fill, self.times, len(self.head), len(self.unit), len(self.tail))
                + self.head + self.unit + self.tail)

    @property
    def read(self) -> int:
        return len(self.head) + len(self.unit) * self.times + len(self.tail)


def crc_of_zeros(n: int) -> int:
    """CRC-32 of n zero bytes: the step for one zero byte is linear, so it can be squared."""
    def apply(matrix: list[int], v: int) -> int:
        r = 0
        for i in range(32):
            if v >> i & 1:
                r ^= matrix[i]
        return r

    table = [zlib.crc32(bytes([b])) ^ zlib.crc32(b"\0") for b in range(256)]
    step = [(table[(1 << i) & 255] ^ (1 << i) >> 8) & 0xFFFFFFFF for i in range(32)]
    v = 0xFFFFFFFF
    while n:
        if n & 1:
            v = apply(step, v)
        step = [apply(step, step[i]) for i in range(32)]
        n >>= 1
    return v ^ 0xFFFFFFFF


def deflate_run(size: int) -> tuple[bytes, bytes, int, bytes, int]:
    """Head, unit, times and tail of a DEFLATE block of zeros at 1032:1, and how many it holds: at least `size`."""
    bp = BitPacker().put(1, 1).put(2, 2).put(29, 5).put(0, 5).put(14, 4)    # last block, dynamic, 286 and 1 codes, 18 lengths
    # The code for the lengths: 18 has one bit, 1 and 2 have two.
    lengths = {18: 1, 1: 2, 2: 2}
    for symbol in (16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1):
        bp.put(lengths.get(symbol, 0), 3)
    one, two = (lambda: bp.put_msb(0b10, 2)), (lambda: bp.put_msb(0b11, 2))
    skip = lambda n: bp.put_msb(0, 1).put(n - 11, 7)                        # noqa: E731
    two()                       # literal 0
    skip(138), skip(117)
    two()                       # the end of the block
    skip(28)
    one()                       # length 258
    one()                       # distance 1
    bp.put_msb(0b10, 2)         # a zero. From here on `00` is 258 more of them.
    pad = -bp.bits % 8
    head = bp.finish()
    matches = -(-(size - 1) // 258)
    left = 2 * matches - pad
    unit = bytes(64 * KIB)
    times = left // (8 * len(unit))
    left -= times * 8 * len(unit)
    end = BitPacker()
    for _ in range(left // 8):
        end.put(0, 8)
    end.put(0, left % 8).put_msb(0b11, 2)
    return head, unit, times, end.finish(), 1 + 258 * matches


def gif_run(size: int) -> tuple[bytes, bytes, int, bytes, int]:
    """The same in GIF LZW. Each code is the one it defines, until the table is full. Code 4095 is then 3,839 zeros."""
    acc, bits = 256 | 0 << 9, 18            # clear, and the first zero
    for code in range(258, 4096):
        acc |= code << bits
        bits += max(9, code.bit_length())
    made = sum(range(1, 3840))
    # From here on all bits are ones, 170 codes in each sub-block.
    pad = -bits % 8
    data = (acc | (1 << pad) - 1 << bits).to_bytes((bits + pad) // 8, "little")
    head = b"\x08" + b"".join(bytes([len(data[i : i + 255])]) + data[i : i + 255] for i in range(0, len(data), 255))
    times = max(0, -(-(size - made) // (170 * 3839)))
    left = 12 - pad
    tail = ((1 << left) - 1 | 257 << left).to_bytes((left + 12 + 7) // 8, "little")
    return head, b"\xff" * 256, times, bytes([len(tail)]) + tail + b"\0", made + (170 * times + 1) * 3839


def lz4_run(size: int) -> bytes:
    """A block that is one literal and one match of itself, size bytes with the five literals at the end."""
    chain, last = divmod(size - 6 - 4 - 15, 255)
    return b"\x1f\0\1\0" + b"\xff" * chain + bytes([last]) + b"\x50" + bytes(5)


def brotli_run(times: int) -> tuple[bytes, bytes, bytes, int]:
    """Head, unit and tail of 16 MiB of zeros, a meta-block that libbrotlienc repeats, and the output of head and tail."""
    piece = bytes(16 * MIB)
    params = {1: 5, 2: 22}
    lengths = [brotli().encode([piece] * n + [b""], params) for n in (2, 3, 4)]
    head_tail, three, four = lengths
    unit_size = len(four) - len(three)
    same = next(i for i in range(len(head_tail)) if three[i : i + unit_size] == three[i + unit_size : i + 2 * unit_size] or i + 1 == len(head_tail))
    head, unit, tail = head_tail[:same], three[same : same + unit_size], head_tail[same:]
    assert head + unit * 2 + tail == four and brotli().decode(head + unit * 2 + tail, 65 * MIB) == bytes(64 * MIB)
    return head, unit, tail, 2 * len(piece)


def make_bombs() -> list[Bomb]:
    bombs = []
    head, zeros, times, tail, size = deflate_run(10 * GIB)
    small = deflate_run(1 << 20)
    assert zlib.decompress(small[0] + small[1] * small[2] + small[3], -15) == bytes(small[4])
    deflate = Bomb("deflate, 10 GiB of zeros at 1032:1", RAW, head, size, zeros, times, tail)
    adler = (size % 65521) << 16 | 1
    assert crc_of_zeros(123457) == zlib.crc32(bytes(123457))
    bombs += [deflate, Bomb("zlib, 10 GiB of zeros at 1032:1", ZLIB, b"\x78\xda" + head, size, zeros, times, tail + struct.pack(">I", adler)),
              Bomb("gzip, 10 GiB of zeros at 1032:1", GZIP, struct.pack("<4BI2B", 31, 139, 8, 0, 0, 0, 255) + head, size, zeros, times,
                   tail + struct.pack("<2I", crc_of_zeros(size), size & 0xFFFFFFFF))]
    head, again, times, tail, size = gif_run(1)
    assert gif_model(head + tail, 1 << 24) == ("Ok", len(head + tail), bytes(size))
    head, again, times, tail, size = gif_run(GIB)
    gif = Bomb("GIF LZW, 1 GiB of zeros", GIF, head, size, again, times, tail)
    head, again, tail, less = brotli_run(3)
    br = Bomb("Brotli, 10 GiB of zeros", BROTLI, head, less + 638 * 16 * MIB, again, 638, tail, needs=4 * MIB)
    run = rle_block(0, 128 * KIB)
    zs = Bomb("Zstd, 10 GiB in run-length blocks", ZSTD, frame(b"", window=0x68), 10 * GIB, run * 80, 1024, raw_block(b"", True), needs=8 * MIB)
    assert zstd.decompress(zs.head + run * 3 + zs.tail) == bytes(384 * KIB)
    block = lz4_run(4 * MIB)
    header = wp23.Builder(lz4()).header(wp23.INDEPENDENT, 7)
    l4 = Bomb("LZ4 frame of overlapping matches, 2 GiB", LZ4_FRAME, header, 2 * GIB, struct.pack("<I", len(block)) + block, 512, bytes(4))
    assert lz4().unframe(l4.head + l4.unit + l4.tail, 5 * MIB) == bytes(4 * MIB)
    block = lz4_run(256 * MIB)
    assert lz4().unpack(block[:4] + block[-7:], 1 << 12) is not None
    lb = Bomb("LZ4 block of overlapping matches, 256 MiB", LZ4_BLOCK, block, 256 * MIB, one_shot=True, out_piece=256 * MIB)
    bombs += [gif, br, zs, l4, lb]
    assert br.size / br.read > 10_000 and zs.size / zs.read > 10_000 and deflate.size / deflate.read > 1031.9

    # The same under each limit.
    stops = []
    for bomb in bombs:
        for which, value, wrote in (("out", 100 * MIB, 100 * MIB), ("ratio", 100, None), ("ticks", 1000, 0 if bomb.one_shot else None)):
            stops.append(Bomb(f"{bomb.name}, {which} {value}", bomb.kind, bomb.head, wrote if wrote is not None else bomb.size, bomb.unit, bomb.times,
                              bomb.tail, bomb.one_shot, bomb.window, FAILED, LIMIT_ERRORS[which], {which: value}, bomb.in_piece, bomb.out_piece, needs=bomb.needs))
    bombs += stops

    # Windows that are only declared.
    huge = frame(raw_block(b"x", True), window=0xF0)
    bombs += [Bomb("Zstd, a window of 1 TiB", ZSTD, huge, 0, status=FAILED, err="ErrWindowLimitExceeded", window=w) for w in (0, MIB, 1 << 39)]
    bombs += [Bomb("Zstd, a window of 1 TiB, one shot", ZSTD, huge, 0, status=FAILED, err="ErrWindowLimitExceeded", one_shot=True)]
    bombs += [Bomb("Zstd, a content of 1 TiB", ZSTD, frame(raw_block(b"x", True), window=0xF0, fcs=1 << 40, fcs_flag=3), 0, status=FAILED,
                   err="ErrWindowLimitExceeded")]
    # Members and blocks that hold nothing.
    empty = pack(GZIP, b"")
    many = {"window": 32 * KIB}
    bombs += [Bomb("gzip, 100,000 empty members", GZIP, b"", 0, empty * 100, 1000, **many),
              Bomb("gzip, 100,000 empty members, one shot", GZIP, empty * 100_000, 0, one_shot=True),
              Bomb("gzip, 100,000 empty members, 1,000 allowed", GZIP, b"", 0, empty * 100, 1000, status=FAILED,
                   err="ErrMemberLimitExceeded", limits={"members": 1000}, **many),
              Bomb("Zstd, 1,000,000 empty frames", ZSTD, b"", 0, frame(raw_block(b"", True), window=0) * 1000, 1000),
              Bomb("Zstd, 1,000,000 skippable frames, 1,000 allowed", ZSTD, b"", 0, skippable(b"") * 1000, 1000, status=FAILED,
                   err="ErrMemberLimitExceeded", limits={"members": 1000}),
              Bomb("LZ4 frame, 1,000,000 empty frames", LZ4_FRAME, b"", 0, lz4().frame(b"", 4, wp23.INDEPENDENT) * 1000, 1000),
              Bomb("deflate, 1,000,000 empty stored blocks", RAW, b"", 0, b"\0\0\0\xff\xff" * 1000, 1000, b"\1\0\0\xff\xff", **many)]
    # The case for ticks: each block builds its tables again to hold nothing.
    bp = BitPacker().put(0, 1)
    tables = deflate_run(1)[0]
    del bp
    first = int.from_bytes(tables, "little") & ~1      # not the last block
    bits = 17 + 54 + 2 + 8 + 8 + 2 + 8 + 2 + 2         # up to the first literal
    one = (first & (1 << bits) - 1) | 0b11 << bits     # and the end of the block instead
    eight = sum(one << (bits + 2) * i for i in range(8)).to_bytes(bits + 2, "little")
    assert zlib.decompress(eight * 5 + b"\1\0\0\xff\xff", -15) == b""
    bombs += [Bomb("deflate, 800,000 empty blocks with tables", RAW, b"", 0, eight * 100, 1000, b"\1\0\0\xff\xff", **many),
              Bomb("deflate, 800,000 empty blocks with tables, 100,000 ticks a step", RAW, b"", 0, eight * 100, 1000, b"\1\0\0\xff\xff",
                   status=FAILED, err="ErrTickBudgetExceeded", limits={"ticks": 100_000}, **many)]
    return bombs


def run_bomb(bomb: Bomb, exe: str, folder: str, index: int) -> int:
    """Checks one bomb, in little more memory than its input, its window and the output buffer. Returns that memory."""
    cases = bomb.pack()
    memory = 16 * MIB + 4 * len(cases) + 2 * bomb.needs + bomb.out_piece * 5 // 4
    try:
        raw = play(exe, "bombs", cases, OUTCOME.size + 16, 0, Path(folder), f"bomb{index}.{exe[-2:]}", memory)
    except AssertionError as error:
        raise AssertionError(f"{bomb.name}: {error}") from None
    got = outcome(raw, 0)
    peak, steps = struct.unpack_from("<2q", raw, OUTCOME.size)
    why = [RULES[got.rule]] if got.rule else []
    if (got.status, got.err) != (bomb.status, bomb.err):
        why.append(f"want status {bomb.status}, {bomb.err}")
    if bomb.status == DONE and (got.read, got.wrote) != (bomb.read, bomb.size):
        why.append(f"want {bomb.read} read, {bomb.size} written")
    if got.wrote > bomb.size:
        why.append(f"want at most {bomb.size} written")
    if peak > min(bomb.window, bomb.needs):
        why.append(f"{peak} bytes reserved, {bomb.needs} needed, {bomb.window} allowed")
    assert not why, f"{bomb.name}, {exe[-2:]}: {got}, {steps} steps: {'; '.join(why)}"
    return memory


# ---- The reproducers of section 4 ----

class ZStream(ctypes.Structure):
    _fields_ = [("next_in", ctypes.c_void_p), ("avail_in", ctypes.c_uint), ("total_in", ctypes.c_ulong), ("next_out", ctypes.c_void_p),
                ("avail_out", ctypes.c_uint), ("total_out", ctypes.c_ulong), ("msg", ctypes.c_char_p), ("state", ctypes.c_void_p),
                ("zalloc", ctypes.c_void_p), ("zfree", ctypes.c_void_p), ("opaque", ctypes.c_void_p), ("data_type", ctypes.c_int),
                ("adler", ctypes.c_ulong), ("reserved", ctypes.c_ulong)]


def zlib_header_overflow() -> None:
    """CVE-2022-37434: a gzip header whose extra field comes in two calls, with less room for it than it has."""
    class Header(ctypes.Structure):
        _fields_ = [("text", ctypes.c_int), ("time", ctypes.c_ulong), ("xflags", ctypes.c_int), ("os", ctypes.c_int), ("extra", ctypes.c_void_p),
                    ("extra_len", ctypes.c_uint), ("extra_max", ctypes.c_uint), ("name", ctypes.c_void_p), ("name_max", ctypes.c_uint),
                    ("comment", ctypes.c_void_p), ("comm_max", ctypes.c_uint), ("hcrc", ctypes.c_int), ("done", ctypes.c_int)]

    lib = ctypes.CDLL("libz.so.1")
    lib.zlibVersion.restype = ctypes.c_char_p
    z, head = ZStream(), Header()
    assert lib.inflateInit2_(ctypes.byref(z), 31, lib.zlibVersion(), ctypes.sizeof(z)) == 0
    room, out = ctypes.create_string_buffer(b"\xa5" * 4096, 4096), ctypes.create_string_buffer(64)
    head.extra, head.extra_max = ctypes.addressof(room) + 1024, 16
    assert lib.inflateGetHeader(ctypes.byref(z), ctypes.byref(head)) == 0
    for piece in (struct.pack("<4BI2BH", 31, 139, 8, 4, 0, 0, 255, 600) + b"E" * 100, b"E" * 200, b"E" * 300):
        data = ctypes.create_string_buffer(piece, len(piece))
        z.next_in, z.avail_in, z.next_out, z.avail_out = ctypes.addressof(data), len(piece), ctypes.addressof(out), 64
        lib.inflate(ctypes.byref(z), 0)
    lib.inflateEnd(ctypes.byref(z))
    assert room.raw == b"\xa5" * 1024 + b"E" * 16 + b"\xa5" * 3056, "this zlib has CVE-2022-37434"


def check_streams(exe: str, folder: Path, name: str, kind: int, lim: Limits, cases: list[tuple[bytes, int]]) -> list[list[Outcome]]:
    """(stream, input piece) one after the other on one handle, then each in one shot."""
    body = struct.pack("<2I", kind, len(cases)) + lim.pack() + struct.pack("<q", 0)
    body += b"".join(struct.pack("<3I", len(s), feed, 64 * KIB) + s for s, feed in cases)
    n = 1 if kind == LZ4_BLOCK else 2
    raw = play(exe, "streams", body, len(cases) * n * OUTCOME.size, max(lim.out + 1, 64 * KIB), folder, name)
    assert len(raw) == len(cases) * n * OUTCOME.size, f"{name}: a closed stream keeps memory"
    got = [[outcome(raw, (i * n + v) * OUTCOME.size) for v in range(n)] for i in range(len(cases))]
    for views in got:
        for v in views:
            assert not v.rule, f"{name}: {RULES[v.rule]}"
    return got


def check_reproducers(prefix: str, api: str, folder: Path) -> list[str]:
    exe, said = f"{prefix}.O2", []
    rng = random.Random(SEED)

    # CVE-2026-28920: a match reaches before the first byte. The window holds what the stream before it wrote, and
    # the output has to stop at the match, in the fast loop as well.
    secret, start = rng.randbytes(40_000), bytes(rng.randrange(144) for _ in range(500))
    leaks = {}
    bp = BitPacker().put(1, 1).put(1, 2)
    for byte in start:
        bp.put_msb(0x30 + byte, 8)
    bp.put_msb(1, 7).put_msb(18, 5).put(0, 8)           # 3 bytes from 513 bytes back
    for byte in start:
        bp.put_msb(0x30 + byte, 8)
    leaks[RAW] = bp.put(0, 7).finish()
    leaks[ZLIB] = b"\x78\x01" + leaks[RAW] + struct.pack(">I", zlib.adler32(start))
    leaks[GZIP] = struct.pack("<4BI2B", 31, 139, 8, 0, 0, 0, 255) + leaks[RAW] + bytes(8)
    q = wp20.Sequences()
    leaks[ZSTD] = frame(raw_block(start) + q.block(b"", [(0, 513 + 3, 30)]) + raw_block(b"", True), window=0x50)
    tail = b"\x50vwxyz"
    builder = wp23.Builder(lz4())
    leaks[LZ4_FRAME] = builder.frame(0, [(start, True), (b"\x04\x01\x02" + tail, False)])
    leaks[LZ4_BLOCK] = b"\xf4\xff\xe6" + start[:500] + b"\xf5\x01" + tail
    for kind, stream in leaks.items():
        full = pack(kind, secret)
        want = [Outcome(FAILED, 0, "ErrInvalidLz4Offset" if kind in (LZ4_BLOCK, LZ4_FRAME) else "ErrDistanceBeforeWindowStart", 0, 0, 0)]
        for v in ("O0", "O2"):
            got = check_streams(f"{prefix}.{v}", folder, f"leak {kind}", kind, Limits(out=MIB, ticks=0),
                                [(full, 65536), (stream, 1), (full, 65536), (stream, 65536), (full, 65536), (stream, 300)])
            for views in got[1::2]:
                for g in views:
                    assert (g.status, g.err) == (want[0].status, want[0].err), f"window leak, {NAMES[kind]}: {g}"
                    # Whole runs before the match may be held back, but nothing else may come out.
                    assert g.wrote <= 500 and zlib.crc32(start[: g.wrote]) == g.crc, f"window leak, {NAMES[kind]}: {g}"
        try:
            theirs = unpack(kind, stream, 4096)
        except (zlib.error, zstd.ZstdError):
            theirs = None
        assert theirs is None, f"this reference has the class of CVE-2026-28920: {NAMES[kind]}"
    said.append("CVE-2026-28920")

    # CVE-2026-111497: a block switch where there is one block type, for commands and for distances.
    for distances in (False, True):
        stream = wp16.reproducer(distances)
        verdicts = brotli().verdicts([stream[i : i + MIB] for i in range(0, len(stream), MIB)] + [bytes(9)] * 3)
        assert verdicts[-4:] == [0] * 4, f"this libbrotlidec has CVE-2026-111497: {verdicts[-5:]}"
        for one_shot in (False, True):
            run_bomb(Bomb(f"CVE-2026-111497, distances {distances}", BROTLI, stream + bytes(9), 0, one_shot=one_shot, status=FAILED,
                          err="ErrInvalidBlockType", in_piece=MIB), exe, str(folder), 1000 + 2 * distances + one_shot)
    said.append("CVE-2026-111497")

    # CVE-2022-37434: the extra field of a gzip header.
    zlib_header_overflow()
    body = pack(GZIP, b"payload")[10:]
    for n, room in ((65535, 65536), (65535, 65535), (65535, 100), (600, 601), (17, 16)):
        stream = struct.pack("<4BI2BH", 31, 139, 8, 4, 0, 0, 255, n) + b"E" * n + body
        for views in check_streams(exe, folder, "extra", GZIP, Limits(header=room), [(stream, 1), (stream, 65536)]):
            for g in views:
                fits = g.err == "Ok" and g.crc == zlib.crc32(b"payload")
                assert fits if room > n + 1 else g.err == "ErrHeaderLimitExceeded" if room < n else fits or g.err == "ErrHeaderLimitExceeded", (
                    f"CVE-2022-37434, {n} bytes of {room}: {g}")
    said.append("CVE-2022-37434")

    # CVE-2018-25032: distinct matches that fill the symbol buffer of an encoder.
    data = build_cve_2018_25032_reproducer()
    for level in range(1, 10):
        for memory in (1, 8, 9):
            for strategy in (zlib.Z_DEFAULT_STRATEGY, zlib.Z_FIXED):
                z = zlib.compressobj(level, zlib.DEFLATED, -15, memory, strategy)
                assert zlib.decompress(z.compress(data) + z.flush(), -15) == data, "this zlib has CVE-2018-25032"
    script = Script("symbol buffer")
    script.session()
    for kind in (*WBITS, ZSTD):
        def back(out: bytes, kind: int = kind) -> None:
            assert unpack(kind, out, len(data)) == data, f"CVE-2018-25032, {NAMES[kind]}: other bytes come back"
        for level in range(1, 10):
            script.whole(f"CVE-2018-25032, {NAMES[kind]} level {level}", kind, data, BOUND, Want(then=back), level)
    script.play(api, ("O2",), folder)
    said.append("CVE-2018-25032")

    # CVE-2021-3520: a length that does not fit in 31 bits.
    chain = b"\xff" * ((1 << 31) // 255 + 2)
    for name, stream in (("literals", b"\xf0" + chain + b"\0" + tail), ("match", b"\x1fA\1\0" + chain + b"\0" + tail)):
        assert lz4().unpack(stream, 1 << 20) is None, "this liblz4 has CVE-2021-3520"
        for out in (100, 1 << 20):
            run_bomb(Bomb(f"CVE-2021-3520, {name}", LZ4_BLOCK, stream, 0, one_shot=True, out_piece=out, status=FAILED,
                          err="ErrOutputLimitExceeded", fill=256), exe, str(folder), 1010)
    said.append("CVE-2021-3520")

    # RUSTSEC-2026-0344: one block below 128 KiB that holds gigabytes.
    huge = [(0, 4, 131_074)] * 20_000
    stream = frame(raw_block(b"x") + q.block(b"", huge, ("rle",) * 3) + raw_block(b"", True), window=0x70)
    assert len(stream) < 128 * KIB
    for v in (wp20.oracle().one_shot, wp20.oracle().streaming):
        assert v(stream, 1 << 24) is None, "this libzstd has the class of RUSTSEC-2026-0344"
    for one_shot in (False, True):
        run_bomb(Bomb("RUSTSEC-2026-0344", ZSTD, stream, 1 + 128 * KIB, one_shot=one_shot, status=FAILED, err="ErrBlockSizeExceeded",
                      fill=ord("x"), out_piece=MIB, needs=16 * MIB), exe, str(folder), 1020 + one_shot)
    said.append("RUSTSEC-2026-0344")
    return said


def build(name: str, folder: str) -> str:
    return subprocess.run([ROOT / "scripts/build.sh", "-o", folder, ROOT / "tests" / name], check=True, capture_output=True, text=True).stdout.strip()


def versions() -> str:
    return (f"zlib {zlib.ZLIB_RUNTIME_VERSION}, libbrotlidec {brotli().version}, libzstd {zstd.zstd_version}, liblz4 {lz4().version}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--count", type=int, default=100_000, help="mutated streams per codec")
    parser.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 1))
    parser.add_argument("--only", choices=("streams", "bombs", "cves"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="npkcompress-wp25-") as tmp, ProcessPoolExecutor(args.jobs) as pool:
        folder = Path(tmp)
        prefix, api = pool.map(build, ("wp25_fuzz.npk", "wp24_api.npk"), (tmp, tmp))
        done = []
        if args.only in (None, "bombs"):
            bombs = make_bombs()
            # -O0 takes too long for gigabytes, and the mutated streams compare the two builds.
            jobs = [pool.submit(run_bomb, bomb, f"{prefix}.O2", tmp, i) for i, bomb in enumerate(bombs)]
            jobs += [pool.submit(run_bomb, bomb, f"{prefix}.O0", tmp, i) for i, bomb in enumerate(bombs)
                     if bomb.status == FAILED and bomb.limits.get("out") is None]
            most = max(job.result() for job, bomb in zip(jobs, bombs) if bomb.kind != LZ4_BLOCK)
            done.append(f"{len(bombs)} bombs of up to 10 GiB ended as their limits say, each in at most {most // MIB} MiB")
            for job in jobs:
                job.result()
        if args.only in (None, "cves"):
            done.append(f"reproducers of {', '.join(check_reproducers(prefix, api, folder))} refused here and by the references")
        if args.only in (None, "streams"):
            parts = max(1, args.count // 12_500)
            jobs = [(kind, pool.submit(fuzz_codec, kind, part, args.count // parts, prefix, tmp)) for part in range(parts) for kind in NAMES]
            total, seen = 0, {kind: {} for kind in NAMES}
            for kind, job in jobs:
                n, counts = job.result()
                total += n
                for err, k in counts.items():
                    seen[kind][err] = seen[kind].get(err, 0) + k
            for kind, counts in seen.items():
                print(f"  {NAMES[kind]}: " + ", ".join(f"{err} {n:,}" for err, n in sorted(counts.items(), key=lambda c: -c[1])))
            done.append(f"{args.count:,} mutated streams per codec and {total - args.count * len(NAMES):,} more runs under tight limits: "
                        "no trap, no broken rule, the verdicts of the references")
    print(f"AT-CMP-21 {'PASS' if args.only is None and args.count >= 100_000 else 'part'} ({versions()}): " + "; ".join(done))


if __name__ == "__main__":
    main()
