#!/usr/bin/env python3
"""WP-23 (the Frame half of AT-CMP-18, and the LZ4 Frame row of AT-CMP-23).

Frames from C liblz4 in every combination of options decode to the input, whole, in
small pieces and in one shot. Our frames have to equal those of LZ4F_compressFrame,
and of LZ4F_compressUpdate/flush/End for the streaming encoder, byte for byte.
Damaged frames are judged by a decoder written here from the format description, which
predicts status, error, both counts and the output, and by liblz4. The two may differ
in four ways only: liblz4 refuses a block that breaks the encoder-side end rules, and
it accepts offset 0, a dictionary ID it cannot serve, and a stated content size of 0
that is not true.

--bench only times the codec.
"""

from concurrent.futures import ThreadPoolExecutor
import argparse
import ctypes
from ctypes import byref, c_char_p, c_int, c_size_t, c_uint, c_ulonglong, c_void_p
from pathlib import Path
import random
import struct
import subprocess
import tempfile
import time

from wp22_lz4_block import Lz4, make_inputs, run

DONE, FAILED, MORE_INPUT, MORE_OUTPUT = range(4)
(OK, TRUNCATED, OUTPUT, OFFSET, HEADER, BLOCK_SIZE, CONTENT_SIZE, CHECKSUM, DICTIONARY, MEMBERS,
 WINDOW, TICKS, BOMB, FLUSH) = range(14)
MAGIC, SKIPPABLE = 0x184D2204, 0x184D2A50
KIB64, KIB256 = 1 << 16, 1 << 18
LINKED, BLOCK_SUMS, SIZE, CONTENT_SUM, DICT_ID = 0, 16, 8, 4, 1
INDEPENDENT = 32
SEED = 0x4C5A3423
ROOM = 3 * KIB64 + 100     # the harness reserves the output cap of every case
ROOT = Path(__file__).resolve().parents[1]
CORPORA = Path.home() / ".cache/npkcompress/corpora"


class Info(ctypes.Structure):
    _fields_ = [("block_code", c_int), ("independent", c_int), ("content_sum", c_int), ("type", c_int),
                ("content_size", c_ulonglong), ("dict_id", c_uint), ("block_sums", c_int)]


class Prefs(ctypes.Structure):
    _fields_ = [("info", Info), ("level", c_int), ("auto_flush", c_uint), ("favor", c_uint), ("reserved", c_uint * 3)]


class Lz4Frame(Lz4):
    def __init__(self) -> None:
        super().__init__()
        lib = self.lib
        xxh = lib if hasattr(lib, "XXH32") else ctypes.CDLL("libxxhash.so.0")
        xxh.XXH32.restype = c_uint
        xxh.XXH32.argtypes = [c_char_p, c_size_t, c_uint]
        self._xxh32 = xxh.XXH32
        for name, *args in (
            ("compressFrameBound", c_size_t, c_void_p),
            ("compressFrame", c_void_p, c_size_t, c_void_p, c_size_t, c_void_p),
            ("createCompressionContext", c_void_p, c_uint), ("freeCompressionContext", c_void_p),
            ("compressBegin", c_void_p, c_void_p, c_size_t, c_void_p),
            ("compressUpdate", c_void_p, c_void_p, c_size_t, c_void_p, c_size_t, c_void_p),
            ("flush", c_void_p, c_void_p, c_size_t, c_void_p), ("compressEnd", c_void_p, c_void_p, c_size_t, c_void_p),
            ("createDecompressionContext", c_void_p, c_uint), ("freeDecompressionContext", c_void_p),
            ("decompress", c_void_p, c_void_p, c_void_p, c_void_p, c_void_p, c_void_p), ("isError", c_size_t),
        ):
            call = getattr(lib, f"LZ4F_{name}")
            call.argtypes, call.restype = args, c_size_t

    def xxh32(self, data: bytes) -> int:
        return self._xxh32(data, len(data), 0)

    @staticmethod
    def prefs(code: int, flags: int, level: int, size: int) -> Prefs:
        p = Prefs()
        p.info.block_code, p.level = code, level
        p.info.independent, p.info.block_sums, p.info.content_sum = (int(bool(flags & bit)) for bit in (32, 16, 4))
        p.info.content_size = size if flags & SIZE else 0
        return p

    def frame(self, data: bytes, code: int, flags: int, level: int = 0) -> bytes:
        p = self.prefs(code, flags, level, len(data))
        cap = self.lib.LZ4F_compressFrameBound(len(data), byref(p))
        out = ctypes.create_string_buffer(cap)
        n = self.lib.LZ4F_compressFrame(out, cap, data, len(data), byref(p))
        assert not self.lib.LZ4F_isError(n)
        return out.raw[:n]

    def stream(self, data: bytes, code: int, flags: int, sync: int = 0) -> bytes:
        """The streaming calls, with a flush after every `sync` bytes."""
        p = self.prefs(code, flags, 0, 0)
        ctx, parts = c_void_p(), []
        cap = len(data) + (1 << 20)
        out = ctypes.create_string_buffer(cap)
        assert not self.lib.LZ4F_createCompressionContext(byref(ctx), 100)

        def call(name: str, *args: object) -> None:
            n = getattr(self.lib, f"LZ4F_{name}")(ctx, out, cap, *args)
            assert not self.lib.LZ4F_isError(n), name
            parts.append(ctypes.string_at(out, n))

        call("compressBegin", byref(p))
        step = sync or max(len(data), 1)
        for at in range(0, len(data), step):
            piece = data[at:at + step]
            call("compressUpdate", piece, len(piece), None)
            if at + step < len(data):
                call("flush", None)
        call("compressEnd", None)
        self.lib.LZ4F_freeCompressionContext(ctx)
        return b"".join(parts)

    def unframe(self, data: bytes, room: int) -> bytes | None:
        """All frames of a stream, up to bytes that start no frame. None on an error or a cut."""
        ctx = c_void_p()
        assert not self.lib.LZ4F_createDecompressionContext(byref(ctx), 100)
        out, source = ctypes.create_string_buffer(max(room, 1)), ctypes.create_string_buffer(data, len(data) + 1)
        at = wrote = 0
        good = True
        while good and (at == 0 or starts_frame(data[at:at + 4])):
            hint = 1
            while hint:
                taken, made = c_size_t(len(data) - at), c_size_t(room - wrote)
                hint = self.lib.LZ4F_decompress(ctx, byref(out, wrote), byref(made), byref(source, at), byref(taken), None)
                at, wrote = at + taken.value, wrote + made.value
                if self.lib.LZ4F_isError(hint) or (hint and not taken.value and not made.value):
                    good = False
                    break
        self.lib.LZ4F_freeDecompressionContext(ctx)
        return ctypes.string_at(out, wrote) if good else None


def starts_frame(magic: bytes) -> bool:
    return len(magic) == 4 and (int.from_bytes(magic, "little") == MAGIC
                                or int.from_bytes(magic, "little") & ~15 == SKIPPABLE)


class Stop(Exception):
    pass


class Model:
    """The Frame format, one byte at a time, with this library's order of checks."""

    def __init__(self, data: bytes, xxh32, cap: int, members: int = 1 << 30) -> None:
        self.data, self.xxh32, self.cap = data, xxh32, cap
        self.out = bytearray()
        self.at = 0
        self.liblz4_refuses = self.liblz4_accepts = False   # allowed differences
        self.error = OK
        try:
            magic = self.take(4)
            while True:
                if not starts_frame(magic):
                    raise Stop(HEADER)
                if members == 0:
                    raise Stop(MEMBERS)
                members -= 1
                if int.from_bytes(magic, "little") == MAGIC:
                    self.frame()
                else:
                    self.take(self.number(4))
                magic = data[self.at:self.at + 4]
                if not starts_frame(magic):
                    break
                if members == 0:
                    raise Stop(MEMBERS)
                self.at += 4
        except Stop as stop:
            self.error = stop.args[0]

    def take(self, n: int) -> bytes:
        got = self.data[self.at:self.at + n]
        self.at += len(got)
        if len(got) < n:
            raise Stop(TRUNCATED)
        return got

    def number(self, n: int) -> int:
        return int.from_bytes(self.take(n), "little")

    def frame(self) -> None:
        flags, code = self.take(2)
        if flags & 0xC2 != 0x40 or code & 0x8F or code < 0x40:
            raise Stop(HEADER)
        fields = self.take((flags & SIZE) + 4 * (flags & DICT_ID))
        if self.take(1)[0] != self.xxh32(bytes((flags, code)) + fields) >> 8 & 255:
            raise Stop(CHECKSUM)
        self.block_max = 1 << (code >> 4) * 2 + 8
        self.size = int.from_bytes(fields[:8], "little") if flags & SIZE else None
        self.start = len(self.out)
        if self.size is not None and self.size > self.cap - self.start:
            raise Stop(OUTPUT)
        if flags & DICT_ID and any(fields[-4:]):
            self.liblz4_accepts = True
            raise Stop(DICTIONARY)
        while word := self.number(4):
            size = word & 0x7FFFFFFF
            if size > self.block_max:
                raise Stop(BLOCK_SIZE)
            self.block_start = len(self.out)
            self.floor = self.block_start if flags & INDEPENDENT else self.start
            first, self.end = self.at, self.at + size
            if word >> 31:
                self.literals(size)
            else:
                self.block()
            if flags & BLOCK_SUMS:
                stored = self.data[first:self.at]
                if self.number(4) != self.xxh32(stored):
                    raise Stop(CHECKSUM)
        if self.size is not None and self.size != len(self.out) - self.start:
            self.liblz4_accepts = self.size == 0
            raise Stop(CONTENT_SIZE)
        if flags & CONTENT_SUM and self.number(4) != self.xxh32(bytes(self.out[self.start:])):
            raise Stop(CHECKSUM)

    def room(self) -> tuple[int, int]:
        made = len(self.out)
        rooms = [(self.block_max - (made - self.block_start), BLOCK_SIZE)]
        if self.size is not None:
            rooms.append((self.size - (made - self.start), CONTENT_SIZE))
        rooms.append((self.cap - made, OUTPUT))
        return min(rooms, key=lambda room: room[0])

    def need(self, n: int) -> None:
        room, error = self.room()
        if n > room:
            if error == CONTENT_SIZE and self.size == 0:
                self.liblz4_accepts = True
            raise Stop(error)

    def literals(self, n: int) -> None:
        self.need(n)
        if n > self.end - self.at:
            raise Stop(HEADER)
        got = self.data[self.at:self.at + n]
        self.out += got
        self.take(n)

    def length(self, less: int) -> int:
        value = 15
        while True:
            if self.at == self.end:
                raise Stop(HEADER)
            if self.at == len(self.data):
                raise Stop(TRUNCATED)
            self.need(value + less)
            byte = self.take(1)[0]
            value += byte
            if byte != 255:
                self.need(value + less)
                return value

    def block(self) -> None:
        last_match = None
        while True:
            if self.at == self.end:
                raise Stop(HEADER)
            token = self.take(1)[0]
            literals = token >> 4
            self.literals(self.length(0) if literals == 15 else literals)
            if self.at == self.end:
                if last_match is not None and (literals < 5 or len(self.out) - last_match < 12):
                    self.liblz4_refuses = True
                return
            if self.end - self.at < 2:
                raise Stop(HEADER)
            offset = self.number(2)
            here = len(self.out)
            if offset == 0 or offset > here - self.floor:
                self.liblz4_accepts |= offset == 0
                raise Stop(OFFSET)
            match = token & 15
            match = (self.length(4) if match == 15 else match) + 4
            self.need(match)
            period = bytes(self.out[here - offset:here - offset + match])
            self.out += (period * (match // len(period) + 1))[:match]
            last_match = here


class Suite:
    def __init__(self) -> None:
        self.cases: list[tuple] = []

    def add(self, name: str, data: bytes, want: object, cap: int, kind: int = 0, shapes: int = 0, window: int = 0, ratio: int = 0,
            members: int = 1 << 20, ticks: int = 0, sync: int = 0) -> None:
        self.cases.append((name, data, want, struct.pack(
            "<9I", kind, shapes, cap, window, ratio, members, ticks, sync, len(data))))

    def pack(self) -> bytes:
        parts = [struct.pack("<I", len(self.cases))]
        for _, data, _, record in self.cases:
            parts += (record, data)
        return b"".join(parts)

    def check(self, raw: bytes) -> None:
        """`want` is (status, error, total_in or None, total_out or None, output or None)."""
        at = 0
        for name, data, want, _ in self.cases:
            status, error, held, _, read, wrote = struct.unpack_from("<BBBBII", raw, at)
            out = raw[at + 12:at + 12 + wrote]
            at += 12 + wrote
            got = (status, error, read, wrote, out)
            assert all(w is None or w == g for w, g in zip(want, got, strict=True)), (
                f"{name} {data[:48].hex()}: got {got[:4]}, expected {want[:4]}"
                f"{'' if want[4] in (None, out) else ', and other bytes'}")
            assert held == 1, f"{name} {data[:48].hex()}: check {held} failed (0 rules, 2-6 chunk shape, 7 one shot)"
        assert at == len(raw)


FINISH, BYTES, SMALL, PAGES, WINDOWS, DRIPS, ONE_SHOT = (1 << i for i in range(7))
MIDDLE = FINISH | SMALL | PAGES | WINDOWS | DRIPS | ONE_SHOT
LARGE = FINISH | PAGES | WINDOWS | DRIPS | ONE_SHOT


def done(data: bytes, out: bytes) -> tuple:
    return DONE, OK, len(data), len(out), out


def shapes_for(data: bytes) -> int:
    return MIDDLE | BYTES if len(data) <= 5000 else MIDDLE if len(data) <= KIB256 else LARGE


def add_decodes(s: Suite, lz4: Lz4Frame, inputs: list[tuple[str, bytes]]) -> None:
    """Every input with rotating options, and a few with all 128 combinations."""
    combos = [(code, flags, level) for code in (4, 5, 6, 7) for level in (0, 9)
              for flags in (a | b | c | d for a in (0, 32) for b in (0, 16) for c in (0, 8) for d in (0, 4))]
    for i, (name, data) in enumerate(inputs):
        every = name in ("prose 200000", "page 0", "random 300000", "text 77", "zeros 5000")
        for code, flags, level in combos if every else [combos[(i * 37 + k * 51) % 128] for k in range(3)]:
            frame = lz4.frame(data, code, flags, level)
            s.add(f"{name} (code {code}, flags {flags}, level {level})", frame, done(frame, data), len(data),
                  shapes=shapes_for(data))


def add_encodes(s: Suite, lz4: Lz4Frame, inputs: list[tuple[str, bytes]]) -> int:
    """Ours must equal the reference with independent blocks and a content checksum."""
    count = 0
    for name, data in inputs:
        want = lz4.frame(data, 5, INDEPENDENT | CONTENT_SUM | SIZE)
        assert lz4.unframe(want, len(data) + 64) == data
        bound = len(data) + (len(data) // KIB256 + 1) * 4 + 23
        s.add(f"encode {name}", data, (DONE, OK, len(data), len(want), want), bound, kind=1)
        s.add(f"encode {name} into its exact size", data, (DONE, OK, len(data), len(want), want), len(want), kind=1)
        s.add(f"encode {name}, one byte short", data, (FAILED, OUTPUT, None, None, None), len(want) - 1, kind=1)
        want = lz4.stream(data, 5, INDEPENDENT | CONTENT_SUM)
        s.add(f"stream {name}", data, (DONE, OK, len(data), len(want), want), len(want), kind=2,
              shapes=shapes_for(data) & ~ONE_SHOT)
        count += 2
        for sync in (1, 100, KIB64, KIB256, KIB256 + 1):
            if len(data) / 700 < sync < len(data) and len(data) < 1 << 21:
                want = lz4.stream(data, 5, INDEPENDENT | CONTENT_SUM, sync)
                s.add(f"stream {name}, SyncFlush every {sync}", data, (DONE, OK, len(data), len(want), want), len(want), kind=2,
                      sync=sync, shapes=shapes_for(data) & ~ONE_SHOT)
                count += 1
    return count


class Builder:
    """Frames with any content and correct checksums, so that damage gets past them."""

    def __init__(self, lz4: Lz4Frame) -> None:
        self.lz4 = lz4

    def header(self, flags: int, code: int = 4, size: int = 0, dict_id: int = 0) -> bytes:
        fields = bytes((flags | 0x40, code << 4))
        fields += struct.pack("<Q", size) if flags & SIZE else b""
        fields += struct.pack("<I", dict_id) if flags & DICT_ID else b""
        return struct.pack("<I", MAGIC) + fields + bytes([self.lz4.xxh32(fields) >> 8 & 255])

    def block(self, flags: int, data: bytes, stored: bool = False) -> bytes:
        out = struct.pack("<I", len(data) | stored << 31) + data
        return out + (struct.pack("<I", self.lz4.xxh32(data)) if flags & BLOCK_SUMS else b"")

    def frame(self, flags: int, blocks: list[tuple[bytes, bool]], content: bytes = b"", code: int = 4,
              size: int | None = None, dict_id: int = 0) -> bytes:
        return (self.header(flags, code, len(content) if size is None else size, dict_id)
                + b"".join(self.block(flags, data, stored) for data, stored in blocks) + bytes(4)
                + (struct.pack("<I", self.lz4.xxh32(content)) if flags & CONTENT_SUM else b""))


def hand_made(b: Builder) -> list[tuple[str, bytes, dict]]:
    lits = b"\x50vwxyz"
    ab, tail = (b"abcdefgh", True), (b"\x14i\x08\x00" + lits, False)
    text = b"abcdefgh" + b"i" + b"bcdefghi" + b"vwxyz"
    skip = struct.pack("<II", SKIPPABLE + 7, 5) + b"12345"
    empty, plain = b.frame(0, []), b.frame(CONTENT_SUM, [ab, tail], text)
    big = bytes(KIB64)
    cases = [
        ("empty frame", empty), ("empty frame with everything", b.frame(28, [])),
        ("linked", plain), ("the same blocks independent", b.frame(INDEPENDENT, [ab, tail], text)),
        ("empty stored block", b.frame(BLOCK_SUMS | CONTENT_SUM, [ab, (b"", True), tail], text)),
        ("a block that decodes to nothing", b.frame(4, [ab, (b"\0", False), tail], text)),
        ("size", b.frame(SIZE, [ab, tail], text)), ("size too small", b.frame(SIZE, [ab, tail], text, size=21)),
        ("size too small for a stored block", b.frame(SIZE, [ab, tail], text, size=7)),
        ("size too large", b.frame(SIZE, [ab, tail], text, size=23)),
        ("size 0 that is not true", b.frame(SIZE, [ab, tail], text, size=0)),
        ("size of 2^63", b.frame(SIZE, [ab], size=1 << 63)), ("size of 2^64 - 1", b.frame(SIZE, [ab], size=(1 << 64) - 1)),
        ("dictionary", b.frame(DICT_ID, [ab, tail], text, dict_id=9)),
        ("dictionary and size", b.frame(DICT_ID | SIZE, [ab, tail], text, dict_id=1 << 31)),
        ("dictionary 0", b.frame(DICT_ID | SIZE, [ab, tail], text)),
        ("two frames", plain + plain), ("a match into the frame before", plain + b.frame(0, [tail])),
        ("skippable first", skip + plain), ("skippable between", plain + skip + skip + plain), ("only skippable", skip),
        ("empty skippable", struct.pack("<II", SKIPPABLE, 0) + plain),
        ("skippable cut", skip[:-1]), ("skippable of 4 GiB", struct.pack("<II", SKIPPABLE + 15, 0xFFFFFFFF) + b"xx"),
        ("legacy magic", struct.pack("<I", 0x184C2102) + bytes(9)), ("zstd magic", struct.pack("<I", 0xFD2FB528) + bytes(9)),
        ("block of 64 KiB", b.frame(4, [(big, True)], big)),
        ("stored block past 64 KiB", b.frame(0, [(big + b"x", True)])),
        ("compressed block past 64 KiB", b.frame(0, [(big + b"x", False)])),
        ("block that decodes to 64 KiB", b.frame(0, [(b"\x1fA\1\0" + b"\xff" * 256 + b"\xe7\x50vwxyz", False)])),
        ("block that decodes past 64 KiB", b.frame(0, [(b"\x1fA\1\0" + b"\xff" * 256 + b"\xe8\x50vwxyz", False)])),
        ("literal chain past the block", b.frame(0, [(b"\xf0" + b"\xff" * 300, False)])),
        ("match chain past the block", b.frame(0, [(b"\x1fA\1\0" + b"\xff" * 300, False)])),
        ("offset 0", b.frame(0, [ab, (b"\x14i\0\0" + lits, False)])),
        ("ends after a match", b.frame(0, [ab, (b"\x14i\x08\0", False)])),
        ("ends inside an offset", b.frame(0, [ab, (b"\x14i\x08", False)])),
        ("ends inside literals", b.frame(0, [ab, (b"\x90i", False)])),
        ("ends inside a literal length", b.frame(0, [(b"\xf0\xff\xff", False)])),
        ("ends inside a match length", b.frame(0, [(b"\x1fA\1\0\xff", False)])),
        ("no tail", b.frame(0, [ab, (b"\x14i\x08\0\x10j", False)])),
    ]
    # An offset of 65,535 is the largest, and reaches the first byte of the 65,535 before it.
    for back, name in ((KIB64 - 1, "furthest match"), (KIB64 - 2, "match one past the history")):
        cases.append((name, b.frame(0, [((bytes(range(251)) * 262)[:back], True), (b"\x04\xff\xff" + lits, False)])))
    for flags in (0x02, 0x80, 0xC0, 0x00):
        damaged = bytearray(empty)
        damaged[4] = flags if flags != 0x02 else 0x42
        damaged[6] = b.lz4.xxh32(bytes(damaged[4:6])) >> 8 & 255
        cases.append((f"flags {damaged[4]:#x}", bytes(damaged)))
    for code in (0x00, 0x30, 0x41, 0x48, 0xC0):
        damaged = bytearray(empty)
        damaged[5] = code
        damaged[6] = b.lz4.xxh32(bytes(damaged[4:6])) >> 8 & 255
        cases.append((f"block descriptor {code:#x}", bytes(damaged)))
    out = [(name, frame, {}) for name, frame in cases]
    out += [(f"{name}, then bytes that are no frame", frame + extra, {}) for name, frame in (("linked", plain), ("skippable", skip))
            for extra in (b"\0", b"\4", b"\4\x22\x4d", b"\4\x22\x4d\x19", b"\x5f\x2a\x4d", b"garbage")]
    out += [(f"linked, room for {cap}", plain, {"cap": cap}) for cap in range(len(text) + 1)]
    out += [("two frames, one member", plain + plain, {"members": 1}), ("skippable, one member", skip + plain, {"members": 1}),
            ("two frames, two members", plain + plain, {"members": 2})]
    return out


def add_damage(s: Suite, lz4: Lz4Frame, inputs: list[tuple[str, bytes]], rng: random.Random, count: int) -> dict[str, int]:
    n = dict.fromkeys(("accepted", "rejected", "refused by liblz4", "accepted by liblz4"), 0)
    b = Builder(lz4)

    def judge(name: str, data: bytes, cap: int = ROOM, members: int = 1 << 20) -> None:
        model = Model(data, lz4.xxh32, cap, members)
        good = model.error == OK
        n["accepted" if good else "rejected"] += 1
        s.add(name, data, (DONE if good else FAILED, model.error, model.at, len(model.out), bytes(model.out)),
              cap, shapes=MIDDLE | BYTES, members=members)
        # Limits are ours alone. Room to spare, so liblz4 cannot refuse a block for the space at its end.
        if model.error in (OUTPUT, MEMBERS):
            return
        theirs = lz4.unframe(data, len(model.out) + (5 << 20))
        if good and theirs is None:
            assert model.liblz4_refuses, f"{name}: liblz4 refuses {data[:60].hex()}"
            n["refused by liblz4"] += 1
        elif good:
            assert theirs == model.out, f"{name}: liblz4 decodes {data[:60].hex()} to other bytes"
        elif theirs is not None:
            assert model.liblz4_accepts, f"{name}: liblz4 accepts {data[:60].hex()}"
            n["accepted by liblz4"] += 1

    for name, frame, limits in hand_made(b):
        judge(name, frame, **limits)
    small = [(name, data) for name, data in inputs if 60 <= len(data) <= 3000]
    # Every cut of a frame with all fields, and of two frames.
    whole = lz4.frame(b"the quick brown fox, the quick brown dog, the quick brown cat", 4, 0x1C)
    for frame in (whole, whole + struct.pack("<II", SKIPPABLE, 3) + b"abc" + whole):
        for cut in range(len(frame)):
            judge(f"cut at {cut}", frame[:cut])
    for i in range(count):
        # Linked blocks of a few dozen bytes: flushing cuts them short.
        name, data = rng.choice(small)
        flags = rng.choice((0, INDEPENDENT)) | rng.choice((0, BLOCK_SUMS)) | rng.choice((0, CONTENT_SUM))
        frame = lz4.stream(data, 4, flags, rng.randrange(20, 700))
        if rng.random() < 0.25:
            # Checksums stay as they are.
            bad = bytearray(frame)
            for _ in range(rng.choice((1, 1, 2))):
                bad[rng.randrange(len(bad))] ^= 1 << rng.randrange(8)
            judge(f"flipped bit {i} of {name}", bytes(bad), rng.choice((len(data), 1 << 13)))
            continue
        blocks, at = [], 7
        while word := int.from_bytes(frame[at:at + 4], "little"):
            size = word & 0x7FFFFFFF
            blocks.append([bytearray(frame[at + 4:at + 4 + size]), bool(word >> 31)])
            at += 4 + size + (4 if flags & BLOCK_SUMS else 0)
        for _ in range(rng.choice((1, 1, 2, 4))):
            block, action = rng.choice(blocks), rng.random()
            spot = rng.randrange(len(block[0])) if block[0] else 0
            if not block[0] or action < 0.1:
                blocks.insert(rng.randrange(len(blocks) + 1), [bytearray(block[0]), rng.random() < 0.3])
            elif action < 0.55:
                block[0][spot] ^= 1 << rng.randrange(8)
            elif action < 0.8:
                block[0][spot] = rng.choice((0, 1, 0x0F, 0xF0, 0xFF, rng.randrange(256)))
            elif action < 0.9:
                del block[0][spot]
            else:
                block[0].insert(spot, rng.randrange(256))
        made = b.frame(flags & ~CONTENT_SUM, [(bytes(data), stored) for data, stored in blocks])
        judge(f"mutation {i} of {name}", made, rng.choice((len(data), 1 << 13, 1 << 13)))
    return n


def add_limits(s: Suite, lz4: Lz4Frame) -> None:
    size = 1 << 20
    zeros = lz4.frame(bytes(size), 4, 0)
    work = len(zeros) + size
    most = FINISH | SMALL | PAGES | WINDOWS | DRIPS
    whole = done(zeros, bytes(size))
    s.add("window cap below 64 KiB", zeros, (FAILED, WINDOW, 0, 0, b""), size, window=KIB64 - 1, shapes=FINISH | WINDOWS)
    s.add("window cap of 64 KiB", zeros, whole, size, window=KIB64, shapes=MIDDLE)
    # 1 MiB of zeros in about 4 KiB: more than 200:1, once past the first 64 KiB.
    s.add("ratio 100", zeros, (FAILED, BOMB, None, None, None), size, ratio=100, shapes=FINISH)
    for shape in (SMALL, PAGES, WINDOWS, DRIPS):
        s.add("ratio 100 in pieces", zeros, (FAILED, BOMB, None, None, None), size, ratio=100, shapes=FINISH | shape)
    s.add("ratio 300", zeros, whole, size, ratio=300, shapes=MIDDLE)
    s.add("ratio 2^32 - 1", zeros, whole, size, ratio=(1 << 32) - 1, shapes=MIDDLE)
    s.add("exactly enough ticks", zeros, whole, size, ticks=work, shapes=MIDDLE)
    s.add("one tick short", zeros, (FAILED, TICKS, None, None, None), size, ticks=work - 1, shapes=FINISH | ONE_SHOT)
    s.add("without Finish", zeros[:-4], (MORE_INPUT, OK, len(zeros) - 4, size, bytes(size)), size, shapes=most - FINISH)
    s.add("ended, without Finish", zeros, (MORE_INPUT, OK, len(zeros), size, bytes(size)), size, shapes=most - FINISH)
    for kind in (1, 2):
        s.add("encoder: ticks", bytes(1000), (FAILED, TICKS, None, None, None), 2000, kind=kind, ticks=1000)
        s.add("encoder: enough ticks", bytes(1000), (DONE, OK, 1000, None, None), 2000, kind=kind, ticks=2000)


def bench(prefix: str, folder: Path, lz4: Lz4Frame) -> tuple[str, float]:
    """MB/s of decoded data on Silesia files, best of 3, one thread: ours, the ratio, and the lowest gated ratio."""
    data = b"".join((CORPORA / "silesia" / name).read_bytes()[:4 << 20] for name in ("dickens", "mozilla", "nci", "samba"))
    flags = INDEPENDENT | CONTENT_SUM | SIZE
    plain, summed, packed = lz4.frame(data, 7, 0), lz4.frame(data, 5, flags), ctypes.create_string_buffer(len(data) + 9999)
    out, prefs = ctypes.create_string_buffer(len(data)), lz4.prefs(5, flags, 0, len(data))

    def reference(frame: bytes) -> None:
        ctx = c_void_p()
        lz4.lib.LZ4F_createDecompressionContext(byref(ctx), 100)
        made, taken = c_size_t(len(data)), c_size_t(len(frame))
        assert lz4.lib.LZ4F_decompress(ctx, out, byref(made), frame, byref(taken), None) == 0
        lz4.lib.LZ4F_freeDecompressionContext(ctx)

    def best(call) -> float:
        times = []
        for _ in range(3):
            start = time.perf_counter()
            call()
            times.append(time.perf_counter() - start)
        return min(times)

    rows, lowest = [], 9.0
    for name, mode, source, call, gated in (
        ("decode", 1, plain, lambda: reference(plain), True),
        ("decode with checksum", 1, summed, lambda: reference(summed), True),
        ("decode in 64 KiB steps", 2, summed, None, False),
        ("encode", 0, data, lambda: lz4.lib.LZ4F_compressFrame(packed, len(packed), data, len(data), byref(prefs)), False),
    ):
        file, times = folder / "bench", []
        for rounds in (0, 16):
            file.write_bytes(struct.pack("<III", mode, rounds, len(data)) + source)
            times.append(best(lambda: subprocess.run([f"{prefix}.O2", file], check=True)))
        ours = 16 * len(data) / 1e6 / (times[1] - times[0])
        row = f"{name} {ours:,.0f} MB/s"
        if call:
            theirs = len(data) / 1e6 / best(call)
            row += f" ({ours / theirs:.2f}x liblz4's {theirs:,.0f})"
            if gated:
                lowest = min(lowest, ours / theirs)
        rows.append(row)
    return ", ".join(rows), lowest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bench", action="store_true", help="only time the codec")
    args = parser.parse_args()
    lz4 = Lz4Frame()
    scripts = ROOT / "scripts"
    source = Path(__file__).resolve().with_suffix(".npk")
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        prefix = subprocess.check_output([scripts / "build.sh", "-o", tmp, source], text=True).strip()
        # Timed first, while nothing else runs.
        rows, lowest = bench(prefix, folder, lz4)
        assert lowest >= 0.25, f"below the 0.25x floor: {rows}"
        if args.bench:
            print(f"LZ4 Frame, liblz4 {lz4.version}: {rows}")
            return

        rng = random.Random(SEED)
        inputs = [("nothing", b"")] + make_inputs(rng)
        inputs += [(f"text {n}", inputs[-4][1][:n]) for n in (KIB256 - 1, KIB256, KIB256 + 1, 2 * KIB256)]
        suites = {name: Suite() for name in ("decode", "encode", "damage")}
        with ThreadPoolExecutor() as pool:
            nikos = pool.submit(subprocess.run, [scripts / "verify_nikos.sh", f"{prefix}.ll"], check=True)
            add_decodes(suites["decode"], lz4, inputs)
            encoded = add_encodes(suites["encode"], lz4, inputs)
            n = add_damage(suites["damage"], lz4, inputs, rng, 12_000)
            add_limits(suites["damage"], lz4)
            jobs = {(name, level): pool.submit(run, prefix, level, folder, name, suite.pack())
                    for name, suite in suites.items() for level in ("O0", "O2")}
            for name, suite in suites.items():
                result = jobs[name, "O2"].result()
                suite.check(result)
                assert jobs[name, "O0"].result() == result, f"{name}: -O0 and -O2 differ"
            nikos.result()

    print(
        f"WP-23 PASS against liblz4 {lz4.version}: {len(suites['decode'].cases):,} reference frames of {len(inputs)} "
        f"inputs from 0 B to 16 MiB decoded whole, in pieces and in one shot; {encoded:,} frames encoded byte for byte "
        f"as by LZ4F; {n['accepted'] + n['rejected']:,} hand-made, cut and mutated frames as the format model predicts "
        f"({n['accepted']:,} accepted, {n['refused by liblz4']} of them refused by liblz4 for its end rules; "
        f"{n['rejected']:,} rejected, {n['accepted by liblz4']} of them accepted by liblz4); -O0 == -O2; "
        f"NIKOS gate passed; {rows}")


if __name__ == "__main__":
    main()
