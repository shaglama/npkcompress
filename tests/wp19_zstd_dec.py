#!/usr/bin/env python3
"""WP-19 (AT-CMP-15 & the frame/block half of AT-CMP-16): RFC 8878 frame and
skippable headers, window cap, Block_Maximum_Size on compressed and decompressed
sizes (RUSTSEC-2026-0344), Raw/RLE blocks and all four literals sections, content
size, checksum and dictionary ID checks.

Every stream runs whole, in 1/1, 7/5, 4096/1000 and 65536/65536 byte chunks (two
of those with a window that grows on demand) and one-shot, at -O0 and -O2, and is
compared with C libzstd. Sequences belong to WP-20 and its test, so frames that
libzstd wrote are reduced to their literals sections here.
"""

from concurrent.futures import ThreadPoolExecutor
import ctypes
from pathlib import Path
import random
import struct
import subprocess
import tempfile

from wp05_xxhash import load_xxhash_oracle
from wp18_fse_huf import LibZstdOracle, load_corpora

DONE, NEEDS_INPUT, HAS_OUTPUT, FAILED = range(4)
(OK, HEADER, WINDOW, OUTPUT, BLOCK_TYPE, BLOCK_SIZE, TRUNCATED, CONTENT_SIZE, DICTIONARY,
 CHECKSUM, MEMBERS, TICKS, BOMB, BACKWARD, OVERSUBSCRIBED, FSE_TABLE, UNSUPPORTED, BEFORE_START, REP_ZERO) = range(19)

FINISH, C1, C7, C4096, C65536, ONESHOT = 1, 2, 4, 8, 16, 32
ALL = FINISH | C1 | C7 | C4096 | C65536 | ONESHOT
BIG = ALL & ~C1  # byte-at-a-time is slow at -O0 on large output

MAGIC = b"\x28\xb5\x2f\xfd"
MAX_BLOCK = 131072
MIB16 = 1 << 24
SEED = 0x5A535444


class StreamBuffer(ctypes.Structure):
    _fields_ = [("ptr", ctypes.c_void_p), ("size", ctypes.c_size_t), ("pos", ctypes.c_size_t)]


class Oracle(LibZstdOracle):
    """Adds libzstd's streaming decoder, which holds every block to
    Block_Maximum_Size. ZSTD_decompress lets an oversized RLE block through."""

    def __init__(self) -> None:
        super().__init__()
        self.lib.ZSTD_createDStream.restype = ctypes.c_void_p
        self.lib.ZSTD_freeDStream.argtypes = [ctypes.c_void_p]
        self.lib.ZSTD_decompressStream.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(StreamBuffer), ctypes.POINTER(StreamBuffer)]
        self.lib.ZSTD_decompressStream.restype = ctypes.c_size_t
        self.lib.ZSTD_DCtx_loadDictionary.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
        self.lib.ZSTD_DCtx_loadDictionary.restype = ctypes.c_size_t
        self.lib.ZSTD_decompress_usingDict.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_char_p, ctypes.c_size_t]
        self.lib.ZSTD_decompress_usingDict.restype = ctypes.c_size_t
        _, _, self._xxh64 = load_xxhash_oracle()

    def checksum(self, data: bytes) -> bytes:
        raw = bytearray(data) or bytearray(1)
        return struct.pack("<I", self._xxh64(raw, 0, len(data), 0) & 0xFFFFFFFF)

    def one_shot(self, stream: bytes, cap: int, dictionary: bytes = b"") -> bytes | None:
        handle = self.lib.ZSTD_createDStream()
        try:
            dst = ctypes.create_string_buffer(max(cap, 1))
            n = self.lib.ZSTD_decompress_usingDict(
                handle, dst, cap, stream, len(stream), dictionary, len(dictionary))
            return None if self.lib.ZSTD_isError(n) else dst.raw[:n]
        finally:
            self.lib.ZSTD_freeDStream(handle)

    def streaming(self, stream: bytes, cap: int, dictionary: bytes = b"") -> bytes | None:
        """None if libzstd rejects the stream or it stops inside a frame."""
        handle = self.lib.ZSTD_createDStream()
        try:
            if dictionary:
                assert not self.lib.ZSTD_isError(self.lib.ZSTD_DCtx_loadDictionary(handle, dictionary, len(dictionary)))
            src = ctypes.create_string_buffer(stream, max(len(stream), 1))
            room = 4093  # small, so libzstd cannot take its one-shot shortcut
            dst = ctypes.create_string_buffer(room)
            feed = StreamBuffer(ctypes.addressof(src), len(stream), 0)
            out = bytearray()
            rc = 1
            while True:
                sink = StreamBuffer(ctypes.addressof(dst), room, 0)
                before = feed.pos
                rc = self.lib.ZSTD_decompressStream(handle, ctypes.byref(sink), ctypes.byref(feed))
                if self.lib.ZSTD_isError(rc) or len(out) > cap:
                    return None
                out += dst.raw[: sink.pos]
                if feed.pos == len(stream) and sink.pos < room and (rc == 0 or feed.pos == before):
                    return bytes(out) if rc == 0 else None
        finally:
            self.lib.ZSTD_freeDStream(handle)


def block(last: bool, kind: int, size: int, body: bytes = b"") -> bytes:
    return (int(last) | (kind << 1) | (size << 3)).to_bytes(3, "little") + body


def raw_block(data: bytes, last: bool = False) -> bytes:
    return block(last, 0, len(data), data)


def rle_block(value: int, size: int, last: bool = False) -> bytes:
    return block(last, 1, size, bytes([value]))


def comp_block(body: bytes, last: bool = False) -> bytes:
    return block(last, 2, len(body), body)


def plain_literals(kind: int, regen: int, body: bytes, form: int) -> bytes:
    """Raw (0) or RLE (1) literals section with Size_Format `form` (0..3)."""
    if form in (0, 2):
        assert regen < 32
        head = (kind | ((form & 1) << 2) | (regen << 3)).to_bytes(1, "little")
        if form == 2:
            # Size_Format 10 is the same one-bit form: bit 3 belongs to the size.
            assert regen & 1
    else:
        head = (kind | (form << 2) | (regen << 4)).to_bytes(2 if form == 1 else 3, "little")
    return head + body


def frame(blocks: bytes, *, window: int | None = 0x38, fcs: int | None = None, fcs_flag: int | None = None,
          did: int = 0, did_flag: int = 0, checksum: bytes | None = None, descriptor_or: int = 0) -> bytes:
    """window None: single segment. fcs_flag picks the size field's width."""
    single = window is None
    if fcs is None:
        flag, field = 0, b""
        assert not single
    else:
        flag = fcs_flag if fcs_flag is not None else (0 if single and fcs < 256 else 2)
        width = 1 if flag == 0 else 1 << flag
        field = (fcs - (256 if flag == 1 else 0)).to_bytes(width, "little")
        assert flag or single
    head = (flag << 6) | (int(single) << 5) | (int(checksum is not None) << 2) | did_flag | descriptor_or
    out = MAGIC + bytes([head])
    if not single:
        out += bytes([window])
    out += did.to_bytes((0, 1, 2, 4)[did_flag], "little") + field
    return out + blocks + (checksum or b"")


def skippable(body: bytes, low: int = 0) -> bytes:
    return struct.pack("<II", 0x184D2A50 | low, len(body)) + body


def window_size(byte: int) -> int:
    base = 1 << (10 + (byte >> 3))
    return base + (base >> 3) * (byte & 7)


def one_bit_literals(text: bytes, treeless: bool = False) -> bytes:
    """A 1-stream Huffman section over 'a' and 'b', one bit each: weights for
    symbols 0..97 stored directly, the last one (98) implied, a 2-entry table."""
    weights = bytes(48) + b"\x01"  # 98 four-bit weights, only symbol 97 non-zero
    bits = int("1" + "".join("01"[c - 97] for c in text), 2)
    body = (b"" if treeless else bytes([127 + 98]) + weights) + bits.to_bytes((bits.bit_length() + 7) // 8, "little")
    return ((3 if treeless else 2) | (len(text) << 4) | (len(body) << 14)).to_bytes(3, "little") + body


def literals_only(stream: bytes) -> tuple[bytes, dict[str, int]]:
    """The blocks of a libzstd frame with every Sequences_Section replaced by
    `Number_of_Sequences = 0`. Literals sections, Huffman tree reuse, block order
    and Raw/RLE blocks stay as libzstd wrote them."""
    assert stream[:4] == MAGIC
    head = stream[4]
    single = (head >> 5) & 1
    pos = 5 + (1 - single) + (0, 1, 2, 4)[head & 3]
    pos += (single if head >> 6 == 0 else 1 << (head >> 6))
    out = bytearray()
    seen = {"raw": 0, "rle": 0, "lit0": 0, "lit1": 0, "lit2": 0, "lit3": 0, "sequences": 0}
    while True:
        bh = int.from_bytes(stream[pos : pos + 3], "little")
        last, kind, size = bh & 1, (bh >> 1) & 3, bh >> 3
        body = stream[pos + 3 : pos + 3 + (1 if kind == 1 else size)]
        pos += 3 + len(body)
        if kind != 2:
            seen["raw" if kind == 0 else "rle"] += 1
            out += block(bool(last), kind, size, body)
        else:
            lit, form = body[0] & 3, (body[0] >> 2) & 3
            if lit < 2:
                hlen = (1, 2, 1, 3)[form]
                regen = int.from_bytes(body[:hlen], "little") >> (3 if hlen == 1 else 4)
                end = hlen + (regen if lit == 0 else 1)
            else:
                hlen, width = ((3, 10), (3, 10), (4, 14), (5, 18))[form]
                end = hlen + (int.from_bytes(body[:hlen], "little") >> (4 + width))
            seen[f"lit{lit}"] += 1
            seen["sequences"] += body[end] != 0
            out += comp_block(body[:end] + b"\x00", bool(last))
        if last:
            return bytes(out), seen


class Suite:
    def __init__(self, oracle: Oracle) -> None:
        self.oracle = oracle
        self.cases: list[tuple] = []

    def add(self, name: str, stream: bytes, status: int, err: int, out: bytes | None = None, *,
            used: int | None = None, cap: int | None = None, win: int = MIB16, ratio: int = 0,
            members: int = 64, ticks: int = 0, flags: int = ALL, dictionary: bytes = b"") -> None:
        if cap is None:
            cap = len(out) if out is not None else 4096
        self.cases.append((name, stream, status, err, out, used, cap, win, ratio, members, ticks, flags, dictionary))

    def good(self, name: str, stream: bytes, out: bytes, **kw) -> None:
        """Valid for us and for both libzstd decoders."""
        extra = kw.get("dictionary", b"")
        assert self.oracle.one_shot(stream, len(out) + 64, extra) == out, f"{name}: ZSTD_decompress disagrees"
        assert self.oracle.streaming(stream, len(out) + 64, extra) == out, f"{name}: ZSTD_decompressStream disagrees"
        self.add(name, stream, DONE, OK, out, used=len(stream), **kw)

    def bad(self, name: str, stream: bytes, err: int, **kw) -> None:
        """Malformed: libzstd's streaming decoder rejects it too."""
        assert self.oracle.streaming(stream, 1 << 25, kw.get("dictionary", b"")) is None, f"{name}: libzstd accepts this stream"
        self.add(name, stream, FAILED, err, **kw)

    def limit(self, name: str, stream: bytes, err: int, **kw) -> None:
        """Refused by our own limits, or by a rule libzstd does not apply."""
        self.add(name, stream, FAILED, err, **kw)

    def run(self, exe: str, level: str, tmp: Path) -> bytes:
        path = tmp / "cases.bin"
        out = tmp / f"out.{level}"
        subprocess.run([f"{exe}.{level}", str(path), str(out)], check=True, timeout=600)
        return out.read_bytes()

    def pack(self) -> bytes:
        blob = bytearray(struct.pack("<I", len(self.cases)))
        for _, stream, _, _, _, _, cap, win, ratio, members, ticks, flags, extra in self.cases:
            blob += struct.pack("<8I", flags, cap, win, ratio, members, ticks, len(extra), len(stream)) + extra + stream
        return bytes(blob)

    def check(self, res: bytes) -> list[tuple[int, int, int, bytes]]:
        """Fixed expectations. Returns what each case gave, for the mutation run."""
        got = []
        off = 0
        for name, stream, status, err, out, used, *_ in self.cases:
            st, code, parity, _, total_in, total_out = struct.unpack_from("<4B2I", res, off)
            off += 16
            data = res[off : off + total_out]
            off += total_out
            assert parity == 1, f"{name}: chunking mode {parity} differs from the whole run (status {st}, err {code})"
            if status is not None:
                assert (st, code) == (status, err), f"{name}: got status {st} err {code}, want {status} {err}"
                if out is not None:
                    assert data == out, f"{name}: output differs"
                if used is not None:
                    assert total_in == used, f"{name}: total_in {total_in}, want {used}"
            got.append((st, code, total_in, data))
        assert off == len(res)
        return got


def add_headers(s: Suite, rng: random.Random) -> list[bytes]:
    """Every descriptor shape, and streams the mutation run starts from."""
    seeds = []
    for flag in range(4):
        for single in (False, True):
            for did_flag in range(4):
                for has_sum in (False, True):
                    size = rng.randint(256, 700) if flag == 1 else rng.randint(1, 255)
                    if flag == 0 and not single:
                        size = rng.randint(0, 900)
                    data = rng.randbytes(size)
                    stream = frame(
                        raw_block(data, last=True), window=None if single else 0x00,
                        fcs=size if flag or single else None, fcs_flag=flag,
                        did_flag=did_flag, checksum=s.oracle.checksum(data) if has_sum else None)
                    s.good(f"header f{flag} s{int(single)} d{did_flag} c{int(has_sum)}", stream, data)
                    seeds.append(stream)
    # Windows of every exponent up to 16 MiB, with each mantissa somewhere.
    for exp in range(15):
        byte = (exp << 3) | (0 if exp == 14 else exp % 8)
        s.good(f"window byte {byte:#x}", frame(raw_block(b"w", True), window=byte), b"w")
    s.good("unused descriptor bit 4", frame(raw_block(b"u", True), descriptor_or=0x10), b"u")
    s.bad("reserved descriptor bit 3", frame(raw_block(b"u", True), descriptor_or=0x08), HEADER)
    s.bad("bad magic", b"\x27" + frame(raw_block(b"u", True))[1:], HEADER)
    for did_flag, did in ((1, 7), (2, 0x1234), (3, 0xDEADBEEF)):
        s.bad(f"dictionary id {did:#x}", frame(raw_block(b"d", True), did=did, did_flag=did_flag), DICTIONARY)
    return seeds


def add_blocks(s: Suite, rng: random.Random) -> list[bytes]:
    seeds = []
    ck = s.oracle.checksum
    data = rng.randbytes(300)

    # Raw and RLE, including empty blocks and the 128 KiB maximum.
    mixed = raw_block(data) + rle_block(0x61, 77) + raw_block(b"") + rle_block(0, 0) + raw_block(b"end", True)
    want = data + b"a" * 77 + b"end"
    s.good("raw + rle + empty", frame(mixed, checksum=ck(want)), want)
    seeds.append(frame(mixed, checksum=ck(want)))
    big = rng.randbytes(MAX_BLOCK)
    s.good("raw 128 KiB", frame(raw_block(big, True), checksum=ck(big)), big, flags=BIG)
    s.good("rle 128 KiB x 3", frame(rle_block(9, MAX_BLOCK) * 2 + rle_block(9, MAX_BLOCK, True)),
           b"\x09" * (3 * MAX_BLOCK), flags=BIG)
    # A ring smaller than the output: 1.25 KiB window in a 2 KiB ring, 40 KiB of data.
    long = rng.randbytes(40960)
    parts = b"".join(raw_block(long[i : i + 1280], i + 1280 >= len(long)) for i in range(0, len(long), 1280))
    s.good("ring wraps", frame(parts, window=0x02, checksum=ck(long)), long)
    s.good("empty frame, no size", frame(raw_block(b"", True), checksum=ck(b"")), b"")
    s.good("size 0, single segment", frame(raw_block(b"", True), window=None, fcs=0), b"")
    s.good("size 0, two empty blocks", frame(raw_block(b"") + raw_block(b"", True), window=None, fcs=0), b"")

    # The four literals forms, no sequences.
    for form, regen in ((0, 0), (0, 30), (2, 31), (1, 0), (1, 31), (1, 4095), (3, 0), (3, 4096), (3, MAX_BLOCK)):
        lit = rng.randbytes(regen)
        flags = BIG if regen > 65536 else ALL
        if regen + 4 <= MAX_BLOCK:
            stream = frame(comp_block(plain_literals(0, regen, lit, form) + b"\0", True), checksum=ck(lit))
            s.good(f"raw literals form {form} size {regen}", stream, lit, flags=flags)
        same = b"\xc3" * regen
        stream = frame(comp_block(plain_literals(1, regen, b"\xc3", form) + b"\0", True), checksum=ck(same))
        s.good(f"rle literals form {form} size {regen}", stream, same, flags=flags)
        if 0 < regen < 200:
            seeds.append(stream)
    lit5 = plain_literals(0, 5, b"hello", 0)
    s.good("sequence count 0 in two bytes", frame(comp_block(lit5 + b"\x80\x00", True)), b"hello")

    # Block_Maximum_Size = min(Window_Size, 128 KiB), on both sides of the block.
    w1k = {"window": 0x00}
    s.good("rle at a 1 KiB maximum", frame(rle_block(1, 1024, True), **w1k), b"\1" * 1024)
    s.bad("raw block over the window", frame(raw_block(bytes(1025), True), **w1k), BLOCK_SIZE)
    s.bad("rle block over the window", frame(rle_block(1, 1025, True), **w1k), BLOCK_SIZE)
    s.bad("rle block over 128 KiB", frame(rle_block(1, MAX_BLOCK + 1, True)), BLOCK_SIZE, cap=1 << 20)
    s.bad("rle block of 2 MiB - 1", frame(rle_block(1, (1 << 21) - 1, True)), BLOCK_SIZE, cap=1 << 22)
    s.bad("RUSTSEC-2026-0344: rle literals over the window",
          frame(comp_block(plain_literals(1, 1025, b"x", 1) + b"\0", True), **w1k), BLOCK_SIZE)
    s.bad("RUSTSEC-2026-0344: rle literals over 128 KiB",
          frame(comp_block(plain_literals(1, (1 << 20) - 1, b"x", 3) + b"\0", True)), BLOCK_SIZE, cap=1 << 21)
    huf = (2 | (3 << 2) | (262143 << 4) | (20 << 22)).to_bytes(5, "little") + bytes(20)
    s.bad("RUSTSEC-2026-0344: huffman literals over 128 KiB", frame(comp_block(huf + b"\0", True)), BLOCK_SIZE,
          cap=1 << 21)
    s.bad("size 0 with a block of one byte", frame(raw_block(b"x", True), window=None, fcs=0), BLOCK_SIZE)

    s.bad("reserved block type", frame(block(True, 3, 1, b"x")), BLOCK_TYPE)
    s.limit("compressed block of size 0", frame(comp_block(b"", True)), HEADER)  # libzstd streams past it
    s.bad("compressed block of size 1", frame(comp_block(b"\0", True)), HEADER)
    s.bad("zeroSeq_extraneous", frame(comp_block(lit5 + b"\0\0", True)), HEADER)
    s.bad("extraneous byte after a two-byte zero count", frame(comp_block(lit5 + b"\x80\0\0", True)), HEADER)
    s.bad("no sequence count", frame(comp_block(lit5, True)), HEADER)
    s.bad("raw literals past the block", frame(comp_block(b"\x30hello", True)), HEADER)
    s.bad("literals header past the block", frame(comp_block(b"\x0e\0", True)), HEADER)
    s.bad("treeless without a table",
          frame(comp_block((3 | (8 << 4) | (2 << 14)).to_bytes(3, "little") + b"\1\x80\0", True)), HEADER)

    # A treeless section reuses the table of an earlier block, never of an earlier frame.
    tree = comp_block(one_bit_literals(b"abbabaab" * 9) + b"\0")
    s.good("treeless after a table", frame(tree + comp_block(one_bit_literals(b"bbab", True) + b"\0", True)),
           b"abbabaab" * 9 + b"bbab")
    s.bad("treeless after another frame's table",
          frame(tree + raw_block(b"", True)) + frame(comp_block(one_bit_literals(b"bbab", True) + b"\0", True)), HEADER)

    # The size of the block itself is capped too, even when its content fits.
    s.good("compressed block at the maximum",
           frame(comp_block(plain_literals(0, 1021, bytes(1021), 1) + b"\0", True), **w1k), bytes(1021))
    s.bad("compressed block over the window",
          frame(comp_block(plain_literals(0, 1022, bytes(1022), 1) + b"\0", True), **w1k), BLOCK_SIZE)
    s.bad("compressed block over 128 KiB",
          frame(comp_block(plain_literals(0, MAX_BLOCK, bytes(MAX_BLOCK), 3) + b"\0", True)), BLOCK_SIZE, cap=MAX_BLOCK)

    # Frame trailer and size field.
    s.bad("checksum", frame(raw_block(b"abc", True), checksum=b"\0\0\0\0"), CHECKSUM)
    s.bad("size larger than the data", frame(raw_block(b"abc", True), window=None, fcs=4), CONTENT_SIZE)
    s.bad("size smaller than the data", frame(raw_block(b"ab") + raw_block(b"c", True), window=None, fcs=2), CONTENT_SIZE)
    s.bad("size smaller, rle", frame(rle_block(1, 9, True), fcs=8), CONTENT_SIZE)
    s.bad("size smaller, literals", frame(comp_block(lit5 + b"\0", True), fcs=4), CONTENT_SIZE)
    return seeds


def add_streams(s: Suite) -> list[bytes]:
    """Concatenated and skippable frames, trailing bytes, truncation."""
    ck = s.oracle.checksum
    a = frame(raw_block(b"first", True), checksum=ck(b"first"))
    b = frame(rle_block(0x62, 2000, True), window=0x08)
    c = frame(raw_block(b"third", True), window=None, fcs=5)
    chain = skippable(b"note", 15) + a + skippable(b"", 0) + b + c + skippable(bytes(300), 7)
    want = b"first" + b"b" * 2000 + b"third"
    s.good("skippable and concatenated frames", chain, want)
    # Windows that grow, shrink and grow again between frames of one stream.
    steps = [(0x00, b"1"), (0x21, b"2" * 900), (0x08, b"3"), (0x48, b"4" * 5000), (0x00, b"5")]
    s.good("window changes between frames", b"".join(frame(raw_block(d, True), window=w) for w, d in steps),
           b"".join(d for _, d in steps))
    s.good("only a skippable frame", skippable(b"abc", 5), b"")
    s.good("six frames, limit six", chain, want, members=6)
    s.limit("six frames, limit five", chain, MEMBERS, members=5, cap=4096)

    # Bytes that are not a frame end the stream and stay unread, split or not.
    for tail in (b"\0", b"junk", b"\0" * 16, MAGIC[:1], MAGIC[:3], MAGIC[:3] + b"\0", b"\x5a\x2a", b"\x5a\x2a\x4d\x19",
                 b"\x60\x2a\x4d\x18"):
        s.add(f"trailing {tail.hex()}", a + tail, DONE, OK, b"first", used=len(a))
    # Without Finish the stream may still continue with another frame.
    s.add("open end", a, NEEDS_INPUT, OK, b"first", used=len(a), flags=ALL & ~(FINISH | ONESHOT))
    s.add("open end inside a magic number", a + MAGIC[:3], NEEDS_INPUT, OK, b"first", used=len(a),
          flags=ALL & ~(FINISH | ONESHOT))

    # Every cut inside the first two frames is an error, except at their ends.
    whole = a + b
    for cut in range(len(whole)):
        if cut == len(a) or 0 < cut - len(a) < 4:
            s.add(f"cut {cut}", whole[:cut], DONE, OK, b"first", used=len(a))
        else:
            s.limit(f"cut {cut}", whole[:cut], TRUNCATED)
    s.limit("cut inside a skippable frame", skippable(b"abcdef")[:-1], TRUNCATED)
    s.limit("cut inside literals", frame(comp_block(plain_literals(0, 9, b"truncated", 0) + b"\0", True))[:-4], TRUNCATED)
    return [chain, whole]


def add_limits(s: Suite) -> None:
    one = raw_block(b"x", True)
    s.limit("1 TiB window", frame(one, window=0xF0), WINDOW)
    s.limit("3.75 TB window", frame(one, window=0xFF), WINDOW)
    s.limit("window one step over the cap", frame(one, window=0x71), WINDOW)
    s.add("window at the cap", frame(one, window=0x70), DONE, OK, b"x")
    s.limit("single segment over the cap", frame(one, window=None, fcs=MIB16 + 1), WINDOW, cap=1 << 25)
    s.limit("size of 2^63", frame(one, window=None, fcs=1 << 63, fcs_flag=3), WINDOW)
    s.limit("size of 2^64 - 1 with a small window", frame(one, fcs=(1 << 64) - 1, fcs_flag=3), OUTPUT)
    # 8 MiB window and 100 bytes of content: a 128-byte ring, inside any cap.
    s.add("large window, small content", frame(raw_block(bytes(100), True), window=0x68, fcs=100), DONE, OK, bytes(100),
          win=1 << 23)
    s.limit("declared size over the output cap", frame(rle_block(1, 101, True), fcs=101), OUTPUT, cap=100)
    s.limit("raw block over the output cap", frame(raw_block(bytes(60)) + raw_block(bytes(41), True)), OUTPUT, cap=100)
    s.limit("rle block over the output cap", frame(rle_block(1, 101, True)), OUTPUT, cap=100)
    s.limit("literals over the output cap", frame(comp_block(plain_literals(1, 101, b"x", 1) + b"\0", True)), OUTPUT, cap=100)
    s.add("output exactly at the cap", frame(rle_block(1, 100, True)), DONE, OK, b"\1" * 100, cap=100)
    zeros = frame(rle_block(0, MAX_BLOCK) * 7 + rle_block(0, MAX_BLOCK, True))
    s.limit("run-length bomb", zeros, BOMB, ratio=1000, cap=1 << 20, flags=BIG)
    s.add("same frame, ratio off", zeros, DONE, OK, bytes(1 << 20), flags=BIG)
    # One tick per byte in or out and per Huffman table entry built.
    tick = frame(raw_block(bytes(50)) + comp_block(one_bit_literals(b"ab" * 20) + b"\0", True))
    cost = len(tick) + 50 + 40 + 2
    s.add("tick budget met", tick, DONE, OK, bytes(50) + b"ab" * 20, ticks=cost)
    s.limit("tick budget short by one", tick, TICKS, ticks=cost - 1)


def add_corpus(s: Suite) -> tuple[dict[str, int], list[bytes]]:
    """Literals sections of real libzstd frames, across blocks and levels."""
    totals: dict[str, int] = {}
    seeds = []
    rng = random.Random(SEED)
    inputs = load_corpora()
    inputs.append(("random", rng.randbytes(200_000)))
    inputs.append(("zeros", bytes(400_000)))
    inputs.append(("skewed", bytes(rng.choices(range(64), [1 / (i + 1) for i in range(64)], k=150_000))))
    for size in (40, 90, 200, 700, 1023, 1024, 3000):
        inputs.append((f"skewed {size}", bytes(rng.choices(b"etaoin shrdlu\n", [13, 9, 8, 7, 7, 6, 12, 6, 6, 5, 4, 4, 3, 1], k=size))))
    for name, data in inputs:
        for level in (1, 5, 19):
            packed = s.oracle.compress(data, level)
            blocks, seen = literals_only(packed)
            for key, n in seen.items():
                totals[key] = totals.get(key, 0) + n
            stream = frame(blocks, window=0x38)
            out = s.oracle.one_shot(stream, len(data) + 64)
            assert out is not None, f"{name} L{level}: libzstd rejects the reduced frame"
            # Cycle through the header shapes, all with a checksum.
            shape = len(s.cases) % 3
            if shape == 1:
                stream = frame(blocks, window=0x38, fcs=len(out), checksum=s.oracle.checksum(out))
            elif shape == 2 and len(out) >= MAX_BLOCK:
                stream = frame(blocks, window=None, fcs=len(out), checksum=s.oracle.checksum(out))
            else:
                stream = frame(blocks, window=0x38, checksum=s.oracle.checksum(out))
            s.good(f"literals of {name} L{level}", stream, out, flags=ALL if len(out) < 4096 else BIG)
            if len(stream) < 600:
                seeds.append(stream)
            s.good(f"untouched {name} L{level}", packed, data, flags=BIG)
    return totals, seeds


def add_mutations(s: Suite, seeds: list[bytes], count: int) -> int:
    """Damaged streams. Only the verdict is compared, after the run."""
    rng = random.Random(SEED + 1)
    first = len(s.cases)
    for i in range(count):
        data = bytearray(rng.choice(seeds))
        for _ in range(rng.choice((1, 1, 1, 2, 4))):
            at = rng.randrange(len(data))
            action = rng.random()
            if action < 0.5:
                data[at] ^= 1 << rng.randrange(8)
            elif action < 0.8:
                data[at] = rng.choice((0, 1, 0x7F, 0x80, 0xFF, rng.randrange(256)))
            elif action < 0.9:
                del data[at]
            else:
                data.insert(at, rng.randrange(256))
            if not data:
                data = bytearray(b"\0")
        s.add(f"mutation {i} {bytes(data[:80]).hex()}", bytes(data), None, None, cap=1 << 18,
              flags=FINISH | C7 | C4096 | ONESHOT)
    return first


def judge_mutations(s: Suite, got: list[tuple[int, int, int, bytes]], first: int) -> tuple[int, int]:
    """Ours accepts: libzstd gives the same bytes for the part we consumed. Ours
    rejects as malformed: at least one libzstd decoder rejects too."""
    accepted = rejected = 0
    for case, (status, err, used, data) in zip(s.cases[first:], got[first:]):
        name, stream = case[0], case[1]
        cap = 1 << 22
        if status == DONE:
            accepted += 1
            views = (s.oracle.one_shot(stream[:used], cap), s.oracle.streaming(stream[:used], cap))
            assert data in views, f"{name}: accepted, libzstd differs"
        else:
            assert status == FAILED, f"{name}: status {status}"
            rejected += 1
            if err in (WINDOW, OUTPUT, BEFORE_START):
                continue  # our limits, or an offset above Window_Size, which libzstd lets through
            views = (s.oracle.one_shot(stream, cap), s.oracle.streaming(stream, cap))
            assert None in views, f"{name}: rejected with {err}, both libzstd decoders accept"
    return accepted, rejected


def main() -> None:
    oracle = Oracle()
    source = Path(__file__).resolve().with_suffix(".npk")
    scripts = source.parents[1] / "scripts"
    rng = random.Random(SEED)
    suite = Suite(oracle)

    seeds = add_headers(suite, rng) + add_blocks(suite, rng) + add_streams(suite)
    add_limits(suite)
    fixed = len(suite.cases)
    totals, corpus_seeds = add_corpus(suite)
    corpus = len(suite.cases) - fixed
    # Every literals form has to occur in real frames, or the run proves less than it says.
    assert all(totals[k] > 0 for k in ("raw", "rle", "lit0", "lit2", "lit3")), totals
    first = add_mutations(suite, seeds + corpus_seeds * 3, 6000)

    with tempfile.TemporaryDirectory() as tmp:
        prefix = subprocess.check_output([scripts / "build.sh", "-o", tmp, source], text=True).strip()
        (Path(tmp) / "cases.bin").write_bytes(suite.pack())
        # The two builds and the static analysis do not depend on each other.
        with ThreadPoolExecutor() as pool:
            nikos = pool.submit(subprocess.run, [scripts / "verify_nikos.sh", f"{prefix}.ll"], check=True)
            o0 = pool.submit(suite.run, prefix, "O0", Path(tmp))
            o2 = pool.submit(suite.run, prefix, "O2", Path(tmp))
            result = o2.result()
            got = suite.check(result)
            assert o0.result() == result, "-O0 and -O2 differ"
            accepted, rejected = judge_mutations(suite, got, first)
            nikos.result()

    print(
        f"WP-19 PASS: {fixed} header, block, limit and stream cases; {corpus} cases from libzstd {oracle.version} frames "
        f"({totals['lit2']} Huffman, {totals['lit3']} treeless, {totals['lit0']} raw and {totals['lit1']} RLE literals "
        f"sections, {totals['raw']} raw and {totals['rle']} RLE blocks); {accepted + rejected} mutations "
        f"({accepted} accepted with libzstd's bytes, {rejected} rejected); whole, chunked, on-demand window and "
        f"one-shot, -O0 == -O2; NIKOS gate passed")


if __name__ == "__main__":
    main()
